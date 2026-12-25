use crate::apps::{
    AppSource, InstalledApp, build_applications_scan_tree, check_sparkle_updates,
    scan_app_leftovers, scan_installed_apps, scan_installers,
};
use crate::core::{
    DeletionOutcome, RemovalAction, ScanCategory, ScanNode, ScanSession, SelectionState,
    format_bytes,
};
use crate::folder_intel::{
    FolderIntelEntry, build_folder_index, find_dormant_space, get_app_footprint, get_mac_profile,
    get_recent_changes,
};
use crate::fs_guard::{SafeRemover, ensure_no_symlink_in_parents, validate_removable};
use crate::kb::StateDb;
use crate::optimize::{
    MaintenanceTask, get_disk_space, list_performance_items, remove_background_item,
};
use crate::organize::scan_duplicates;
use crate::scanners::dev_ai::{scan_ai_junk, scan_developer_junk, scan_local_models};
use crate::scanners::junk::scan_system_junk;
use crate::scanners::trash_mail_downloads::{scan_mail_attachments, scan_trash_bins};
use crate::scanners::{ScanContext, execute_session_cleanup};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_SCAN_SEQ: AtomicU64 = AtomicU64::new(1);

/// All 24 MCP tool names exposed by nocruft.
pub const MCP_TOOL_NAMES: &[&str] = &[
    "get_status",
    "get_disk_space",
    "describe_folders",
    "get_mac_profile",
    "find_dormant_space",
    "get_recent_changes",
    "get_app_footprint",
    "get_performance",
    "scan_junk",
    "scan_app_leftovers",
    "scan_apps_32bit",
    "scan_applications",
    "scan_app_updates",
    "scan_duplicates",
    "scan_purgeable_space",
    "browse_scan",
    "select_items",
    "clean_up",
    "move_items",
    "run_maintenance_tasks",
    "remove_performance_items",
    "finish_run",
    "open_nocruft",
    "allow_helper",
];

struct StoredScan {
    session: ScanSession,
    module: &'static str,
    scanned_epoch_secs: u64,
    seq: u64,
    app_filters: Option<Value>,
}

/// Stateful session store implementing the ResultSchemaV2 + `scan_id`/`selection_version` contract.
pub struct McpEngine {
    pub ctx: ScanContext,
    pub dry_run: bool,
    pub agent_sock: Option<std::path::PathBuf>,
    scans: HashMap<String, StoredScan>,
    folder_cache: Option<Vec<FolderIntelEntry>>,
    run_freed_bytes: u64,
    run_steps: Vec<Value>,
}

impl McpEngine {
    pub fn new(ctx: ScanContext, dry_run: bool) -> Self {
        Self {
            ctx,
            dry_run,
            agent_sock: None,
            scans: HashMap::new(),
            folder_cache: None,
            run_freed_bytes: 0,
            run_steps: Vec::new(),
        }
    }

    fn ensure_folder_index(&mut self) -> &[FolderIntelEntry] {
        if self.folder_cache.is_none() {
            self.folder_cache = Some(build_folder_index(&self.ctx));
        }
        self.folder_cache.as_deref().unwrap_or(&[])
    }

    fn register_scan(
        &mut self,
        roots: Vec<ScanNode>,
        module: &'static str,
        app_filters: Option<Value>,
    ) -> Value {
        let seq = NEXT_SCAN_SEQ.fetch_add(1, Ordering::SeqCst);
        let scan_id = format!("scan_{seq}");
        let stored = StoredScan {
            session: ScanSession::new(scan_id.clone(), roots),
            module,
            scanned_epoch_secs: now_epoch(),
            seq,
            app_filters,
        };
        let payload = render_scan_v2(&stored, &self.ctx.home);
        if self.scans.len() >= 32
            && let Some(oldest_id) = self
                .scans
                .iter()
                .min_by_key(|(_, s)| (s.scanned_epoch_secs, s.seq))
                .map(|(k, _)| k.clone())
        {
            self.scans.remove(&oldest_id);
        }
        self.scans.insert(scan_id, stored);
        payload
    }

    pub fn call_tool(&mut self, name: &str, args: &Value) -> std::result::Result<Value, String> {
        match name {
            "get_status" => Ok(json!({
                "schema_version": 2,
                "kind": "status",
                "app_version": env!("CARGO_PKG_VERSION"),
                "contract_version": "6.0",
                "is_running": true,
                "is_access_enabled": has_full_disk_access(&self.ctx.home)
            })),
            "get_disk_space" => {
                let ds = get_disk_space(Path::new("/")).map_err(|e| e.to_string())?;
                Ok(json!({
                    "schema_version": 2,
                    "kind": "disk_space",
                    "volume_name": crate::optimize::volume_name(Path::new("/")),
                    "total_bytes": ds.total_bytes,
                    "available_bytes": ds.available_bytes,
                    "available_for_important_usage_bytes": ds.available_bytes.saturating_add(ds.purgeable_bytes),
                    "purgeable_bytes": ds.purgeable_bytes
                }))
            }
            "describe_folders" => {
                let filter: Vec<String> = match args.get("folders") {
                    None => Vec::new(),
                    Some(v) => {
                        let Some(arr) = v.as_array() else {
                            return Err(schema_error_json(
                                "invalid_request",
                                "folders must be an array of strings",
                            ));
                        };
                        let mut out = Vec::with_capacity(arr.len());
                        for x in arr {
                            let Some(s) = x.as_str() else {
                                return Err(schema_error_json(
                                    "invalid_request",
                                    "folders must contain only strings",
                                ));
                            };
                            out.push(s.to_string());
                        }
                        out
                    }
                };
                let include_children = args
                    .get("include_children")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let entries = self.ensure_folder_index().to_vec();
                let mut out_folders = Vec::new();
                for (ref_idx, query) in filter.iter().enumerate() {
                    let matched = entries.iter().find(|e| {
                        e.folder_id == *query
                            || e.name.eq_ignore_ascii_case(query)
                            || e.path.to_string_lossy() == *query
                    });
                    match matched {
                        Some(e) => out_folders.push(render_folder_v2(
                            ref_idx,
                            e,
                            &entries,
                            include_children,
                        )),
                        None => out_folders.push(render_not_found_folder_v2(ref_idx, query)),
                    }
                }
                if filter.is_empty() {
                    for (idx, e) in entries.iter().take(10).enumerate() {
                        out_folders.push(render_folder_v2(idx, e, &entries, include_children));
                    }
                }
                Ok(json!({
                    "schema_version": 2,
                    "kind": "folders",
                    "folders": out_folders
                }))
            }
            "get_mac_profile" => {
                let entries = self.ensure_folder_index().to_vec();
                let observed_days = crate::folder_intel::observed_days_for_home(&self.ctx.home);
                let prof = get_mac_profile(&entries, observed_days);
                Ok(render_mac_profile_v2(&entries, &prof))
            }
            "find_dormant_space" => {
                let min_mb = match args.get("min_size_mb") {
                    None => 50,
                    Some(v) => v.as_u64().ok_or_else(|| {
                        schema_error_json("invalid_request", "min_size_mb must be a non-negative integer")
                    })?,
                };
                let entries = self.ensure_folder_index().to_vec();
                let dormant = find_dormant_space(&entries, min_mb);
                let observed_days = crate::folder_intel::observed_days_for_home(&self.ctx.home);
                Ok(render_dormant_space_v2(
                    &entries,
                    &dormant,
                    min_mb,
                    observed_days,
                ))
            }
            "get_recent_changes" => {
                let days = match args.get("days") {
                    None => 7,
                    Some(v) => v.as_u64().ok_or_else(|| {
                        schema_error_json("invalid_request", "days must be a non-negative integer")
                    })?,
                };
                let entries = self.ensure_folder_index().to_vec();
                let recent = get_recent_changes(&entries, days);
                let observed_days = crate::folder_intel::observed_days_for_home(&self.ctx.home);
                Ok(render_recent_changes_v2(
                    &entries,
                    &recent,
                    days,
                    observed_days,
                ))
            }
            "get_app_footprint" => {
                let entries = self.ensure_folder_index().to_vec();
                let fp = get_app_footprint(&entries);
                Ok(render_app_footprint_v2(&entries, &fp))
            }
            "get_performance" => {
                let scope = match args.get("scope") {
                    None => "all",
                    Some(v) => v.as_str().ok_or_else(|| {
                        schema_error_json("invalid_request", "scope must be a string")
                    })?,
                };
                if !matches!(
                    scope,
                    "all" | "maintenance_tasks" | "login_items" | "background_items"
                ) {
                    return Err(schema_error_json(
                        "invalid_request",
                        &format!("unknown performance scope: {scope}"),
                    ));
                }
                let query = args
                    .get("query")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_ascii_lowercase())
                    .filter(|s| !s.is_empty());
                let as_table = args
                    .get("as_table")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let deselect: HashSet<String> = args
                    .get("deselect")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let selected_ids: Vec<String> = args
                    .get("select")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .filter(|id| !deselect.contains(id))
                            .collect()
                    })
                    .unwrap_or_default();
                let items = list_performance_items(&self.ctx.home, &self.ctx.system_library);
                Ok(render_performance_v2(
                    scope,
                    &items,
                    Path::new("/"),
                    query.as_deref(),
                    &selected_ids,
                    as_table,
                ))
            }
            "scan_junk" => {
                // `categories` selects top-level families; `groups` narrows to
                // specific settings groups; `apps` filters the per-app groups.
                const VALID_CATS: &[&str] =
                    &["system_junk", "ai_clutter", "mail_attachments", "trash_bins"];
                const VALID_GROUPS: &[&str] = &[
                    "user_caches",
                    "system_caches",
                    "user_logs",
                    "system_logs",
                    "language_files",
                    "universal_binaries",
                    "xcode_junk",
                    "ios_backups",
                    "document_versions",
                    "broken_login_items",
                    "broken_preferences",
                    "deleted_users",
                    "mail_attachments",
                    "trash_bins",
                    "ai_junk_files",
                    "local_models",
                ];
                let parse_enum_list = |key: &str, allowed: &[&str]| -> std::result::Result<Vec<String>, String> {
                    let vals = parse_string_array(args, key, true)?;
                    for s in &vals {
                        if !allowed.contains(&s.as_str()) {
                            return Err(schema_error_json(
                                "invalid_request",
                                &format!("unknown value in {key}: {s}"),
                            ));
                        }
                    }
                    Ok(vals)
                };
                let cats = parse_enum_list("categories", VALID_CATS)?;
                let cat_wanted = |c: &str| cats.is_empty() || cats.iter().any(|x| x == c);
                let groups = parse_enum_list("groups", VALID_GROUPS)?;
                let group_wanted = |g: &str| groups.is_empty() || groups.iter().any(|x| x == g);
                let app_filter: Vec<String> = parse_string_array(args, "apps", true)?
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect();
                // `items: "all"` keeps everything selected; default is "recommended".
                let items_all = match args.get("items") {
                    None => false,
                    Some(v) => {
                        let s = v.as_str().ok_or_else(|| {
                            schema_error_json("invalid_request", "items must be \"recommended\" or \"all\"")
                        })?;
                        if s.eq_ignore_ascii_case("all") {
                            true
                        } else if s.eq_ignore_ascii_case("recommended") {
                            false
                        } else {
                            return Err(schema_error_json(
                                "invalid_request",
                                "items must be \"recommended\" or \"all\"",
                            ));
                        }
                    }
                };

                let system_groups: Option<Vec<&str>> = if groups.is_empty() {
                    None
                } else {
                    Some(
                        groups
                            .iter()
                            .filter(|g| {
                                matches!(
                                    g.as_str(),
                                    "user_caches"
                                        | "system_caches"
                                        | "user_logs"
                                        | "system_logs"
                                        | "language_files"
                                        | "universal_binaries"
                                        | "xcode_junk"
                                        | "ios_backups"
                                        | "document_versions"
                                        | "broken_login_items"
                                        | "broken_preferences"
                                        | "deleted_users"
                                )
                            })
                            .map(|g| g.as_str())
                            .collect(),
                    )
                };
                let mut roots = Vec::new();
                if cat_wanted("system_junk") {
                    let sys_wanted =
                        groups.is_empty() || system_groups.as_ref().is_some_and(|g| !g.is_empty());
                    if sys_wanted {
                        roots.extend(scan_system_junk(&self.ctx, system_groups.as_deref()));
                    }
                }
                if cat_wanted("ai_clutter")
                    && group_wanted("ai_junk_files")
                    && let Some(g) = scan_ai_junk(&self.ctx)
                {
                    roots.push(g);
                }
                if cat_wanted("ai_clutter")
                    && group_wanted("local_models")
                    && let Some(g) = scan_local_models(&self.ctx)
                {
                    roots.push(g);
                }
                if cat_wanted("system_junk")
                    && groups.is_empty()
                    && let Some(g) = scan_developer_junk(&self.ctx)
                {
                    roots.push(g);
                }
                if cat_wanted("mail_attachments")
                    && group_wanted("mail_attachments")
                    && let Some(g) = scan_mail_attachments(&self.ctx)
                {
                    roots.push(g);
                }
                if cat_wanted("trash_bins")
                    && group_wanted("trash_bins")
                    && let Some(g) = scan_trash_bins(&self.ctx)
                {
                    roots.push(g);
                }
                if !app_filter.is_empty() {
                    filter_roots_by_app(&mut roots, &app_filter);
                }
                if items_all {
                    for r in &mut roots {
                        crate::core::select_all_selectable(r);
                        r.recompute();
                    }
                }
                crate::scanners::dedup_roots_by_path(&mut roots);
                let filters = if groups.is_empty() && app_filter.is_empty() && !items_all {
                    None
                } else {
                    Some(json!({
                        "groups": groups,
                        "apps": app_filter,
                        "items": if items_all { "all" } else { "recommended" }
                    }))
                };
                Ok(self.register_scan(roots, "junk_cleanup", filters))
            }
            "scan_app_leftovers" => {
                let installed = scan_installed_apps(&self.ctx);
                let cats = parse_string_array(args, "categories", true)?;
                let want = |c: &str| cats.is_empty() || cats.iter().any(|x| x == c);
                let mut roots = Vec::new();
                if (want("app_leftovers") || want("app_leftovers_and_installers"))
                    && let Some(l) = scan_app_leftovers(&self.ctx, &installed)
                {
                    roots.push(l);
                }
                if (want("installers") || want("app_leftovers_and_installers"))
                    && let Some(i) = scan_installers(&self.ctx, &installed)
                {
                    roots.push(i);
                }
                let apps: Vec<String> = parse_string_array(args, "apps", true)?
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect();
                let files: Vec<String> = parse_string_array(args, "files", true)?
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect();
                let kinds: Vec<String> = parse_string_array(args, "kinds", true)?
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect();
                if !apps.is_empty() {
                    filter_roots_by_terms(&mut roots, &apps, true);
                }
                if !files.is_empty() {
                    filter_roots_by_terms(&mut roots, &files, true);
                }
                if !kinds.is_empty() {
                    filter_roots_by_terms(&mut roots, &kinds, false);
                }
                if args
                    .get("items")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("all"))
                {
                    for r in &mut roots {
                        crate::core::select_all_selectable(r);
                        r.recompute();
                    }
                }
                Ok(self.register_scan(roots, "applications", None))
            }
            "scan_apps_32bit" => {
                let installed = scan_installed_apps(&self.ctx);
                let mut roots: Vec<ScanNode> =
                    build_applications_scan_tree(&installed, false, true)
                        .into_iter()
                        .collect();
                if args
                    .get("items")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("all"))
                {
                    for r in &mut roots {
                        crate::core::select_all_selectable(r);
                        r.recompute();
                    }
                }
                Ok(self.register_scan(roots, "applications", None))
            }
            "scan_applications" => {
                for key in ["unused_for_months", "largest"] {
                    if let Some(v) = args.get(key)
                        && v.as_u64().is_none()
                    {
                        return Err(schema_error_json(
                            "invalid_request",
                            &format!("{key} must be a non-negative integer"),
                        ));
                    }
                }
                if let Some(v) = args.get("store") {
                    let s = v.as_str().ok_or_else(|| {
                        schema_error_json("invalid_request", "store must be a string")
                    })?;
                    if !matches!(s, "app_store" | "setapp" | "steam" | "battle_net") {
                        return Err(schema_error_json(
                            "invalid_request",
                            &format!("unknown store filter: {s}"),
                        ));
                    }
                }
                let look_only = args
                    .get("look_only")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let (installed, filters_json, reset) =
                    filter_applications_for_mcp(&self.ctx, args)?;
                let mut roots: Vec<ScanNode> =
                    build_applications_scan_tree(&installed, reset, false)
                        .into_iter()
                        .collect();
                if look_only {
                    for r in &mut roots {
                        crate::core::set_subtree_selection(r, false);
                        r.recompute();
                    }
                }
                Ok(self.register_scan(roots, "applications", filters_json))
            }
            "scan_app_updates" => {
                let online = args
                    .get("online")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let installed = scan_installed_apps(&self.ctx);
                let mut updates = check_sparkle_updates(&installed, online);
                let wanted: Vec<String> = parse_string_array(args, "apps", true)?
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect();
                if !wanted.is_empty() {
                    updates.retain(|u| {
                        wanted.iter().any(|w| {
                            u.app_name.to_ascii_lowercase().contains(w)
                                || u.bundle_id.to_ascii_lowercase().contains(w)
                        })
                    });
                }
                let nodes: Vec<ScanNode> = updates
                    .into_iter()
                    .map(|u| {
                        let mut n = ScanNode::leaf(
                            ScanCategory::Updates,
                            "app_updates",
                            format!("{} -> {}", u.app_name, u.latest_version),
                            std::path::PathBuf::from(
                                u.download_url
                                    .unwrap_or_else(|| format!("app://{}", u.bundle_id)),
                            ),
                            0,
                            true,
                        );
                        n.app_name = Some(u.app_name);
                        n.bundle_id = Some(u.bundle_id);
                        n.subtitle =
                            Some(format!("{} -> {}", u.installed_version, u.latest_version));
                        n.removal_action = RemovalAction::ExternalCommand;
                        n
                    })
                    .collect();
                Ok(self.register_scan(nodes, "applications", None))
            }
            "scan_duplicates" => {
                // `folder` may be an absolute path or a name under the home dir;
                // inside Library is refused.
                let folder_arg = match args.get("folder") {
                    None => None,
                    Some(v) => Some(v.as_str().ok_or_else(|| {
                        schema_error_json("invalid_request", "folder must be a string")
                    })?),
                };
                let folder = match folder_arg {
                    Some(f) => {
                        let p = if let Some(rest) = f.strip_prefix("~/") {
                            self.ctx.home.join(rest)
                        } else if f == "~" {
                            self.ctx.home.clone()
                        } else if std::path::Path::new(f).is_absolute() {
                            std::path::PathBuf::from(f)
                        } else {
                            self.ctx.home.join(f)
                        };
                        let Ok(canon_home) = std::fs::canonicalize(&self.ctx.home) else {
                            return Err(schema_error_json(
                                "unsupported_folder",
                                "home folder could not be resolved",
                            ));
                        };
                        if crate::fs_guard::ensure_no_symlink_chain(&p).is_err() {
                            return Err(schema_error_json(
                                "unsupported_folder",
                                "duplicates scan folder must not traverse symlinks",
                            ));
                        }
                        let Ok(canon_p) = std::fs::canonicalize(&p) else {
                            return Err(schema_error_json(
                                "unsupported_folder",
                                "duplicates scan folder does not exist or could not be resolved",
                            ));
                        };
                        if !canon_p.starts_with(&canon_home)
                            || canon_p.starts_with(canon_home.join("Library"))
                        {
                            return Err(schema_error_json(
                                "unsupported_folder",
                                "duplicates scan must be inside the home folder and outside Library",
                            ));
                        }
                        canon_p
                    }
                    None => self.ctx.home.join("Downloads"),
                };
                let cache_path = crate::organize::default_duplicates_cache_path(&self.ctx.home);
                let since_cutoff = if args
                    .get("since_last_scan")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    std::fs::metadata(&cache_path)
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                } else {
                    None
                };
                let mut roots: Vec<ScanNode> =
                    scan_duplicates(&self.ctx, &[folder], Some(&cache_path))
                        .into_iter()
                        .collect();
                if let Some(cutoff) = since_cutoff {
                    prune_older_than(&mut roots, cutoff, false);
                }
                if let Some(v) = args.get("created_within_days") {
                    let days = v.as_u64().ok_or_else(|| {
                        schema_error_json(
                            "invalid_request",
                            "created_within_days must be a non-negative integer",
                        )
                    })?;
                    let cutoff = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0)
                        .saturating_sub(days.saturating_mul(86_400));
                    prune_older_than(&mut roots, cutoff, true);
                }
                if args
                    .get("items")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("all"))
                {
                    for r in &mut roots {
                        crate::core::select_all_selectable(r);
                        r.recompute();
                    }
                }
                Ok(self.register_scan(roots, "my_clutter", None))
            }
            "scan_purgeable_space" => {
                let ds = get_disk_space(Path::new("/")).map_err(|e| e.to_string())?;
                let mut node = ScanNode::leaf(
                    ScanCategory::Purgeable,
                    "purgeable",
                    format!("Purgeable Space ({})", format_bytes(ds.purgeable_bytes)),
                    Path::new("/").to_path_buf(),
                    ds.purgeable_bytes,
                    true,
                );
                node.removal_action = RemovalAction::ExternalCommand;
                Ok(self.register_scan(vec![node], "performance", None))
            }
            "browse_scan" => {
                let scan_id = args
                    .get("scan_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| schema_error_json("invalid_request", "missing scan_id"))?;
                let stored = self.scans.get(scan_id).ok_or_else(|| {
                    schema_error_json("scan_not_found", &format!("unknown scan_id: {scan_id}"))
                })?;
                let target_id = args.get("node_id").and_then(|v| v.as_str());
                let as_table = args
                    .get("as_table")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                render_level_v2(stored, target_id, as_table)
            }
            "select_items" => {
                let scan_id = args
                    .get("scan_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| schema_error_json("invalid_request", "missing scan_id"))?;
                let stored = self.scans.get_mut(scan_id).ok_or_else(|| {
                    schema_error_json("scan_not_found", &format!("unknown scan_id: {scan_id}"))
                })?;
                if args
                    .get("recommended")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    stored.session.reset_recommended();
                } else {
                    let sel = parse_string_array(args, "select", false)?;
                    if !sel.is_empty() {
                        stored.session.set_selection(&sel, true);
                    }
                    let desel = parse_string_array(args, "deselect", false)?;
                    if !desel.is_empty() {
                        stored.session.set_selection(&desel, false);
                    }
                }
                Ok(render_scan_v2(stored, &self.ctx.home))
            }
            "clean_up" => {
                let scan_id = args
                    .get("scan_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| schema_error_json("invalid_request", "missing scan_id"))?;
                let expected_ver = args
                    .get("selection_version")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                    })
                    .ok_or_else(|| {
                        schema_error_json("invalid_request", "missing selection_version")
                    })?;

                let stored = self.scans.get(scan_id).ok_or_else(|| {
                    schema_error_json("scan_not_found", &format!("unknown scan_id: {scan_id}"))
                })?;
                if stored.session.selection_version != expected_ver {
                    let current = render_scan_v2(stored, &self.ctx.home);
                    let msg = format!(
                        "The selection changed since confirmation (expected {}, current {}).",
                        expected_ver, stored.session.selection_version
                    );
                    return Err(json!({
                        "schema_version": 2,
                        "kind": "error",
                        "code": "selection_changed",
                        "message": msg,
                        "error": { "code": "selection_changed", "message": msg },
                        "current": current
                    })
                    .to_string());
                }

                let ledger = execute_session_cleanup(&stored.session, &self.ctx, self.dry_run);
                let module = stored.module;
                let is_failure = |o: &DeletionOutcome| {
                    matches!(
                        o,
                        DeletionOutcome::Failed(_)
                            | DeletionOutcome::SkippedProtected(_)
                            | DeletionOutcome::SkippedOpenApp(_)
                            | DeletionOutcome::SkippedIgnored
                    )
                };
                // Attribute each LedgerEntry to every matching unconsumed `(root_idx, leaf_id)`
                // (including ancestor/descendant overlaps) so no root falsely reports "succeeded".
                let mut per_root_freed = vec![0u64; stored.session.roots.len()];
                let mut per_root_fail_cnt = vec![0usize; stored.session.roots.len()];
                let mut per_root_fail_sz = vec![0u64; stored.session.roots.len()];
                let mut failed_ids: Vec<String> = Vec::new();
                let mut consumed: HashSet<(usize, String)> = HashSet::new();
                for e in &ledger.entries {
                    let e_norm = crate::fs_guard::norm_path_key_icase(&e.path);
                    let mut owners: Vec<(usize, String)> = Vec::new();
                    for (idx, r) in stored.session.roots.iter().enumerate() {
                        for l in r.selected_leaves() {
                            let matches_path = l.path.as_deref().is_some_and(|lp| {
                                let l_norm = crate::fs_guard::norm_path_key_icase(lp);
                                l_norm == e_norm || l_norm.starts_with(&e_norm)
                            });
                            if (matches_path || e.path.to_string_lossy() == l.id)
                                && !consumed.contains(&(idx, l.id.clone()))
                            {
                                owners.push((idx, l.id.clone()));
                            }
                        }
                    }
                    let mut counted_roots = vec![false; stored.session.roots.len()];
                    if is_failure(&e.outcome) {
                        if owners.is_empty() {
                            failed_ids.push(e.path.to_string_lossy().to_string());
                        } else {
                            for (idx, leaf_id) in owners {
                                consumed.insert((idx, leaf_id.clone()));
                                per_root_fail_cnt[idx] += 1;
                                if !counted_roots[idx] {
                                    counted_roots[idx] = true;
                                    per_root_fail_sz[idx] =
                                        per_root_fail_sz[idx].saturating_add(e.bytes);
                                }
                                failed_ids.push(leaf_id);
                            }
                        }
                    } else if matches!(
                        e.outcome,
                        DeletionOutcome::Removed
                            | DeletionOutcome::Trashed
                            | DeletionOutcome::SimulatedDryRun
                    ) {
                        for (idx, leaf_id) in owners {
                            consumed.insert((idx, leaf_id));
                            if !counted_roots[idx] {
                                counted_roots[idx] = true;
                                per_root_freed[idx] = per_root_freed[idx].saturating_add(e.bytes);
                            }
                        }
                    }
                }

                let outcomes: Vec<Value> = stored
                    .session
                    .roots
                    .iter()
                    .enumerate()
                    .map(|(idx, r)| {
                        let leaves_len = r.selected_leaves().len();
                        let fail_cnt = per_root_fail_cnt[idx];
                        let status = if fail_cnt == 0 {
                            "succeeded"
                        } else if leaves_len > 0 && fail_cnt >= leaves_len {
                            "failed"
                        } else {
                            "partly"
                        };
                        json!({
                            "title": r.title,
                            "freed_bytes": per_root_freed[idx],
                            "not_removed_count": fail_cnt,
                            "not_removed_size_bytes": per_root_fail_sz[idx],
                            "status": status
                        })
                    })
                    .collect();

                self.run_freed_bytes = self.run_freed_bytes.saturating_add(ledger.freed_bytes);
                self.run_steps.push(json!({
                    "module": module,
                    "freed_bytes": ledger.freed_bytes,
                    "outcome": if failed_ids.is_empty() { "cleaned" } else { "partly" }
                }));

                let response = json!({
                    "schema_version": 2,
                    "kind": "clean",
                    "scan_id": scan_id,
                    "module": module,
                    "freed_bytes": ledger.freed_bytes,
                    "was_stopped": false,
                    "outcomes": outcomes,
                    "failed_node_ids": failed_ids
                });
                self.scans.remove(scan_id);
                if !self.dry_run {
                    self.folder_cache = None;
                }
                Ok(response)
            }
            "move_items" => {
                let scan_id = args.get("scan_id").and_then(|v| v.as_str());
                if scan_id.is_some() && args.get("paths").is_some() {
                    return Err(schema_error_json(
                        "invalid_request",
                        "pass either scan_id or paths, not both",
                    ));
                }
                let wanted_ids: Vec<String> =
                    match args.get("node_ids").or_else(|| args.get("item_ids")) {
                        None => Vec::new(),
                        Some(v) => {
                            let Some(arr) = v.as_array() else {
                                return Err(schema_error_json(
                                    "invalid_request",
                                    "node_ids/item_ids must be a non-empty array of strings",
                                ));
                            };
                            let mut ids = Vec::with_capacity(arr.len());
                            for x in arr {
                                let Some(s) = x.as_str() else {
                                    return Err(schema_error_json(
                                        "invalid_request",
                                        "node_ids/item_ids must contain only strings",
                                    ));
                                };
                                ids.push(s.to_string());
                            }
                            if ids.is_empty() {
                                return Err(schema_error_json(
                                    "invalid_request",
                                    "node_ids/item_ids must be a non-empty array of strings",
                                ));
                            }
                            ids
                        }
                    };
                let parsed_ver = match args.get("selection_version") {
                    None => None,
                    Some(v) => Some(
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                            .ok_or_else(|| {
                                schema_error_json(
                                    "invalid_request",
                                    "invalid selection_version value",
                                )
                            })?,
                    ),
                };
                if let Some(sid) = scan_id {
                    let stored = self.scans.get(sid).ok_or_else(|| {
                        schema_error_json("scan_not_found", &format!("unknown scan_id: {sid}"))
                    })?;
                    let ver = match parsed_ver {
                        Some(v) => v,
                        None if wanted_ids.is_empty() => {
                            return Err(schema_error_json(
                                "invalid_request",
                                "missing required argument: \"selection_version\"",
                            ));
                        }
                        None => stored.session.selection_version,
                    };
                    if stored.session.selection_version != ver {
                        let current = render_scan_v2(stored, &self.ctx.home);
                        let msg = format!(
                            "The selection changed since confirmation (expected {}, current {}).",
                            ver, stored.session.selection_version
                        );
                        return Err(json!({
                            "schema_version": 2,
                            "kind": "error",
                            "code": "selection_changed",
                            "message": msg,
                            "error": { "code": "selection_changed", "message": msg },
                            "current": current
                        })
                        .to_string());
                    }
                }
                let to = args
                    .get("to")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        schema_error_json("invalid_request", "missing required argument: \"to\"")
                    })?;
                if !to.eq_ignore_ascii_case("applications") {
                    return Err(schema_error_json(
                        "invalid_request",
                        "move_items only supports moving to \"applications\"",
                    ));
                }
                let dest_root = self
                    .ctx
                    .applications_dirs
                    .first()
                    .cloned()
                    .unwrap_or_else(|| Path::new("/Applications").to_path_buf());

                let mut sources: Vec<(String, std::path::PathBuf, Option<u64>)> = Vec::new();
                let mut failed_node_ids = Vec::new();
                if let Some(sid) = scan_id {
                    let stored = self.scans.get(sid).ok_or_else(|| {
                        schema_error_json("scan_not_found", &format!("unknown scan_id: {sid}"))
                    })?;
                    let mut raw_sources = Vec::new();
                    let mut matched_ids = HashSet::new();
                    for root in &stored.session.roots {
                        collect_move_sources(
                            root,
                            &wanted_ids,
                            &mut raw_sources,
                            &mut failed_node_ids,
                            &mut matched_ids,
                        );
                    }
                    for (nid, pb, sz) in raw_sources {
                        sources.push((nid, pb, Some(sz)));
                    }
                    for req_id in &wanted_ids {
                        if !matched_ids.contains(req_id) && !failed_node_ids.contains(req_id) {
                            failed_node_ids.push(req_id.clone());
                        }
                    }
                } else if let Some(paths_val) = args.get("paths") {
                    let Some(paths) = paths_val.as_array() else {
                        return Err(schema_error_json(
                            "invalid_request",
                            "paths must be a non-empty array of strings",
                        ));
                    };
                    if paths.is_empty() {
                        return Err(schema_error_json(
                            "invalid_request",
                            "paths must be a non-empty array of strings",
                        ));
                    }
                    let trash_root =
                        crate::fs_guard::norm_path_key_icase(&self.ctx.home.join(".Trash"));
                    for x in paths {
                        let Some(p) = x.as_str() else {
                            return Err(schema_error_json(
                                "invalid_request",
                                "paths must contain only strings",
                            ));
                        };
                        let trimmed = p.trim_end_matches('/');
                        if trimmed.is_empty() {
                            return Err(schema_error_json(
                                "invalid_request",
                                "paths may only restore items from ~/.Trash",
                            ));
                        }
                        let pb = std::path::PathBuf::from(trimmed);
                        let norm = crate::fs_guard::norm_path_key_icase(&pb);
                        if norm == trash_root || !norm.starts_with(&trash_root) {
                            return Err(schema_error_json(
                                "invalid_request",
                                "paths may only restore items from ~/.Trash",
                            ));
                        }
                        if !pb
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
                        {
                            return Err(schema_error_json(
                                "invalid_request",
                                "paths may only restore .app bundles from ~/.Trash",
                            ));
                        }
                        sources.push((p.to_string(), pb, None));
                    }
                } else {
                    return Err(schema_error_json(
                        "invalid_request",
                        "missing scan_id or paths",
                    ));
                }

                let mut moved_bytes = 0u64;
                let mut outcomes = Vec::new();
                for (nid, src, pre_sz) in sources {
                    let Some(fname) = src.file_name() else {
                        failed_node_ids.push(nid);
                        continue;
                    };
                    if crate::fs_guard::ensure_no_symlink_chain(&src).is_err()
                        || self.ctx.is_skipped(&src, "applications")
                    {
                        failed_node_ids.push(nid);
                        continue;
                    }
                    let meta = match std::fs::symlink_metadata(&src) {
                        Ok(m) => m,
                        Err(_) => {
                            failed_node_ids.push(nid);
                            continue;
                        }
                    };
                    if meta.file_type().is_symlink()
                        || !meta.is_dir()
                        || validate_removable(&src, &self.ctx.protected).is_err()
                    {
                        failed_node_ids.push(nid);
                        continue;
                    }
                    let dst = dest_root.join(fname);
                    if ensure_no_symlink_in_parents(&dst).is_err()
                        || std::fs::symlink_metadata(&dst).is_ok()
                    {
                        failed_node_ids.push(nid);
                        continue;
                    }
                    let sz = pre_sz.unwrap_or_else(|| {
                        crate::fs_guard::measure_path(&src, &self.ctx.cancel).physical_bytes
                    });
                    if !self.dry_run {
                        use std::os::unix::ffi::OsStrExt;
                        if std::fs::create_dir_all(&dest_root).is_err() {
                            failed_node_ids.push(nid);
                            continue;
                        }
                        let (Ok(c_src), Ok(c_dst)) = (
                            std::ffi::CString::new(src.as_os_str().as_bytes()),
                            std::ffi::CString::new(dst.as_os_str().as_bytes()),
                        ) else {
                            failed_node_ids.push(nid);
                            continue;
                        };
                        const RENAME_EXCL: libc::c_uint = 0x0000_0004;
                        if unsafe { libc::renamex_np(c_src.as_ptr(), c_dst.as_ptr(), RENAME_EXCL) } != 0 {
                            failed_node_ids.push(nid);
                            continue;
                        }
                    }
                    moved_bytes = moved_bytes.saturating_add(sz);
                    outcomes.push(json!({
                        "title": fname.to_string_lossy(),
                        "freed_bytes": sz,
                        "not_removed_count": 0,
                        "not_removed_size_bytes": 0,
                        "status": "succeeded"
                    }));
                }
                if let Some(sid) = scan_id
                    && !outcomes.is_empty()
                {
                    self.scans.remove(sid);
                }
                if !self.dry_run && !outcomes.is_empty() {
                    self.folder_cache = None;
                }
                Ok(json!({
                    "schema_version": 2,
                    "kind": "clean",
                    "scan_id": scan_id.unwrap_or("move"),
                    "freed_bytes": moved_bytes,
                    "was_stopped": false,
                    "outcomes": outcomes,
                    "failed_node_ids": failed_node_ids
                }))
            }
            "run_maintenance_tasks" => {
                let list_id = args
                    .get("list_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("perf_1");
                let Some(arr) = args.get("tasks").and_then(|v| v.as_array()) else {
                    return Err(schema_error_json(
                        "invalid_request",
                        "tasks must be a JSON array",
                    ));
                };
                let mut tasks: Vec<MaintenanceTask> = Vec::new();
                for x in arr {
                    match serde_json::from_value::<MaintenanceTask>(x.clone()) {
                        Ok(t) => tasks.push(t),
                        Err(_) => {
                            return Err(schema_error_json(
                                "invalid_request",
                                &format!("unknown maintenance task: {x}"),
                            ));
                        }
                    }
                }
                let mut total_freed: u64 = 0;
                let explicit_sock = self
                    .agent_sock
                    .clone()
                    .or_else(|| std::env::var_os("NOCRUFT_AGENT_SOCK").map(std::path::PathBuf::from));
                let outcomes: Vec<Value> = tasks
                    .into_iter()
                    .map(|t| {
                        let key = maintenance_task_key(t);
                        let before = if !self.dry_run
                            && matches!(
                                t,
                                MaintenanceTask::FreeUpPurgeableSpace | MaintenanceTask::FreeUpRam
                            ) {
                            if matches!(t, MaintenanceTask::FreeUpPurgeableSpace) {
                                get_disk_space(Path::new("/"))
                                    .ok()
                                    .map(|d| d.purgeable_bytes)
                                    .unwrap_or(0)
                            } else {
                                crate::optimize::VmMemoryStats::read_current()
                                    .ok()
                                    .map(|m| m.free_bytes)
                                    .unwrap_or(0)
                            }
                        } else {
                            0
                        };
                        let out = crate::cli::dispatch_maintenance(
                            t,
                            &self.ctx.home,
                            self.dry_run,
                            explicit_sock.as_deref(),
                        );
                        let freed = if out.succeeded && !self.dry_run {
                            if matches!(t, MaintenanceTask::FreeUpPurgeableSpace) {
                                // Reclaiming purgeable space reduces `purgeable_bytes`.
                                let after = get_disk_space(Path::new("/"))
                                    .ok()
                                    .map(|d| d.purgeable_bytes)
                                    .unwrap_or(before);
                                before.saturating_sub(after)
                            } else if matches!(t, MaintenanceTask::FreeUpRam) {
                                crate::optimize::VmMemoryStats::read_current()
                                    .ok()
                                    .map(|m| m.free_bytes)
                                    .unwrap_or(0)
                                    .saturating_sub(before)
                            } else {
                                0
                            }
                        } else {
                            0
                        };
                        total_freed = total_freed.saturating_add(freed);
                        let mut o = Map::new();
                        o.insert("id".into(), json!(key));
                        o.insert("title".into(), json!(maintenance_task_title(t)));
                        o.insert(
                            "status".into(),
                            json!(if out.succeeded { "succeeded" } else { "failed" }),
                        );
                        o.insert("freed_bytes".into(), json!(freed));
                        o.insert("detail".into(), json!(out.detail));
                        if !out.succeeded {
                            o.insert(
                                "reason".into(),
                                json!({ "kind": "unknown", "message": out.detail }),
                            );
                        }
                        Value::Object(o)
                    })
                    .collect();
                let succeeded_cnt = outcomes
                    .iter()
                    .filter(|o| o["status"] == "succeeded")
                    .count();
                Ok(json!({
                    "schema_version": 2,
                    "kind": "performance_action",
                    "list_id": list_id,
                    "done": { "action": "run", "kind": "maintenance_task", "count": succeeded_cnt },
                    "freed_bytes": total_freed,
                    "was_stopped": false,
                    "outcomes": outcomes
                }))
            }
            "remove_performance_items" => {
                let list_id = args
                    .get("list_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("perf_1");
                let Some(arr) = args.get("items").and_then(|v| v.as_array()) else {
                    return Err(schema_error_json(
                        "invalid_request",
                        "items must be a JSON array",
                    ));
                };
                let mut wanted = Vec::with_capacity(arr.len());
                for v in arr {
                    let Some(s) = v.as_str() else {
                        return Err(schema_error_json(
                            "invalid_request",
                            "items must contain only strings",
                        ));
                    };
                    wanted.push(s.to_string());
                }
                let all = list_performance_items(&self.ctx.home, &self.ctx.system_library);
                let remover = SafeRemover::with_protected(self.ctx.protected.clone(), self.dry_run);
                let mut outcomes = Vec::new();
                let mut matched_ids = HashSet::new();
                let mut total_freed: u64 = 0;
                for item in all {
                    if wanted.contains(&item.id) {
                        matched_ids.insert(item.id.clone());
                        if self.ctx.is_skipped(&item.path, "performance") {
                            outcomes.push(json!({
                                "id": item.id,
                                "title": item.identifier,
                                "status": "failed",
                                "freed_bytes": 0,
                                "reason": { "kind": "ignored", "message": "item is in ignore list" }
                            }));
                            continue;
                        }
                        let size = crate::fs_guard::measure_path(
                            &item.path,
                            &crate::core::CancellationToken::new(),
                        )
                        .physical_bytes;
                        match remove_background_item(&item, &remover) {
                            Ok(()) => {
                                total_freed = total_freed.saturating_add(size);
                                outcomes.push(json!({
                                    "id": item.id,
                                    "title": item.identifier,
                                    "status": "succeeded",
                                    "freed_bytes": size
                                }));
                            }
                            Err(e) => {
                                let kind = match &e {
                                    crate::core::NocruftError::Protected(_)
                                    | crate::core::NocruftError::SymlinkEscape(_) => "protected",
                                    _ => "failed",
                                };
                                outcomes.push(json!({
                                    "id": item.id,
                                    "title": item.identifier,
                                    "status": "failed",
                                    "freed_bytes": 0,
                                    "reason": { "kind": kind, "message": e.to_string() }
                                }));
                            }
                        }
                    }
                }
                for req_id in &wanted {
                    if !matched_ids.contains(req_id) {
                        outcomes.push(json!({
                            "id": req_id,
                            "title": req_id,
                            "status": "failed",
                            "freed_bytes": 0,
                            "reason": { "kind": "not_found", "message": "unknown background item id" }
                        }));
                    }
                }
                let ok_count = outcomes
                    .iter()
                    .filter(|o| o["status"] == "succeeded")
                    .count();
                Ok(json!({
                    "schema_version": 2,
                    "kind": "performance_action",
                    "list_id": list_id,
                    "done": { "action": "remove", "kind": "background_item", "count": ok_count },
                    "freed_bytes": total_freed,
                    "was_stopped": false,
                    "outcomes": outcomes
                }))
            }
            "finish_run" => Ok(json!({
                "schema_version": 2,
                "kind": "run",
                "freed_bytes": self.run_freed_bytes,
                "steps": self.run_steps
            })),
            "open_nocruft" => {
                let screen = args
                    .get("screen")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| schema_error_json("invalid_request", "missing required argument: \"screen\""))?;
                if !matches!(
                    screen,
                    "uninstall" | "update" | "protection" | "performance" | "cleanup"
                ) {
                    return Err(schema_error_json(
                        "invalid_request",
                        &format!("unknown screen: {screen}"),
                    ));
                }
                let app = Path::new("/Applications/nocruft.app");
                let opened = if app.is_dir() && !self.dry_run {
                    std::process::Command::new("/usr/bin/open")
                        .arg(app)
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false)
                } else {
                    false
                };
                Ok(json!({
                    "schema_version": 2,
                    "kind": "message",
                    "opened": opened,
                    "screen": screen,
                    "message": if opened {
                        format!("Opened nocruft on the {screen} screen")
                    } else if self.dry_run {
                        format!("dry-run: would open nocruft on the {screen} screen")
                    } else {
                        "nocruft desktop app is not installed; this CLI/MCP host is active instead".into()
                    }
                }))
            }
            "allow_helper" => {
                let agent_sock = self
                    .agent_sock
                    .clone()
                    .or_else(|| std::env::var_os("NOCRUFT_AGENT_SOCK").map(std::path::PathBuf::from))
                    .unwrap_or_else(|| std::path::PathBuf::from(crate::agent::DEFAULT_AGENT_SOCKET));
                let agent_running = agent_sock.exists()
                    && crate::agent::call_agent(&agent_sock, &crate::agent::AgentRequest::Ping)
                        .is_ok_and(|r| r.ok);
                Ok(json!({
                    "schema_version": 2,
                    "kind": "message",
                    "helper_socket_present": agent_running,
                    "message": if unsafe { libc::geteuid() == 0 } {
                        "Privileged root access active"
                    } else if agent_running {
                        "nocruft-agent privileged helper is reachable"
                    } else {
                        "Launch nocruft-agent (or run maintenance with sudo) for system-level helpers"
                    }
                }))
            }
            _ => Err(schema_error_json(
                "unknown_tool",
                &format!("unknown MCP tool: {name}"),
            )),
        }
    }
}

/// True when this process can read TCC-protected folders (Full Disk Access).
/// Probes a protected location that exists on every macOS install.
pub fn has_full_disk_access(home: &Path) -> bool {
    let probes = [
        home.join("Library/Mail"),
        Path::new("/Library/Application Support/com.apple.TCC/TCC.db").to_path_buf(),
        home.join("Library/Application Support/com.apple.TCC/TCC.db"),
    ];
    for p in probes {
        if p.exists() {
            return std::fs::read_dir(&p).is_ok() || std::fs::File::open(&p).is_ok();
        }
    }
    // No protected probe exists (fresh/test home): treat as enabled.
    true
}

/// Keeps only app-scoped nodes whose `app_name` / `bundle_id` matches one of the
/// requested app names, and prunes roots that become empty.
fn filter_roots_by_app(roots: &mut Vec<ScanNode>, wanted: &[String]) {
    fn matches(node: &ScanNode, wanted: &[String]) -> bool {
        let hay = match (&node.app_name, &node.bundle_id) {
            (Some(a), Some(b)) => format!("{} {}", a.to_ascii_lowercase(), b.to_ascii_lowercase()),
            (Some(a), None) => a.to_ascii_lowercase(),
            (None, Some(b)) => b.to_ascii_lowercase(),
            (None, None) => return false,
        };
        wanted.iter().any(|w| !w.is_empty() && hay.contains(w.as_str()))
    }
    fn filter_children(node: &mut ScanNode, wanted: &[String]) {
        if node.children.is_empty() {
            return;
        }
        let mut kept: Vec<ScanNode> = node
            .children
            .drain(..)
            .filter_map(|mut c| {
                if c.children.is_empty() {
                    if matches(&c, wanted) { Some(c) } else { None }
                } else {
                    filter_children(&mut c, wanted);
                    if !c.children.is_empty() {
                        Some(c)
                    } else {
                        None
                    }
                }
            })
            .collect();
        node.children = std::mem::take(&mut kept);
        node.recompute();
    }
    roots.retain_mut(|r| {
        if r.children.is_empty() {
            matches(r, wanted)
        } else {
            filter_children(r, wanted);
            !r.children.is_empty()
        }
    });
}

/// Keeps only leaves whose title matches one of `wanted` (optionally including the
/// full path) and prunes groups that become empty.
fn filter_roots_by_terms(roots: &mut Vec<ScanNode>, wanted: &[String], match_path: bool) {
    fn matches(node: &ScanNode, wanted: &[String], match_path: bool) -> bool {
        let mut hay = node.title.to_ascii_lowercase();
        if match_path && let Some(p) = &node.path {
            hay.push(' ');
            hay.push_str(&p.to_string_lossy().to_ascii_lowercase());
        }
        wanted
            .iter()
            .any(|w| !w.is_empty() && hay.contains(w.as_str()))
    }
    fn filter_node(node: &mut ScanNode, wanted: &[String], match_path: bool) {
        node.children.retain_mut(|c| {
            if c.children.is_empty() {
                matches(c, wanted, match_path)
            } else {
                filter_node(c, wanted, match_path);
                !c.children.is_empty()
            }
        });
        node.recompute();
    }
    for root in roots.iter_mut() {
        if !root.children.is_empty() {
            filter_node(root, wanted, match_path);
        }
    }
    roots.retain(|r| {
        if r.children.is_empty() {
            matches(r, wanted, match_path)
        } else {
            !r.children.is_empty()
        }
    });
}

/// Removes leaves whose path timestamp is older than `cutoff` (epoch seconds),
/// never leaving singleton 1-file duplicate groups.
fn prune_older_than(roots: &mut Vec<ScanNode>, cutoff: u64, use_created: bool) {
    fn is_dup_group(node: &ScanNode) -> bool {
        node.category == ScanCategory::Duplicates
            && !node.children.is_empty()
            && node.children.iter().all(|c| c.children.is_empty())
    }
    fn filter(node: &mut ScanNode, cutoff: u64, use_created: bool) {
        if node.children.is_empty() {
            return;
        }
        let was_dup_group = is_dup_group(node);
        node.children.retain_mut(|c| {
            if c.children.is_empty() {
                let cutoff_time = UNIX_EPOCH + std::time::Duration::from_secs(cutoff);
                let ts_of = |m: &std::fs::Metadata| {
                    if use_created {
                        m.created().or_else(|_| m.modified()).ok()
                    } else {
                        m.modified().ok()
                    }
                    .unwrap_or(UNIX_EPOCH)
                };
                let ts = c
                    .path
                    .as_ref()
                    .map(|p| {
                        let Ok(meta) = std::fs::symlink_metadata(p) else {
                            return UNIX_EPOCH;
                        };
                        let mut best = ts_of(&meta);
                        if meta.is_dir() && !meta.file_type().is_symlink() {
                            for ent in walkdir::WalkDir::new(p)
                                .follow_links(false)
                                .into_iter()
                                .flatten()
                            {
                                if let Ok(em) = ent.metadata() {
                                    best = best.max(ts_of(&em));
                                }
                            }
                        }
                        best
                    })
                    .unwrap_or(UNIX_EPOCH);
                ts >= cutoff_time
            } else {
                let child_dup_group = is_dup_group(c);
                filter(c, cutoff, use_created);
                if child_dup_group {
                    c.children.len() >= 2
                } else {
                    !c.children.is_empty()
                }
            }
        });
        if was_dup_group && node.children.len() < 2 {
            node.children.clear();
        }
        node.recompute();
    }
    roots.retain_mut(|r| {
        let root_dup_group = is_dup_group(r);
        filter(r, cutoff, use_created);
        if root_dup_group {
            r.children.len() >= 2
        } else {
            !r.children.is_empty()
        }
    });
}

fn schema_error_json(code: &str, msg: &str) -> String {
    json!({
        "schema_version": 2,
        "kind": "error",
        "code": code,
        "message": msg,
        "error": { "code": code, "message": msg }
    })
    .to_string()
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn epoch_iso(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    let (y, mo, d) = civil_from_days(days as i64);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

fn tree_node_v2(node: &ScanNode, level: &str) -> Value {
    let mut map = Map::new();
    map.insert("node_id".into(), json!(node.id));
    map.insert("title".into(), json!(node.title));
    map.insert("level".into(), json!(level));
    map.insert("selection".into(), json!(node.selected));
    map.insert("size_bytes".into(), json!(node.size_bytes));
    map.insert("selected_size_bytes".into(), json!(node.selected_bytes()));
    let item_count = if node.children.is_empty() {
        1
    } else {
        node.children.len()
    };
    map.insert("item_count".into(), json!(item_count));
    map.insert("has_children".into(), json!(!node.children.is_empty()));
    map.insert("can_be_selected".into(), json!(node.can_be_selected));
    if let Some(sub) = &node.subtitle {
        map.insert("description".into(), json!(sub));
    }
    if !node.group_key.is_empty() {
        map.insert("icon_key".into(), json!(node.group_key));
    }
    if let Some(p) = &node.path {
        map.insert("path".into(), json!(p.to_string_lossy()));
    }
    if let Some(bid) = &node.bundle_id {
        map.insert("bundle_id".into(), json!(bid));
    }
    if let Some(app_n) = &node.app_name {
        map.insert("app".into(), json!({ "name": app_n }));
    }
    if !node.children.is_empty() {
        let kids: Vec<Value> = node
            .children
            .iter()
            .map(|c| tree_node_v2(c, "row"))
            .collect();
        map.insert("children".into(), Value::Array(kids));
    }
    Value::Object(map)
}

fn build_confirmation_v2(session: &ScanSession) -> Value {
    let mut rows = Vec::new();
    let mut moves_to_trash = false;
    let mut local_models = false;

    for r in &session.roots {
        rows.push(json!({
            "node_id": r.id,
            "title": r.title,
            "indent": 0,
            "selection": r.selected,
            "size_bytes": r.size_bytes,
            "selected_size_bytes": r.selected_bytes(),
            "can_be_selected": r.can_be_selected
        }));
        for leaf in r.selected_leaves() {
            if leaf.removal_action == RemovalAction::MoveToTrash {
                moves_to_trash = true;
            }
            if leaf.category == ScanCategory::LocalModels {
                local_models = true;
            }
        }
    }

    // Detect running apps among selected app-category leaves (open-app warning).
    // One `ps` snapshot per confirmation build, only when app leaves are selected.
    let mut open_apps: Vec<String> = Vec::new();
    let mut running: Option<HashSet<String>> = None;
    for r in &session.roots {
        for leaf in r.selected_leaves() {
            if leaf.category != ScanCategory::Applications {
                continue;
            }
            if let Some(name) = &leaf.app_name {
                // Bundle names look like "Foo.app"; match the process name.
                let proc_name = name.trim_end_matches(".app");
                let running = running.get_or_insert_with(crate::optimize::running_process_names);
                if running.contains(proc_name) && !open_apps.iter().any(|a| a == proc_name) {
                    open_apps.push(proc_name.to_string());
                }
            }
        }
    }

    json!({
        "scan_id": session.scan_id,
        "selection_version": session.selection_version.to_string(),
        "total_selected_bytes": session.total_selected_bytes(),
        "moves_to_trash": moves_to_trash,
        "local_models": local_models,
        "open_apps": open_apps,
        "rows": rows
    })
}

/// Human-readable description of each MCP tool.
fn tool_description(name: &str) -> &'static str {
    match name {
        "get_status" => "nocruft's version and readiness status.",
        "get_disk_space" => "The startup disk's total, available and purgeable space.",
        "describe_folders" => {
            "Describe up to 10 folders from nocruft's folder index: what kind of folder it is, its size, activity and owner."
        }
        "get_mac_profile" => {
            "What takes the space in the home folder, grouped by folder kind and app."
        }
        "find_dormant_space" => "The largest folders of the home folder that stay untouched.",
        "get_recent_changes" => "The most active folders in the home folder in the last days.",
        "get_app_footprint" => "The space of the home folder grouped by the app that owns it.",
        "get_performance" => {
            "The Performance lists: maintenance tasks, login items and background items."
        }
        "scan_junk" => "Scan for junk: system_junk, ai_clutter, mail_attachments and trash_bins.",
        "scan_app_leftovers" => {
            "Scan for app leftovers and installers with the Applications module."
        }
        "scan_apps_32bit" => "Scan for 32-bit apps that cannot run on this Mac.",
        "scan_applications" => "Scan the installed apps, to uninstall, reset or inspect them.",
        "scan_app_updates" => "Scan for installed apps that have an update available.",
        "scan_duplicates" => "Scan the home folder for duplicate files.",
        "scan_purgeable_space" => "Measure the startup disk's purgeable space.",
        "browse_scan" => {
            "One level of a scan result, like one column of nocruft's Data Manager."
        }
        "select_items" => "Select or deselect rows of a scan result.",
        "clean_up" => "Remove what is selected in a scan result with nocruft's cleaners.",
        "move_items" => "Move rows of a scan result to another place; nothing is removed.",
        "run_maintenance_tasks" => "Run maintenance tasks of the Performance module.",
        "remove_performance_items" => {
            "Remove login items or background items of the Performance module."
        }
        "finish_run" => "Sum up a request in steps after its last step.",
        "open_nocruft" => "Open nocruft's desktop window on one screen.",
        "allow_helper" => "Check or prompt for privileged helper access.",
        _ => "nocruft capability.",
    }
}

/// JSON input schema for each MCP tool.
fn schema_obj(props: Map<String, Value>, required: &[&str]) -> Value {
    let mut o = Map::new();
    o.insert("type".into(), json!("object"));
    o.insert("properties".into(), Value::Object(props));
    o.insert("required".into(), json!(required));
    o.insert("additionalProperties".into(), json!(false));
    Value::Object(o)
}

fn schema_with_perms(mut props: Map<String, Value>, required: &[&str]) -> Value {
    props.insert(
        "permissions_asked".into(),
        json!({
            "type": "array",
            "items": { "type": "string", "enum": ["full_disk_access"] },
            "maxItems": 1, "minItems": 1, "uniqueItems": true,
            "description": "Optional: the permissions the user was already asked about in this chat."
        }),
    );
    schema_obj(props, required)
}

fn tool_input_schema(name: &str) -> Value {
    let step_props = json!({
        "step": { "type": "integer", "description": "Optional: the step number of a multi-step request." },
        "steps": { "type": "array", "description": "Optional: the ordered steps of a multi-step request.", "items": { "type": "object" } }
    });
    let mut props = Map::new();
    match name {
        "get_status" | "get_disk_space" | "get_mac_profile" | "get_app_footprint"
        | "finish_run" | "allow_helper" => schema_obj(props, &[]),
        "describe_folders" => {
            props.insert("folders".into(), json!({
                "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 10, "uniqueItems": true,
                "description": "The folders to describe, by name, path or folder_id."
            }));
            props.insert("include_children".into(), json!({
                "type": "boolean", "description": "Optional: include the folders inside this folder."
            }));
            schema_obj(props, &["folders"])
        }
        "find_dormant_space" => {
            props.insert("min_size_mb".into(), json!({
                "type": "integer", "minimum": 0, "description": "Optional: minimum folder size in MB (default 50)."
            }));
            schema_obj(props, &[])
        }
        "get_recent_changes" => {
            props.insert("days".into(), json!({
                "type": "integer", "minimum": 1, "description": "Optional: how many days back (default 7)."
            }));
            schema_obj(props, &[])
        }
        "get_performance" => {
            props.insert(
                "scope".into(),
                json!({
                    "type": "string",
                    "enum": ["all", "maintenance_tasks", "login_items", "background_items"],
                    "description": "Which Performance list to return."
                }),
            );
            for k in ["step", "steps"] {
                props.insert(
                    k.into(),
                    step_props
                        .get(k)
                        .cloned()
                        .unwrap_or_else(|| json!({ "type": "string" })),
                );
            }
            props.insert("list_id".into(), json!({ "type": "string" }));
            props.insert("query".into(), json!({ "type": "string" }));
            props.insert(
                "select".into(),
                json!({ "type": "array", "items": { "type": "string" } }),
            );
            props.insert(
                "deselect".into(),
                json!({ "type": "array", "items": { "type": "string" } }),
            );
            props.insert("as_table".into(), json!({ "type": "boolean" }));
            schema_obj(props, &["scope"])
        }
        "scan_junk" => {
            props.insert("categories".into(), json!({
                "type": "array", "uniqueItems": true, "minItems": 1, "maxItems": 4,
                "items": { "type": "string", "enum": ["system_junk", "ai_clutter", "mail_attachments", "trash_bins"] },
                "description": "Optional: the junk categories to scan; omit to scan all four."
            }));
            props.insert("groups".into(), json!({
                "type": "array", "uniqueItems": true, "minItems": 1, "maxItems": 16,
                "items": { "type": "string", "enum": [
                    "user_caches", "system_caches", "user_logs", "system_logs", "language_files",
                    "universal_binaries", "xcode_junk", "ios_backups", "document_versions",
                    "broken_login_items", "broken_preferences", "deleted_users",
                    "mail_attachments", "trash_bins", "ai_junk_files", "local_models"
                ] },
                "description": "Optional: only these groups of the categories."
            }));
            props.insert("apps".into(), json!({
                "type": "array", "uniqueItems": true, "minItems": 1, "maxItems": 10,
                "items": { "type": "string" },
                "description": "Optional: keep only these apps or AI tools (named as the user said it, or by bundle id)."
            }));
            props.insert(
                "items".into(),
                json!({
                    "type": "string", "enum": ["recommended", "all"],
                    "description": "Optional: recommended (default) or all."
                }),
            );
            props.insert("step".into(), json!({ "type": "integer" }));
            props.insert(
                "steps".into(),
                json!({ "type": "array", "items": { "type": "object" } }),
            );
            schema_with_perms(props, &[])
        }
        "scan_app_leftovers" => {
            props.insert("categories".into(), json!({
                "type": "array", "uniqueItems": true,
                "items": { "type": "string", "enum": ["app_leftovers", "installers", "app_leftovers_and_installers"] }
            }));
            props.insert(
                "apps".into(),
                json!({ "type": "array", "items": { "type": "string" } }),
            );
            props.insert(
                "files".into(),
                json!({ "type": "array", "items": { "type": "string" } }),
            );
            props.insert(
                "kinds".into(),
                json!({ "type": "array", "items": { "type": "string" } }),
            );
            props.insert(
                "items".into(),
                json!({ "type": "string", "enum": ["recommended", "all"] }),
            );
            props.insert("step".into(), json!({ "type": "integer" }));
            props.insert(
                "steps".into(),
                json!({ "type": "array", "items": { "type": "object" } }),
            );
            schema_with_perms(props, &[])
        }
        "scan_apps_32bit" => {
            props.insert(
                "items".into(),
                json!({ "type": "string", "enum": ["recommended", "all"] }),
            );
            props.insert("step".into(), json!({ "type": "integer" }));
            props.insert(
                "steps".into(),
                json!({ "type": "array", "items": { "type": "object" } }),
            );
            schema_with_perms(props, &[])
        }
        "scan_applications" => {
            props.insert(
                "apps".into(),
                json!({ "type": "array", "items": { "type": "string" } }),
            );
            props.insert("largest".into(), json!({ "type": "integer" }));
            props.insert("look_only".into(), json!({ "type": "boolean" }));
            props.insert("reset".into(), json!({ "type": "boolean" }));
            props.insert(
                "store".into(),
                json!({ "type": "string", "enum": ["app_store", "setapp", "steam", "battle_net"] }),
            );
            props.insert("suspicious".into(), json!({ "type": "boolean" }));
            props.insert("unused_for_months".into(), json!({ "type": "integer" }));
            props.insert("vendor".into(), json!({ "type": "string" }));
            props.insert("step".into(), json!({ "type": "integer" }));
            props.insert(
                "steps".into(),
                json!({ "type": "array", "items": { "type": "object" } }),
            );
            schema_with_perms(props, &[])
        }
        "scan_app_updates" => {
            props.insert(
                "apps".into(),
                json!({ "type": "array", "items": { "type": "string" } }),
            );
            props.insert("online".into(), json!({ "type": "boolean" }));
            props.insert("step".into(), json!({ "type": "integer" }));
            props.insert(
                "steps".into(),
                json!({ "type": "array", "items": { "type": "object" } }),
            );
            schema_with_perms(props, &[])
        }
        "scan_duplicates" => {
            props.insert("folder".into(), json!({ "type": "string" }));
            props.insert("created_within_days".into(), json!({ "type": "integer" }));
            props.insert("since_last_scan".into(), json!({ "type": "boolean" }));
            props.insert(
                "items".into(),
                json!({ "type": "string", "enum": ["recommended", "all"] }),
            );
            props.insert("step".into(), json!({ "type": "integer" }));
            props.insert(
                "steps".into(),
                json!({ "type": "array", "items": { "type": "object" } }),
            );
            schema_with_perms(props, &[])
        }
        "scan_purgeable_space" => {
            props.insert("step".into(), json!({ "type": "integer" }));
            props.insert(
                "steps".into(),
                json!({ "type": "array", "items": { "type": "object" } }),
            );
            schema_with_perms(props, &[])
        }
        "browse_scan" => {
            props.insert("scan_id".into(), json!({ "type": "string" }));
            props.insert("node_id".into(), json!({ "type": "string" }));
            props.insert("as_table".into(), json!({ "type": "boolean" }));
            schema_obj(props, &["scan_id"])
        }
        "select_items" => {
            props.insert("scan_id".into(), json!({ "type": "string" }));
            props.insert(
                "select".into(),
                json!({ "type": "array", "items": { "type": "string" } }),
            );
            props.insert(
                "deselect".into(),
                json!({ "type": "array", "items": { "type": "string" } }),
            );
            props.insert("recommended".into(), json!({ "type": "boolean" }));
            schema_obj(props, &["scan_id"])
        }
        "clean_up" => {
            props.insert("scan_id".into(), json!({ "type": "string" }));
            props.insert("selection_version".into(), json!({ "type": "string" }));
            schema_with_perms(props, &["scan_id", "selection_version"])
        }
        "move_items" => {
            props.insert("scan_id".into(), json!({ "type": "string" }));
            props.insert(
                "node_ids".into(),
                json!({ "type": "array", "items": { "type": "string" } }),
            );
            props.insert(
                "item_ids".into(),
                json!({ "type": "array", "items": { "type": "string" } }),
            );
            props.insert(
                "paths".into(),
                json!({ "type": "array", "items": { "type": "string" } }),
            );
            props.insert("selection_version".into(), json!({ "type": "string" }));
            props.insert("to".into(), json!({ "type": "string" }));
            schema_obj(props, &["to"])
        }
        "run_maintenance_tasks" => {
            props.insert(
                "tasks".into(),
                json!({ "type": "array", "items": { "type": "string" } }),
            );
            props.insert("list_id".into(), json!({ "type": "string" }));
            props.insert("step".into(), json!({ "type": "integer" }));
            props.insert(
                "steps".into(),
                json!({ "type": "array", "items": { "type": "object" } }),
            );
            schema_obj(props, &["tasks"])
        }
        "remove_performance_items" => {
            props.insert(
                "items".into(),
                json!({ "type": "array", "items": { "type": "string" } }),
            );
            props.insert("list_id".into(), json!({ "type": "string" }));
            props.insert("step".into(), json!({ "type": "integer" }));
            props.insert(
                "steps".into(),
                json!({ "type": "array", "items": { "type": "object" } }),
            );
            schema_obj(props, &["items"])
        }
        "open_nocruft" => {
            props.insert("screen".into(), json!({
                "type": "string", "enum": ["uninstall", "update", "protection", "performance", "cleanup"]
            }));
            schema_obj(props, &["screen"])
        }
        _ => schema_obj(props, &[]),
    }
}

fn render_scan_v2(stored: &StoredScan, home: &Path) -> Value {
    let cats: Vec<Value> = stored
        .session
        .roots
        .iter()
        .map(|r| tree_node_v2(r, "category"))
        .collect();
    let total_items: usize = stored
        .session
        .roots
        .iter()
        .map(|r| {
            if r.children.is_empty() {
                1
            } else {
                r.children.len()
            }
        })
        .sum();
    let mins = now_epoch().saturating_sub(stored.scanned_epoch_secs) / 60;

    let mut obj = Map::new();
    obj.insert("schema_version".into(), json!(2));
    obj.insert("kind".into(), json!("scan"));
    obj.insert("module".into(), json!(stored.module));
    obj.insert("scan_id".into(), json!(stored.session.scan_id));
    obj.insert(
        "scanned_at".into(),
        json!(epoch_iso(stored.scanned_epoch_secs)),
    );
    obj.insert("scanned_minutes_ago".into(), json!(mins));
    obj.insert(
        "total_size_bytes".into(),
        json!(stored.session.total_bytes()),
    );
    obj.insert(
        "selected_size_bytes".into(),
        json!(stored.session.total_selected_bytes()),
    );
    obj.insert("item_count".into(), json!(total_items));
    obj.insert("categories".into(), Value::Array(cats));
    let fda = has_full_disk_access(home);
    obj.insert(
        "permissions".into(),
        json!(if fda {
            Vec::<serde_json::Value>::new()
        } else {
            vec![json!({
                "key": "full_disk_access",
                "title": "Full Disk Access",
                "status": "required"
            })]
        }),
    );
    obj.insert(
        "confirmation".into(),
        build_confirmation_v2(&stored.session),
    );
    if let Some(af) = &stored.app_filters {
        obj.insert("app_filters".into(), af.clone());
    }
    Value::Object(obj)
}

fn render_level_v2(
    stored: &StoredScan,
    target_id: Option<&str>,
    as_table: bool,
) -> std::result::Result<Value, String> {
    let (node_val, breadcrumb, is_top) = match target_id {
        None => {
            let synthetic_root = ScanNode {
                id: format!("{}_root", stored.session.scan_id),
                title: "Scan Categories".into(),
                subtitle: None,
                category: ScanCategory::SystemJunk,
                group_key: String::new(),
                path: None,
                size_bytes: stored.session.total_bytes(),
                selected: if stored.session.total_selected_bytes() == stored.session.total_bytes() {
                    SelectionState::Selected
                } else if stored.session.total_selected_bytes() == 0 {
                    SelectionState::Deselected
                } else {
                    SelectionState::Mixed
                },
                can_be_selected: true,
                recommended: true,
                removal_action: RemovalAction::DeletePermanent,
                app_name: None,
                bundle_id: None,
                children: stored.session.roots.clone(),
            };
            (tree_node_v2(&synthetic_root, "category"), vec![], true)
        }
        Some(tid) => {
            let mut trail = Vec::new();
            let found = stored
                .session
                .roots
                .iter()
                .find_map(|r| find_node_with_trail(r, tid, "category", &mut trail))
                .ok_or_else(|| {
                    schema_error_json("node_not_found", &format!("unknown node_id: {tid}"))
                })?;
            (found, trail, false)
        }
    };

    let mut obj = Map::new();
    obj.insert("schema_version".into(), json!(2));
    obj.insert("kind".into(), json!("level"));
    obj.insert("module".into(), json!(stored.module));
    obj.insert("scan_id".into(), json!(stored.session.scan_id));
    obj.insert("node".into(), node_val);
    obj.insert("breadcrumb".into(), Value::Array(breadcrumb));
    obj.insert("is_top".into(), json!(is_top));
    obj.insert(
        "confirmation".into(),
        build_confirmation_v2(&stored.session),
    );
    if as_table {
        obj.insert("presentation".into(), json!("table"));
    }
    Ok(Value::Object(obj))
}

fn find_node_with_trail(
    node: &ScanNode,
    target_id: &str,
    level: &str,
    trail: &mut Vec<Value>,
) -> Option<Value> {
    if node.id == target_id {
        return Some(tree_node_v2(node, level));
    }
    for ch in &node.children {
        if let Some(found) = find_node_with_trail(ch, target_id, "row", trail) {
            trail.insert(
                0,
                json!({ "node_id": node.id, "title": node.title, "level": level }),
            );
            return Some(found);
        }
    }
    None
}

fn app_last_used_epoch(app_path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    if let Ok(c_path) = CString::new(app_path.as_os_str().as_bytes())
        && let Ok(c_name) = CString::new("com.apple.lastuseddate#PS")
    {
        let mut buf = [0u8; 16];
        let n = unsafe {
            libc::getxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
                0,
            )
        };
        if n >= 8 {
            let secs = u64::from_le_bytes(buf[..8].try_into().ok()?);
            if secs > 0 {
                return Some(secs);
            }
        }
    }

    // Require `kMDItemUseCount > 0` alongside `kMDItemLastUsedDate`: Spotlight
    // synthesizes `kMDItemLastUsedDate` from mtime when an app has no recorded usage.
    let mut cmd = std::process::Command::new("/usr/bin/mdls");
    cmd.args(["-name", "kMDItemLastUsedDate", "-name", "kMDItemUseCount"])
        .arg(app_path);
    let stdout = crate::protection::run_cmd_stdout_bounded_timeout(
        cmd,
        1024 * 1024,
        std::time::Duration::from_secs(5),
    )
    .ok()?;
    let raw = String::from_utf8_lossy(&stdout);
    let mut last_used = None;
    let mut use_count = 0u64;
    for line in raw.lines() {
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if key == "kMDItemLastUsedDate" {
            last_used = parse_mdls_last_used_epoch(val);
        } else if key == "kMDItemUseCount" {
            use_count = val.parse::<u64>().unwrap_or(0);
        }
    }
    if use_count == 0 {
        return None;
    }
    last_used
}

fn parse_mdls_last_used_epoch(raw: &str) -> Option<u64> {
    // Format from `mdls -raw -name kMDItemLastUsedDate`: `YYYY-MM-DD HH:MM:SS +0000`
    if raw.is_empty() || raw == "(null)" {
        return None;
    }
    let mut parts = raw.split_whitespace();
    let date_part = parts.next()?;
    let time_part = parts.next()?;
    let tz_part = parts.next().unwrap_or("+0000");

    let mut d = date_part.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: u32 = d.next()?.parse().ok()?;
    let day: u32 = d.next()?.parse().ok()?;

    let mut t = time_part.split(':');
    let hour: i64 = t.next()?.parse().ok()?;
    let minute: i64 = t.next()?.parse().ok()?;
    let second: i64 = t.next()?.parse().ok()?;

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let tz_offset_secs: i64 = if tz_part.len() == 5 {
        let sign = match &tz_part[..1] {
            "+" => 1i64,
            "-" => -1i64,
            _ => return None,
        };
        let tz_h: i64 = tz_part[1..3].parse().ok()?;
        let tz_m: i64 = tz_part[3..5].parse().ok()?;
        sign * (tz_h * 3600 + tz_m * 60)
    } else {
        0
    };

    // Howard Hinnant's days_from_civil (inverse of `civil_from_days`).
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;

    let epoch = days * 86_400 + hour * 3_600 + minute * 60 + second - tz_offset_secs;
    u64::try_from(epoch).ok()
}

fn parse_string_array(
    args: &Value,
    key: &str,
    require_non_empty: bool,
) -> std::result::Result<Vec<String>, String> {
    let Some(val) = args.get(key) else {
        return Ok(Vec::new());
    };
    let Some(arr) = val.as_array() else {
        return Err(schema_error_json(
            "invalid_request",
            &format!("{key} must be an array of strings"),
        ));
    };
    if require_non_empty && arr.is_empty() {
        return Err(schema_error_json(
            "invalid_request",
            &format!("{key} must not be empty"),
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for x in arr {
        let Some(s) = x.as_str() else {
            return Err(schema_error_json(
                "invalid_request",
                &format!("{key} must contain only strings"),
            ));
        };
        if s.trim().is_empty() {
            return Err(schema_error_json(
                "invalid_request",
                &format!("{key} entries must be non-empty strings"),
            ));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn filter_applications_for_mcp(
    ctx: &ScanContext,
    args: &Value,
) -> std::result::Result<(Vec<InstalledApp>, Option<Value>, bool), String> {
    let reset = args.get("reset").and_then(|v| v.as_bool()).unwrap_or(false);
    let look_only = args
        .get("look_only")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let wanted: Vec<String> = parse_string_array(args, "apps", true)?
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let mut installed = scan_installed_apps(ctx);
    let mut af = Map::new();
    if look_only {
        af.insert("look_only".into(), json!(true));
    }
    if args
        .get("suspicious")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        installed.retain(|a| a.vendor_warning.is_some());
        af.insert("suspicious".into(), json!(true));
    }
    if !wanted.is_empty() {
        installed.retain(|a| {
            let name = a.name.to_ascii_lowercase();
            let bid = a.bundle_id.to_ascii_lowercase();
            wanted.iter().any(|w| name.contains(w) || bid.contains(w))
        });
        af.insert("named_apps".into(), json!(true));
    }
    if let Some(store) = args.get("store").and_then(|v| v.as_str()) {
        let target = match store {
            "app_store" => Some(AppSource::AppStore),
            "setapp" => Some(AppSource::Setapp),
            "steam" => Some(AppSource::Steam),
            "battle_net" => Some(AppSource::BattleNet),
            _ => None,
        };
        if let Some(ts) = target {
            installed.retain(|a| a.source == ts);
            af.insert("store".into(), json!(store));
        }
    }
    if let Some(vendor) = args.get("vendor").and_then(|v| v.as_str()) {
        let v_lc = vendor.to_ascii_lowercase();
        installed.retain(|a| {
            a.bundle_id.to_ascii_lowercase().contains(&v_lc)
                || a.name.to_ascii_lowercase().contains(&v_lc)
        });
        af.insert("vendor".into(), json!(vendor));
    }
    if let Some(months) = args.get("unused_for_months").and_then(|v| v.as_u64()) {
        // Filter strictly by actual last-used metadata (`com.apple.lastuseddate#PS` /
        // Spotlight `kMDItemLastUsedDate`), never bundle modification (install/update) time.
        let cutoff = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            .saturating_sub(months.saturating_mul(30 * 86_400));
        installed.retain(|a| {
            app_last_used_epoch(&a.app_path)
                .map(|last_used| last_used <= cutoff)
                .unwrap_or(false)
        });
        af.insert("unused_for_months".into(), json!(months));
    }
    if let Some(n) = args.get("largest").and_then(|v| v.as_u64()) {
        installed.truncate(n as usize);
        af.insert("largest".into(), json!(n));
    }
    Ok((
        installed,
        if af.is_empty() {
            None
        } else {
            Some(Value::Object(af))
        },
        reset,
    ))
}

fn is_movable_app_bundle(node: &ScanNode) -> bool {
    node.children.is_empty()
        && node.category == ScanCategory::Applications
        && node.group_key == "app_bundle"
        && node
            .path
            .as_ref()
            .and_then(|p| p.extension())
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
}

fn mark_descendant_ids(node: &ScanNode, matched_ids: &mut HashSet<String>) {
    for child in &node.children {
        matched_ids.insert(child.id.clone());
        mark_descendant_ids(child, matched_ids);
    }
}

fn collect_app_bundle_sources(
    node: &ScanNode,
    sources: &mut Vec<(String, std::path::PathBuf, u64)>,
) {
    if node.children.is_empty() {
        if node.can_be_selected
            && is_movable_app_bundle(node)
            && let Some(p) = &node.path
        {
            sources.push((node.id.clone(), p.clone(), node.size_bytes));
        }
        return;
    }
    for child in &node.children {
        collect_app_bundle_sources(child, sources);
    }
}

fn collect_move_sources(
    node: &ScanNode,
    wanted_ids: &[String],
    sources: &mut Vec<(String, std::path::PathBuf, u64)>,
    failed: &mut Vec<String>,
    matched_ids: &mut HashSet<String>,
) {
    if wanted_ids.is_empty() {
        if node.children.is_empty() {
            if node.can_be_selected
                && node.selected == SelectionState::Selected
                && is_movable_app_bundle(node)
                && let Some(p) = &node.path
            {
                sources.push((node.id.clone(), p.clone(), node.size_bytes));
            }
        } else {
            for child in &node.children {
                collect_move_sources(child, wanted_ids, sources, failed, matched_ids);
            }
        }
        return;
    }
    if let Some(req_id) = wanted_ids.iter().find(|w| *w == &node.id) {
        matched_ids.insert(req_id.clone());
        if node.children.is_empty() {
            if node.can_be_selected
                && is_movable_app_bundle(node)
                && let Some(p) = &node.path
            {
                sources.push((node.id.clone(), p.clone(), node.size_bytes));
            } else {
                failed.push(req_id.clone());
            }
        } else {
            let before = sources.len();
            mark_descendant_ids(node, matched_ids);
            collect_app_bundle_sources(node, sources);
            if sources.len() == before {
                failed.push(req_id.clone());
            }
        }
        return;
    }
    for child in &node.children {
        collect_move_sources(child, wanted_ids, sources, failed, matched_ids);
    }
}

fn folder_owner_json(e: &FolderIntelEntry) -> Value {
    match &e.owner_name {
        Some(name) if name == "macOS" => json!({ "kind": "macos", "name": "macOS" }),
        Some(name) => json!({
            "kind": if e.owner_installed.unwrap_or(false) { "app" } else { "removed_app" },
            "name": name
        }),
        None => Value::Null,
    }
}

/// Builds the sibling-folder `related` list (same parent) and the `largest_parts`
/// list (largest direct subfolders) for `render_folder_v2`.
fn folder_relation_fields(
    e: &FolderIntelEntry,
    entries: &[FolderIntelEntry],
) -> (Vec<Value>, Vec<Value>) {
    let mut related: Vec<&FolderIntelEntry> = entries
        .iter()
        .filter(|other| other.folder_id != e.folder_id && other.path.parent() == e.path.parent())
        .collect();
    related.sort_by_key(|r| std::cmp::Reverse(r.size_bytes));
    related.truncate(5);
    let related_json: Vec<Value> = related
        .iter()
        .map(|r| {
            json!({
                "folder_id": r.folder_id,
                "name": r.name,
                "size_bytes": r.size_bytes,
                "kind": r.archetype.human_kind()
            })
        })
        .collect();

    let mut parts: Vec<&FolderIntelEntry> = entries
        .iter()
        .filter(|other| {
            other.path.parent() == Some(e.path.as_path()) && other.folder_id != e.folder_id
        })
        .collect();
    parts.sort_by_key(|r| std::cmp::Reverse(r.size_bytes));
    parts.truncate(5);
    let parts_json: Vec<Value> = parts
        .iter()
        .map(|r| {
            json!({
                "name": r.name,
                "size_bytes": r.size_bytes,
                "folder_id": r.folder_id
            })
        })
        .collect();
    (related_json, parts_json)
}

fn direct_file_totals(path: &Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let Ok(rd) = std::fs::read_dir(path) else {
        return (0, 0);
    };
    let mut count = 0u64;
    let mut size = 0u64;
    for ent in rd.flatten() {
        let Ok(meta) = std::fs::symlink_metadata(ent.path()) else {
            continue;
        };
        if meta.is_file() {
            count += 1;
            size = size.saturating_add(meta.blocks().saturating_mul(512));
        }
    }
    (count, size)
}

fn render_folder_v2(
    ref_idx: usize,
    e: &FolderIntelEntry,
    entries: &[FolderIntelEntry],
    include_children: bool,
) -> Value {
    let (related, largest_parts) = folder_relation_fields(e, entries);
    let mut known_kids: Vec<&FolderIntelEntry> = entries
        .iter()
        .filter(|other| other.path.parent() == Some(e.path.as_path()) && other.folder_id != e.folder_id)
        .collect();
    known_kids.sort_by_key(|r| std::cmp::Reverse(r.size_bytes));
    let children: Vec<Value> = if include_children {
        known_kids
            .iter()
            .map(|r| {
                json!({
                    "folder_id": r.folder_id,
                    "name": r.name,
                    "size_bytes": r.size_bytes,
                    "kind": r.archetype.human_kind()
                })
            })
            .collect()
    } else {
        Vec::new()
    };
    let (other_count, other_size) = if include_children {
        (0u64, 0u64)
    } else {
        let rest: Vec<&FolderIntelEntry> = known_kids.iter().skip(5).copied().collect();
        let count = rest.len() as u64;
        let size = rest
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
        (count, size)
    };
    let (direct_count, direct_size) = direct_file_totals(&e.path);
    json!({
        "reference_index": ref_idx,
        "status": "described",
        "not_covered_reason": Value::Null,
        "folder_id": e.folder_id,
        "name": e.name,
        "kind": e.archetype.human_kind(),
        "size_bytes": e.size_bytes,
        "file_count": e.file_count,
        "largest_file_bytes": e.largest_file_bytes,
        "activity": [{
            "days_ago_from": 0,
            "days_ago_to": 7,
            "writes": e.writes_7d,
            "deletes": e.deletes_7d,
            "bytes_written": e.bytes_written_7d
        }],
        "quiet": e.quiet_label(),
        "confidence": e.confidence,
        "owner": folder_owner_json(e),
        "related": related,
        "file_types": e.file_types,
        "oldest_file_date": epoch_iso(e.oldest_mtime_secs),
        "newest_file_date": epoch_iso(e.newest_mtime_secs),
        "subfolder_count": e.subfolder_count,
        "largest_parts": largest_parts,
        "children": children,
        "other_children": { "count": other_count, "size_bytes": other_size },
        "direct_files": { "count": direct_count, "size_bytes": direct_size },
        "partial": false
    })
}

fn render_not_found_folder_v2(ref_idx: usize, name: &str) -> Value {
    json!({
        "reference_index": ref_idx,
        "status": "not_found",
        "not_covered_reason": Value::Null,
        "folder_id": Value::Null,
        "name": name,
        "kind": Value::Null,
        "size_bytes": Value::Null,
        "file_count": Value::Null,
        "largest_file_bytes": Value::Null,
        "activity": [],
        "quiet": "",
        "confidence": Value::Null,
        "owner": Value::Null,
        "related": [],
        "file_types": Value::Null,
        "oldest_file_date": Value::Null,
        "newest_file_date": Value::Null,
        "subfolder_count": Value::Null,
        "largest_parts": [],
        "children": [],
        "other_children": Value::Null,
        "direct_files": Value::Null,
        "partial": Value::Null
    })
}

fn render_mac_profile_v2(
    entries: &[FolderIntelEntry],
    prof: &crate::folder_intel::MacProfileReport,
) -> Value {
    let total = prof.total_indexed_bytes.max(1);
    let mut groups = Vec::new();
    for (arch_key, arch_label) in [
        ("hot_workspace", "Active working folders"),
        ("config_store", "App settings and data"),
        ("dormant_store", "Stored files that rarely change"),
        ("cleanup_churn", "Caches and temporary files"),
        ("large_store", "Large storage"),
        ("warm_regular", "Regular folders"),
    ] {
        let matching: Vec<&FolderIntelEntry> = entries
            .iter()
            .filter(|e| e.archetype.as_str() == arch_key)
            .collect();
        if matching.is_empty() {
            continue;
        }
        let sz: u64 = matching.iter().map(|e| e.size_bytes).sum();
        let folders: Vec<Value> = matching
            .iter()
            .take(5)
            .map(|e| {
                json!({
                    "folder_id": e.folder_id,
                    "name": e.name,
                    "parent_name": e.parent_name.clone().unwrap_or_default(),
                    "size_bytes": e.size_bytes,
                    "quiet_days": e.days_quiet,
                    "owner": folder_owner_json(e)
                })
            })
            .collect();
        groups.push(json!({
            "key": arch_key,
            "label": arch_label,
            "size_bytes": sz,
            "folder_count": matching.len(),
            "share_percent": (sz * 100) / total,
            "folders": folders
        }));
    }

    let fp = get_app_footprint(entries);
    let listed_apps: Vec<&crate::folder_intel::AppFootprintSummary> = fp.iter().take(10).collect();
    let apps: Vec<Value> = listed_apps
        .iter()
        .map(|a| {
            json!({
                "name": a.owner,
                "size_bytes": a.total_bytes,
                "folder_count": a.folder_ids.len()
            })
        })
        .collect();
    let other_apps_listed: Vec<&crate::folder_intel::AppFootprintSummary> =
        fp.iter().skip(10).collect();
    let other_apps_size: u64 = other_apps_listed.iter().map(|a| a.total_bytes).sum();

    let grouped_bytes: u64 = groups
        .iter()
        .filter_map(|g| g.get("size_bytes").and_then(|v| v.as_u64()))
        .sum();
    let other_groups_listed: Vec<&FolderIntelEntry> = entries
        .iter()
        .filter(|e| {
            !matches!(
                e.archetype.as_str(),
                "hot_workspace"
                    | "config_store"
                    | "dormant_store"
                    | "cleanup_churn"
                    | "large_store"
                    | "warm_regular"
            )
        })
        .collect();
    let other_groups_size: u64 = other_groups_listed.iter().map(|e| e.size_bytes).sum();
    let covered = prof
        .total_indexed_bytes
        .max(grouped_bytes + other_groups_size);

    json!({
        "schema_version": 2,
        "kind": "profile",
        "covered_size_bytes": covered,
        "covered_file_count": prof.total_file_count,
        "uncounted_size_bytes": prof.total_indexed_bytes.saturating_sub(grouped_bytes + other_groups_size),
        "observed_days": prof.observed_days,
        "grouping": "folder_kind",
        "groups": groups,
        "other_groups": { "count": other_groups_listed.len(), "size_bytes": other_groups_size },
        "apps": apps,
        "other_apps": { "count": other_apps_listed.len(), "size_bytes": other_apps_size },
        "file_types": prof.file_types
    })
}

fn render_dormant_space_v2(
    all: &[FolderIntelEntry],
    dormant: &[FolderIntelEntry],
    min_mb: u64,
    observed_days: u64,
) -> Value {
    let covered: u64 = all.iter().map(|e| e.size_bytes).sum();
    let dorm_sum: u64 = dormant.iter().map(|e| e.size_bytes).sum();
    let other_dormant: Vec<&FolderIntelEntry> = dormant.iter().skip(20).collect();
    let other_dormant_size: u64 = other_dormant.iter().map(|e| e.size_bytes).sum();
    let folders: Vec<Value> = dormant
        .iter()
        .take(20)
        .map(|e| {
            json!({
                "folder_id": e.folder_id,
                "name": e.name,
                "parent_name": e.parent_name,
                "size_bytes": e.size_bytes,
                "file_count": e.file_count,
                "quiet_days": e.days_quiet,
                "quiet": e.quiet_label(),
                "kind": e.archetype.human_kind(),
                "owner": folder_owner_json(e),
                "confidence": e.confidence,
                "related": [],
                "subfolders": { "dormant": 0, "total": e.subfolder_count }
            })
        })
        .collect();
    json!({
        "schema_version": 2,
        "kind": "dormant_space",
        "min_size_bytes": min_mb.saturating_mul(1_000_000),
        "covered_size_bytes": covered,
        "uncounted_size_bytes": 0,
        "observed_days": observed_days,
        "total": { "count": dormant.len(), "size_bytes": dorm_sum },
        "folders": folders,
        "other_folders": { "count": other_dormant.len(), "size_bytes": other_dormant_size }
    })
}

fn render_recent_changes_v2(
    all: &[FolderIntelEntry],
    recent: &[FolderIntelEntry],
    days: u64,
    observed_days: u64,
) -> Value {
    let covered: u64 = all.iter().map(|e| e.size_bytes).sum();
    let bw_sum: u64 = recent.iter().map(|e| e.bytes_written_7d).sum();
    let other_recent: Vec<&FolderIntelEntry> = recent.iter().skip(20).collect();
    let other_recent_bytes: u64 = other_recent.iter().map(|e| e.bytes_written_7d).sum();
    let folders: Vec<Value> = recent
        .iter()
        .take(20)
        .map(|e| {
            json!({
                "folder_id": e.folder_id,
                "name": e.name,
                "parent_name": e.parent_name,
                "bytes_written": e.bytes_written_7d,
                "writes": e.writes_7d,
                "deletes": e.deletes_7d,
                "size_bytes": e.size_bytes,
                "quiet_days": e.days_quiet,
                "kind": e.archetype.human_kind(),
                "owner": folder_owner_json(e),
                "related": []
            })
        })
        .collect();
    json!({
        "schema_version": 2,
        "kind": "recent_changes",
        "days": days,
        "observed_days": observed_days,
        "covered_size_bytes": covered,
        "uncounted_size_bytes": 0,
        "total": { "count": recent.len(), "bytes_written": bw_sum },
        "folders": folders,
        "other_folders": { "count": other_recent.len(), "bytes_written": other_recent_bytes }
    })
}

fn render_app_footprint_v2(
    all: &[FolderIntelEntry],
    fp: &[crate::folder_intel::AppFootprintSummary],
) -> Value {
    let covered: u64 = all.iter().map(|e| e.size_bytes).sum();
    let mut owners = Vec::new();
    let (mut macos_cnt, mut macos_bytes) = (0usize, 0u64);
    for a in fp {
        if a.owner == "macOS" {
            macos_cnt += a.folder_ids.len();
            macos_bytes = macos_bytes.saturating_add(a.total_bytes);
            continue;
        }
        let owned_folders: Vec<Value> = all
            .iter()
            .filter(|e| a.folder_ids.contains(&e.folder_id))
            .map(|e| {
                json!({
                    "folder_id": e.folder_id,
                    "name": e.name,
                    "parent_name": e.parent_name,
                    "size_bytes": e.size_bytes,
                    "kind": e.archetype.human_kind()
                })
            })
            .collect();
        owners.push(json!({
            "kind": if a.installed { "app" } else { "removed_app" },
            "name": a.owner,
            "bundle_id": a.bundle_id,
            "size_bytes": a.total_bytes,
            "folder_count": a.folder_ids.len(),
            "last_activity_date": Value::Null,
            "folders": owned_folders,
            "related": []
        }));
    }
    // Limit the returned owner list to the top 20 and report the rest.
    let other_owners = if owners.len() > 20 {
        let rest: Vec<Value> = owners.split_off(20);
        let rest_size: u64 = rest
            .iter()
            .filter_map(|o| o.get("size_bytes").and_then(|v| v.as_u64()))
            .sum();
        json!({ "count": rest.len(), "size_bytes": rest_size })
    } else {
        json!({ "count": 0, "size_bytes": 0 })
    };
    let unowned: Vec<&FolderIntelEntry> = all.iter().filter(|e| e.owner_name.is_none()).collect();
    let unowned_bytes: u64 = unowned.iter().map(|e| e.size_bytes).sum();

    json!({
        "schema_version": 2,
        "kind": "app_footprint",
        "covered_size_bytes": covered,
        "uncounted_size_bytes": 0,
        "owners": owners,
        "other_owners": other_owners,
        "macos": { "count": macos_cnt, "size_bytes": macos_bytes },
        "owner_not_sure": { "count": unowned.len(), "size_bytes": unowned_bytes }
    })
}

/// Parses `sfltool dumpbtm` output for user login items (`Type: login item`).
/// Returns (name, bundle_identifier, path) tuples.
fn parse_login_items(dump: &str) -> Vec<Value> {
    crate::scanners::junk::parse_btm_records(dump)
        .into_iter()
        .filter(|rec| rec.kind.as_deref().is_some_and(|k| k.starts_with("login item")))
        .map(|rec| {
            let n = rec.name.unwrap_or_else(|| "Login Item".into());
            let d = rec.disposition.unwrap_or_default();
            json!({
                "id": rec.bundle_id.clone().unwrap_or_else(|| n.clone()),
                "name": n,
                "identifier": rec.bundle_id.clone().unwrap_or_default(),
                "bundle_id": rec.bundle_id,
                "path": rec.url,
                "state": if d.contains("enabled") { "enabled" } else { "disabled" },
                "kind": "login_item"
            })
        })
        .collect()
}

fn json_contains_query(value: &Value, query: &str) -> bool {
    match value {
        Value::String(s) => s.to_ascii_lowercase().contains(query),
        Value::Array(a) => a.iter().any(|v| json_contains_query(v, query)),
        Value::Object(o) => o.values().any(|v| json_contains_query(v, query)),
        _ => false,
    }
}

fn render_performance_v2(
    scope: &str,
    items: &[crate::optimize::PerformanceItem],
    mount: &Path,
    query: Option<&str>,
    selected_ids: &[String],
    as_table: bool,
) -> Value {
    let ds = get_disk_space(mount).ok();
    let purge_bytes = ds.as_ref().map(|d| d.purgeable_bytes).unwrap_or(0);
    let mut tasks = json!([
        { "key": "flush_dns_cache", "title": "Flush DNS Cache", "applies": true, "recommended": true, "needs": ["helper"] },
        { "key": "free_up_purgeable_space", "title": "Free Up Purgeable Space", "applies": true, "recommended": true, "estimated_bytes": purge_bytes },
        { "key": "reindex_spotlight", "title": "Reindex Spotlight", "applies": true, "recommended": true, "needs": ["helper"] },
        { "key": "repair_disk_permissions", "title": "Repair Disk Permissions", "applies": true, "recommended": true, "needs": ["helper"] },
        { "key": "speed_up_mail", "title": "Speed Up Mail", "applies": true, "recommended": true },
        { "key": "free_up_ram", "title": "Free Up RAM", "applies": true, "recommended": true },
        { "key": "thin_local_snapshots", "title": "Thin Time Machine Snapshots", "applies": true, "recommended": false, "needs": ["helper"] }
    ]);
    if let Some(q) = query
        && let Some(arr) = tasks.as_array()
    {
        tasks = Value::Array(
            arr.iter()
                .filter(|t| json_contains_query(t, q))
                .cloned()
                .collect(),
        );
    }
    let mut bg_items: Vec<Value> = items
        .iter()
        .map(|i| {
            let mut obj = Map::new();
            obj.insert("id".into(), json!(i.id));
            obj.insert("name".into(), json!(i.name));
            obj.insert("identifier".into(), json!(i.identifier));
            if let Some(lbl) = &i.label {
                obj.insert("label".into(), json!(lbl));
            }
            obj.insert("path".into(), json!(i.path.to_string_lossy()));
            obj.insert("state".into(), json!(i.state));
            obj.insert("is_mdm_managed".into(), json!(i.is_mdm_managed));
            if i.needs_helper {
                obj.insert("needs".into(), json!(["helper"]));
            }
            if let Some(prog) = &i.program {
                obj.insert("launch".into(), json!({ "program": prog }));
            }
            Value::Object(obj)
        })
        .collect();

    let mut obj = Map::new();
    obj.insert("schema_version".into(), json!(2));
    obj.insert("kind".into(), json!("performance"));
    obj.insert("list_id".into(), json!("perf_1"));
    obj.insert("listed_at".into(), json!(epoch_iso(now_epoch())));
    obj.insert("scope".into(), json!(scope));
    obj.insert("selected_ids".into(), json!(selected_ids));
    if matches!(scope, "all" | "maintenance_tasks") {
        obj.insert("maintenance_tasks".into(), tasks.clone());
    }
    let mut login_items = if matches!(scope, "all" | "login_items") {
        let mut cmd = std::process::Command::new("/usr/bin/sfltool");
        cmd.arg("dumpbtm");
        crate::protection::run_cmd_stdout_bounded_timeout(
            cmd,
            16 * 1024 * 1024,
            std::time::Duration::from_secs(15),
        )
        .ok()
        .map(|stdout| parse_login_items(&String::from_utf8_lossy(&stdout)))
        .unwrap_or_default()
    } else {
        Vec::new()
    };
    if let Some(q) = query {
        bg_items.retain(|v| json_contains_query(v, q));
        login_items.retain(|v| json_contains_query(v, q));
    }
    let include_tasks = matches!(scope, "all" | "maintenance_tasks");
    let include_bg = matches!(scope, "all" | "background_items");
    let include_login = matches!(scope, "all" | "login_items");
    let recommended_task_count = if include_tasks {
        tasks
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter(|t| t.get("recommended").and_then(|v| v.as_bool()) == Some(true))
                    .count()
            })
            .unwrap_or(0)
    } else {
        0
    };
    obj.insert(
        "summary".into(),
        json!({
            "recommended_task_count": recommended_task_count,
            "login_item_count": if include_login { login_items.len() } else { 0 },
            "background_item_count": if include_bg { bg_items.len() } else { 0 }
        }),
    );
    if as_table {
        obj.insert("presentation".into(), json!("table"));
    }
    if include_bg {
        obj.insert("background_items".into(), Value::Array(bg_items));
    }
    if include_login {
        obj.insert("login_items".into(), Value::Array(login_items));
    }
    Value::Object(obj)
}

fn maintenance_task_key(t: MaintenanceTask) -> &'static str {
    match t {
        MaintenanceTask::FlushDnsCache => "flush_dns_cache",
        MaintenanceTask::FreeUpPurgeableSpace => "free_up_purgeable_space",
        MaintenanceTask::ReindexSpotlight => "reindex_spotlight",
        MaintenanceTask::RepairDiskPermissions => "repair_disk_permissions",
        MaintenanceTask::SpeedUpMail => "speed_up_mail",
        MaintenanceTask::FreeUpRam => "free_up_ram",
        MaintenanceTask::RunPeriodicScripts => "run_periodic_scripts",
        MaintenanceTask::ThinLocalSnapshots => "thin_local_snapshots",
    }
}

fn maintenance_task_title(t: MaintenanceTask) -> &'static str {
    match t {
        MaintenanceTask::FlushDnsCache => "Flush DNS Cache",
        MaintenanceTask::FreeUpPurgeableSpace => "Free Up Purgeable Space",
        MaintenanceTask::ReindexSpotlight => "Reindex Spotlight",
        MaintenanceTask::RepairDiskPermissions => "Repair Disk Permissions",
        MaintenanceTask::SpeedUpMail => "Speed Up Mail",
        MaintenanceTask::FreeUpRam => "Free Up RAM",
        MaintenanceTask::RunPeriodicScripts => "Run Maintenance Scripts",
        MaintenanceTask::ThinLocalSnapshots => "Thin Time Machine Snapshots",
    }
}

/// Maximum JSON-RPC request line accepted on stdio (1 MiB).
const MAX_REQUEST_LINE_BYTES: usize = 1024 * 1024;

enum ReadLine {
    Eof,
    Line(String),
    TooLong,
    InvalidUtf8,
}

/// Reads one newline-terminated line, draining an oversized line instead of buffering it.
fn read_request_line<R: io::BufRead>(reader: &mut R) -> io::Result<ReadLine> {
    let mut buf = Vec::new();
    let mut too_long = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            break;
        }
        let (chunk, found_newline) = match available.iter().position(|&b| b == b'\n') {
            Some(i) => (&available[..=i], true),
            None => (available, false),
        };
        if !too_long {
            if buf.len() + chunk.len() > MAX_REQUEST_LINE_BYTES {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(chunk);
            }
        }
        let consumed = chunk.len();
        reader.consume(consumed);
        if found_newline {
            break;
        }
    }
    if too_long {
        return Ok(ReadLine::TooLong);
    }
    if buf.is_empty() {
        return Ok(ReadLine::Eof);
    }
    match String::from_utf8(buf) {
        Ok(line) => Ok(ReadLine::Line(line)),
        Err(_) => Ok(ReadLine::InvalidUtf8),
    }
}

fn parse_request(line: &str) -> Result<Value, Value> {
    serde_json::from_str::<Value>(line).map_err(|_| {
        json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": { "code": -32700, "message": "Parse error" }
        })
    })
}

/// Runs the JSON-RPC 2.0 `--stdio` MCP server loop.
pub fn run_stdio_server(dry_run: bool, agent_sock: Option<std::path::PathBuf>) -> io::Result<()> {
    let db = StateDb::open(&StateDb::default_path())
        .map_err(|e| io::Error::other(format!("failed to open state db: {e}")))?;
    let ignore = db
        .load_matcher()
        .map_err(|e| io::Error::other(format!("failed to load ignore list: {e}")))?;
    let move_to_trash_default = db
        .load_preferences()
        .map_err(|e| io::Error::other(format!("failed to load preferences: {e}")))?
        .move_to_trash_default;
    let mut ctx = ScanContext::system_default(ignore);
    ctx.move_to_trash_default = move_to_trash_default;
    let mut engine = McpEngine::new(ctx, dry_run);
    engine.agent_sock = agent_sock;

    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout();

    loop {
        let line = match read_request_line(&mut stdin)? {
            ReadLine::Eof => break,
            ReadLine::TooLong => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32600, "message": "Request too large" }
                });
                writeln!(stdout, "{err}")?;
                stdout.flush()?;
                continue;
            }
            ReadLine::InvalidUtf8 => {
                let err = parse_request("").unwrap_err();
                writeln!(stdout, "{err}")?;
                stdout.flush()?;
                continue;
            }
            ReadLine::Line(line) => line,
        };
        if line.trim().is_empty() {
            continue;
        }
        let req = match parse_request(&line) {
            Ok(req) => req,
            Err(err) => {
                writeln!(stdout, "{err}")?;
                stdout.flush()?;
                continue;
            }
        };
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");

        let resp = match method {
            "initialize" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "nocruft", "version": env!("CARGO_PKG_VERSION") }
                }
            })),
            "notifications/initialized" => None,
            "tools/list" => {
                let tools: Vec<Value> = MCP_TOOL_NAMES
                    .iter()
                    .map(|n| {
                        json!({
                            "name": n,
                            "description": tool_description(n),
                            "inputSchema": tool_input_schema(n)
                        })
                    })
                    .collect();
                Some(json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": tools } }))
            }
            "tools/call" => {
                let params = req.get("params").cloned().unwrap_or(Value::Null);
                let tool = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                match engine.call_tool(tool, &args) {
                    Ok(val) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": val.to_string() }]
                        }
                    })),
                    Err(err) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": true,
                            "content": [{ "type": "text", "text": err }]
                        }
                    })),
                }
            }
            _ => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": "method not found" }
            })),
        };

        if let Some(r) = resp {
            writeln!(stdout, "{r}")?;
            stdout.flush()?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kb::IgnoreMatcher;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn malformed_json_produces_parse_error_response() {
        let err = parse_request("{not json").unwrap_err();
        assert_eq!(err["jsonrpc"], "2.0");
        assert_eq!(err["id"], Value::Null);
        assert_eq!(err["error"]["code"], -32700);
        assert_eq!(err["error"]["message"], "Parse error");

        assert!(parse_request(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).is_ok());
    }

    #[test]
    fn bounded_line_reader_limits_size_and_resyncs() {
        let mut input = io::Cursor::new(b"{\"a\":1}\n".to_vec());
        assert!(
            matches!(read_request_line(&mut input).unwrap(), ReadLine::Line(l) if l == "{\"a\":1}\n")
        );

        let huge = vec![b'x'; MAX_REQUEST_LINE_BYTES + 10];
        let mut data = huge;
        data.extend_from_slice(b"\n{\"ok\":true}\n");
        let mut input = io::Cursor::new(data);
        assert!(matches!(
            read_request_line(&mut input).unwrap(),
            ReadLine::TooLong
        ));
        assert!(
            matches!(read_request_line(&mut input).unwrap(), ReadLine::Line(l) if l.trim() == "{\"ok\":true}")
        );
        assert!(matches!(
            read_request_line(&mut input).unwrap(),
            ReadLine::Eof
        ));

        let mut input = io::Cursor::new(vec![0xff, b'\n']);
        assert!(matches!(
            read_request_line(&mut input).unwrap(),
            ReadLine::InvalidUtf8
        ));
    }

    #[test]
    fn mcp_tools_list_exposes_real_schemas_and_args_are_honoured() {
        for name in MCP_TOOL_NAMES {
            let schema = tool_input_schema(name);
            assert_eq!(schema["type"], "object", "{name}");
            assert!(schema["properties"].is_object(), "{name}");
            assert_eq!(schema["additionalProperties"], json!(false), "{name}");
            assert!(
                !schema["properties"]
                    .as_object()
                    .unwrap()
                    .contains_key("additionalProperties"),
                "{name}"
            );
            assert!(!tool_description(name).is_empty(), "{name}");
        }
        // required lists match the shipped manifest summary
        assert_eq!(
            tool_input_schema("browse_scan")["required"],
            json!(["scan_id"])
        );
        assert_eq!(
            tool_input_schema("clean_up")["required"],
            json!(["scan_id", "selection_version"])
        );
        assert_eq!(
            tool_input_schema("move_items")["required"],
            json!(["to"])
        );
        assert_eq!(
            tool_input_schema("run_maintenance_tasks")["required"],
            json!(["tasks"])
        );
        assert_eq!(
            tool_input_schema("remove_performance_items")["required"],
            json!(["items"])
        );
        assert_eq!(
            tool_input_schema("open_nocruft")["required"],
            json!(["screen"])
        );
        assert_eq!(
            tool_input_schema("get_performance")["required"],
            json!(["scope"])
        );
        assert_eq!(
            tool_input_schema("describe_folders")["required"],
            json!(["folders"])
        );
        // enum exists for scan_junk categories and groups
        let junk = tool_input_schema("scan_junk");
        assert!(junk["properties"]["categories"]["items"]["enum"].is_array());
        assert!(junk["properties"]["groups"]["items"]["enum"].is_array());
        assert_eq!(
            junk["properties"]["items"]["enum"],
            json!(["recommended", "all"])
        );
    }

    #[test]
    fn mcp_honours_performance_query_select_and_table_flag() {
        let dir = tempdir().unwrap();
        let mut engine = McpEngine::new(
            ScanContext::for_root(dir.path(), IgnoreMatcher::default()),
            true,
        );
        let out = engine
            .call_tool(
                "get_performance",
                &json!({
                    "scope": "maintenance_tasks",
                    "query": "dns",
                    "select": ["flush_dns_cache", "skip_me"],
                    "deselect": ["skip_me"],
                    "as_table": true
                }),
            )
            .unwrap();
        assert_eq!(out["presentation"], "table");
        assert_eq!(out["selected_ids"], json!(["flush_dns_cache"]));
        let tasks = out["maintenance_tasks"].as_array().unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0]["key"], "flush_dns_cache");

        let mut roots = vec![ScanNode::leaf(
            ScanCategory::AppLeftovers,
            "app_leftovers",
            "com.foo.bar [Containers]",
            std::path::PathBuf::from("/tmp/com.foo.bar"),
            10,
            true,
        )];
        filter_roots_by_terms(&mut roots, &["foo".into()], true);
        assert_eq!(roots.len(), 1);
        filter_roots_by_terms(&mut roots, &["missing".into()], true);
        assert!(roots.is_empty());
    }

    #[test]
    fn scan_junk_honours_categories_filter() {
        let dir = tempdir().unwrap();
        let cache = dir.path().join("Library/Caches/com.demo.app");
        fs::create_dir_all(&cache).unwrap();
        fs::write(cache.join("junk.tmp"), vec![1u8; 4096]).unwrap();
        let mut engine = McpEngine::new(
            ScanContext::for_root(dir.path(), IgnoreMatcher::default()),
            true,
        );
        let scan = engine
            .call_tool("scan_junk", &json!({ "categories": ["trash_bins"] }))
            .unwrap();
        // No trash bin items exist -> no roots (caches excluded by category filter).
        let cats = scan["categories"].as_array().unwrap();
        assert!(
            cats.iter()
                .all(|c| c["title"].as_str().unwrap_or("") != "User Cache Files")
        );
    }

    #[test]
    fn mcp_enforces_24_tools_and_selection_version_guard() {
        assert_eq!(MCP_TOOL_NAMES.len(), 24);
        let dir = tempdir().unwrap();
        let cache = dir.path().join("Library/Caches/com.demo.app");
        fs::create_dir_all(&cache).unwrap();
        fs::write(cache.join("junk.tmp"), vec![1u8; 4096]).unwrap();

        let mut engine = McpEngine::new(
            ScanContext::for_root(dir.path(), IgnoreMatcher::default()),
            true,
        );

        let scan = engine.call_tool("scan_junk", &json!({})).unwrap();
        assert_eq!(scan["schema_version"], 2);
        assert_eq!(scan["kind"], "scan");
        let scan_id = scan["scan_id"].as_str().unwrap().to_string();
        assert_eq!(scan["confirmation"]["selection_version"], "1");

        // Mutating selection bumps selection_version -> stale clean_up fails with ResultSchemaV2 error.
        let node_id = scan["categories"][0]["node_id"]
            .as_str()
            .unwrap()
            .to_string();
        let updated = engine
            .call_tool(
                "select_items",
                &json!({ "scan_id": scan_id, "deselect": [node_id] }),
            )
            .unwrap();
        assert_eq!(updated["confirmation"]["selection_version"], "2");

        let stale = engine.call_tool(
            "clean_up",
            &json!({ "scan_id": scan_id, "selection_version": "1" }),
        );
        let err_val: Value = serde_json::from_str(&stale.unwrap_err()).unwrap();
        assert_eq!(err_val["kind"], "error");
        assert_eq!(err_val["code"], "selection_changed");
    }

    #[test]
    fn clean_up_consumes_scan_and_move_items_restricts_inputs() {
        let dir = tempdir().unwrap();
        let cache = dir.path().join("Library/Caches/com.demo.app");
        fs::create_dir_all(&cache).unwrap();
        fs::write(cache.join("junk.tmp"), vec![1u8; 4096]).unwrap();
        let mut engine = McpEngine::new(
            ScanContext::for_root(dir.path(), IgnoreMatcher::default()),
            true,
        );
        let scan = engine.call_tool("scan_junk", &json!({})).unwrap();
        let scan_id = scan["scan_id"].as_str().unwrap().to_string();
        let ver = scan["confirmation"]["selection_version"]
            .as_str()
            .unwrap()
            .to_string();
        let first = engine
            .call_tool(
                "clean_up",
                &json!({ "scan_id": scan_id, "selection_version": ver }),
            )
            .unwrap();
        assert_eq!(first["kind"], "clean");
        let second = engine.call_tool(
            "clean_up",
            &json!({ "scan_id": scan_id, "selection_version": ver }),
        );
        assert!(second.unwrap_err().contains("scan_not_found"));

        let doc = dir.path().join("Documents/note.txt");
        fs::create_dir_all(doc.parent().unwrap()).unwrap();
        fs::write(&doc, b"x").unwrap();
        let err = engine
            .call_tool(
                "move_items",
                &json!({ "paths": [doc.to_string_lossy()], "to": "applications" }),
            )
            .unwrap_err();
        assert!(err.contains("~/.Trash"), "err={err}");
        let trashed = dir.path().join(".Trash/Demo.app/Contents");
        fs::create_dir_all(&trashed).unwrap();
        let src_app = dir.path().join(".Trash/Demo.app");
        let err2 = engine
            .call_tool(
                "move_items",
                &json!({ "paths": [src_app.to_string_lossy()], "to": "/tmp" }),
            )
            .unwrap_err();
        assert!(err2.contains("applications"), "err={err2}");

        let dup_err = engine
            .call_tool("scan_duplicates", &json!({ "folder": "/" }))
            .unwrap_err();
        assert!(dup_err.contains("unsupported_folder"), "err={dup_err}");
    }

    #[test]
    fn move_items_restores_app_from_trash_and_guards_existing_destination() {
        let dir = tempdir().unwrap();
        let trashed = dir.path().join(".Trash/Demo.app/Contents");
        fs::create_dir_all(&trashed).unwrap();
        fs::write(trashed.join("Info.plist"), b"plist").unwrap();

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let mut engine = McpEngine::new(ctx, false);
        let src_app = dir.path().join(".Trash/Demo.app");

        let moved = engine
            .call_tool(
                "move_items",
                &json!({ "paths": [src_app.to_string_lossy()], "to": "applications" }),
            )
            .unwrap();
        assert_eq!(moved["kind"], "clean");
        assert_eq!(moved["outcomes"].as_array().unwrap().len(), 1);
        let dst = dir.path().join("Applications/Demo.app");
        assert!(dst.exists());
        assert!(!src_app.exists());

        // Attempting to overwrite an existing destination records failed_node_ids without overwriting.
        fs::create_dir_all(src_app.join("Contents")).unwrap();
        let conflict = engine
            .call_tool(
                "move_items",
                &json!({ "paths": [src_app.to_string_lossy()], "to": "applications" }),
            )
            .unwrap();
        assert_eq!(conflict["failed_node_ids"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn move_items_rejects_non_app_sources() {
        let dir = tempdir().unwrap();
        let cache = dir.path().join("Library/Caches/com.demo.app");
        fs::create_dir_all(&cache).unwrap();
        fs::write(cache.join("junk.tmp"), vec![1u8; 4096]).unwrap();
        let mut engine = McpEngine::new(
            ScanContext::for_root(dir.path(), IgnoreMatcher::default()),
            false,
        );
        let scan = engine.call_tool("scan_junk", &json!({})).unwrap();
        let scan_id = scan["scan_id"].as_str().unwrap();
        let cache_group = scan["categories"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["title"] == "User Cache Files")
            .unwrap();
        let leaf_id = cache_group["children"][0]["node_id"]
            .as_str()
            .unwrap()
            .to_string();
        let res = engine
            .call_tool(
                "move_items",
                &json!({
                    "scan_id": scan_id,
                    "node_ids": [leaf_id],
                    "to": "applications"
                }),
            )
            .unwrap();
        assert_eq!(res["failed_node_ids"], json!([leaf_id]));
        assert!(cache.exists());
        assert!(!dir.path().join("Applications/com.demo.app").exists());

        let trash_file = dir.path().join(".Trash/notes.txt");
        fs::create_dir_all(trash_file.parent().unwrap()).unwrap();
        fs::write(&trash_file, b"notes").unwrap();
        let err = engine
            .call_tool(
                "move_items",
                &json!({ "paths": [trash_file.to_string_lossy()], "to": "applications" }),
            )
            .unwrap_err();
        assert!(err.contains(".app"), "err={err}");
        assert!(trash_file.exists());
    }

    #[test]
    fn move_items_accepts_app_group_node_id() {
        let dir = tempdir().unwrap();
        let app_path = dir.path().join("Apps/Demo.app");
        fs::create_dir_all(&app_path).unwrap();
        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let mut engine = McpEngine::new(ctx, true);
        let bundle = ScanNode::leaf(
            ScanCategory::Applications,
            "app_bundle",
            "Demo.app",
            app_path,
            10,
            true,
        );
        let mut app_node = ScanNode::leaf(
            ScanCategory::Applications,
            "applications",
            "Demo (1.0)",
            dir.path().join("Apps/Demo.app"),
            0,
            false,
        );
        app_node.children = vec![bundle];
        app_node.recompute();
        let app_group_id = app_node.id.clone();
        let mut root = ScanNode::leaf(
            ScanCategory::Applications,
            "applications",
            "Installed Applications",
            std::path::PathBuf::from("group://applications"),
            0,
            true,
        );
        root.children = vec![app_node];
        root.recompute();
        let session = ScanSession::new("scan_test", vec![root]);
        engine.scans.insert(
            "scan_test".into(),
            StoredScan {
                session,
                module: "applications",
                scanned_epoch_secs: 0,
                seq: 0,
                app_filters: None,
            },
        );
        let res = engine
            .call_tool(
                "move_items",
                &json!({
                    "scan_id": "scan_test",
                    "node_ids": [app_group_id],
                    "to": "applications"
                }),
            )
            .unwrap();
        assert_eq!(res["outcomes"].as_array().unwrap().len(), 1);
        assert_eq!(res["failed_node_ids"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn scan_applications_filters_by_bundle_id() {
        let dir = tempdir().unwrap();
        let contents = dir.path().join("Applications/Demo.app/Contents");
        fs::create_dir_all(&contents).unwrap();
        let mut d = plist::Dictionary::new();
        d.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String("com.test.demo".into()),
        );
        d.insert("CFBundleName".into(), plist::Value::String("Demo".into()));
        plist::Value::Dictionary(d)
            .to_file_xml(contents.join("Info.plist"))
            .unwrap();
        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let (apps, _, _) =
            filter_applications_for_mcp(&ctx, &json!({ "apps": ["com.test.demo"] })).unwrap();
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].bundle_id, "com.test.demo");
    }

    #[test]
    fn parses_btm_login_items_fixture() {
        let dump = "\
UUID: 11111111-2222-3333-4444-555555555555
Name: Spotify
Type: app (0x2)
Disposition: [disabled, allowed, not notified] (0x2)
URL: /Applications/Spotify.app
Bundle Identifier: com.spotify.client
UUID: 22222222-3333-4444-5555-666666666666
Name: StartUpHelper
Type: login item (0x4)
Disposition: [enabled, allowed, notified] (0xb)
URL: Contents/Library/LoginItems/StartUpHelper.app
Bundle Identifier: com.spotify.client.startuphelper
";
        let items = parse_login_items(dump);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["name"], "StartUpHelper");
        assert_eq!(items[0]["bundle_id"], "com.spotify.client.startuphelper");
        assert_eq!(items[0]["state"], "enabled");
        assert_eq!(
            items[0]["path"],
            "Contents/Library/LoginItems/StartUpHelper.app"
        );
    }

    #[test]
    fn unused_for_months_uses_last_used_metadata_not_mtime() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let dir = tempdir().unwrap();
        let make_app = |folder: &str, bid: &str, name: &str, last_used_secs: Option<u64>| {
            let app_path = dir.path().join("Applications").join(folder);
            let contents = app_path.join("Contents");
            fs::create_dir_all(&contents).unwrap();
            let mut d = plist::Dictionary::new();
            d.insert("CFBundleIdentifier".into(), plist::Value::String(bid.into()));
            d.insert("CFBundleName".into(), plist::Value::String(name.into()));
            plist::Value::Dictionary(d)
                .to_file_xml(contents.join("Info.plist"))
                .unwrap();

            // Set bundle mtime to 2020-01-01 to simulate an old install.
            let old_ts = libc::timespec {
                tv_sec: 1_577_836_800,
                tv_nsec: 0,
            };
            let c_app = CString::new(app_path.as_os_str().as_bytes()).unwrap();
            let times = [old_ts, old_ts];
            unsafe { libc::utimensat(libc::AT_FDCWD, c_app.as_ptr(), times.as_ptr(), 0) };

            if let Some(secs) = last_used_secs {
                let mut val = [0u8; 16];
                val[..8].copy_from_slice(&secs.to_le_bytes());
                let c_name = CString::new("com.apple.lastuseddate#PS").unwrap();
                let rc = unsafe {
                    libc::setxattr(
                        c_app.as_ptr(),
                        c_name.as_ptr(),
                        val.as_ptr() as *const libc::c_void,
                        val.len(),
                        0,
                        0,
                    )
                };
                assert_eq!(rc, 0, "setxattr failed for {}", app_path.display());
            }
        };

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        make_app(
            "OldButUsed.app",
            "com.test.oldused",
            "OldButUsed",
            Some(now.saturating_sub(86_400)),
        );
        make_app(
            "OldAndUnused.app",
            "com.test.oldunused",
            "OldAndUnused",
            Some(now.saturating_sub(240 * 86_400)),
        );
        make_app("NoUsageData.app", "com.test.nodata", "NoUsageData", None);

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let (apps, _, _) =
            filter_applications_for_mcp(&ctx, &json!({ "unused_for_months": 6 })).unwrap();
        assert_eq!(apps.len(), 1, "apps={apps:?}");
        assert_eq!(apps[0].bundle_id, "com.test.oldunused");
        assert_eq!(
            parse_mdls_last_used_epoch("2026-12-17 18:23:32 +0000"),
            Some(1_797_531_812)
        );
        assert_eq!(parse_mdls_last_used_epoch("(null)"), None);
    }

    #[test]
    fn prune_older_than_drops_singleton_duplicate_groups() {
        let dir = tempdir().unwrap();
        let old_f = dir.path().join("old.bin");
        let new_f = dir.path().join("new.bin");
        fs::write(&old_f, b"same").unwrap();
        fs::write(&new_f, b"same").unwrap();
        let old_time = SystemTime::now() - std::time::Duration::from_secs(10 * 86_400);
        fs::File::options()
            .write(true)
            .open(&old_f)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        let a = ScanNode::leaf(ScanCategory::Duplicates, "dup1", "old.bin", old_f, 4, true);
        let b = ScanNode::leaf(ScanCategory::Duplicates, "dup1", "new.bin", new_f, 4, true);
        let grp = crate::scanners::wrap_group(ScanCategory::Duplicates, "dup1", "Group", vec![a, b]).unwrap();
        let root = crate::scanners::wrap_group(ScanCategory::Duplicates, "duplicates", "Duplicates", vec![grp]).unwrap();
        let mut roots = vec![root];
        let cutoff = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .saturating_sub(86_400);
        prune_older_than(&mut roots, cutoff, false);
        assert!(roots.is_empty(), "expected singleton duplicate group to be dropped: {roots:?}");
    }

    #[test]
    fn move_items_rejects_malformed_ids_and_dual_sources() {
        let dir = tempdir().unwrap();
        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let mut engine = McpEngine::new(ctx, true);
        assert!(
            engine
                .call_tool(
                    "move_items",
                    &json!({ "scan_id": "s1", "node_ids": [123], "to": "applications" })
                )
                .is_err()
        );
        assert!(
            engine
                .call_tool(
                    "move_items",
                    &json!({ "scan_id": "s1", "node_ids": [], "to": "applications" })
                )
                .is_err()
        );
        assert!(
            engine
                .call_tool(
                    "move_items",
                    &json!({
                        "scan_id": "s1",
                        "paths": [dir.path().join(".Trash/Demo.app")],
                        "to": "applications"
                    })
                )
                .is_err()
        );
    }

    #[test]
    fn mcp_round5_regression_checks() {
        let dir = tempdir().unwrap();
        let trash = dir.path().join(".Trash");
        fs::create_dir_all(&trash).unwrap();
        fs::write(trash.join("old.bin"), b"junk").unwrap();
        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let mut engine = McpEngine::new(ctx, true);

        // #1: scan_junk(apps: ["Safari"]) must not return non-app roots like Trash.
        let mut roots = vec![ScanNode::leaf(
            ScanCategory::TrashBins,
            "trash",
            "Trash",
            trash.clone(),
            4,
            true,
        )];
        filter_roots_by_app(&mut roots, &["safari".to_string()]);
        assert!(roots.is_empty(), "non-app root leaked: {roots:?}");

        // #6: move_items rejects non-string/empty paths and trailing-slash symlinks.
        assert!(
            engine
                .call_tool(
                    "move_items",
                    &json!({ "paths": [], "to": "applications" })
                )
                .is_err()
        );
        assert!(
            engine
                .call_tool(
                    "move_items",
                    &json!({ "paths": [123], "to": "applications" })
                )
                .is_err()
        );
        let real_app = dir.path().join("Real.app");
        fs::create_dir_all(&real_app).unwrap();
        let link_app = trash.join("Link.app");
        std::os::unix::fs::symlink(&real_app, &link_app).unwrap();
        let res = engine
            .call_tool(
                "move_items",
                &json!({
                    "paths": [format!("{}/", link_app.display())],
                    "to": "applications"
                }),
            )
            .unwrap();
        assert_eq!(res["failed_node_ids"].as_array().unwrap().len(), 1);

        // #7: negative numeric args must be rejected.
        assert!(
            engine
                .call_tool("scan_applications", &json!({ "unused_for_months": -1 }))
                .is_err()
        );
        assert!(
            engine
                .call_tool("scan_applications", &json!({ "largest": -5 }))
                .is_err()
        );
        assert!(
            engine
                .call_tool("scan_duplicates", &json!({ "created_within_days": -2 }))
                .is_err()
        );
        assert!(
            engine
                .call_tool("open_nocruft", &json!({ "screen": "bogus" }))
                .is_err()
        );
        // #12/#13: empty apps entry and non-string remove_performance_items id rejected.
        assert!(
            engine
                .call_tool("scan_junk", &json!({ "apps": [""] }))
                .is_err()
        );
        assert!(
            engine
                .call_tool("remove_performance_items", &json!({ "items": [123] }))
                .is_err()
        );
        assert!(
            engine
                .call_tool("scan_applications", &json!({ "apps": [123] }))
                .is_err()
        );
        assert!(
            engine
                .call_tool("scan_applications", &json!({ "apps": [] }))
                .is_err()
        );
        assert!(
            engine
                .call_tool("scan_duplicates", &json!({ "folder": 123 }))
                .is_err()
        );
    }
}
