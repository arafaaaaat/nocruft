use crate::core::{RemovalAction, ScanCategory, ScanNode};
use crate::fs_guard::measure_path;
use crate::kb::{
    KbCatalog, SCANNER_AUDIO_CODECS, SCANNER_BROKEN_PREFS, SCANNER_SELF_EXCLUDE,
    SCANNER_DICTIONARIES_QT, SCANNER_LAUNCH_ITEMS, SCANNER_LOCALIZATION_3P,
    SCANNER_LOCALIZATION_SYSTEM, SCANNER_LOGIN_DAEMONS, SCANNER_PLUGINS_LEGACY,
    SCANNER_PREFS_LEGACY, SCANNER_SYSTEM_CACHES, SCANNER_SYSTEM_LOGS, SCANNER_UNIVERSAL_BINARIES,
    SCANNER_USER_CACHES, SCANNER_USER_LOGS,
};
use crate::scanners::{ScanContext, scan_directory_children, wrap_group};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Mach-O CPU constants for universal binary thinning detection (`SystemJunkScanning/UniversalBinaryThinner`).
const CPU_TYPE_ARM64: u32 = 0x0100_000C;
const CPU_TYPE_X86_64: u32 = 0x0100_0007;

/// Known app-specific cache/data paths recovered from `SystemJunkScanning` framework
/// (the `CMCachesKnowledgeBase` app-specific entries: Adobe, Spotify, Telegram, WeChat, ...).
const APP_SPECIFIC_CACHES: &[(&str, &str)] = &[
    (
        "Adobe Media Cache",
        "Library/Application Support/Adobe/Common/Media Cache Files",
    ),
    (
        "Spotify PersistentCache",
        "Library/Application Support/Spotify/PersistentCache/Storage",
    ),
    (
        "Telegram Desktop User Data",
        "Library/Application Support/Telegram Desktop/tdata/user_data",
    ),
    (
        "Photos Desktop Cache",
        "Library/Containers/com.apple.Photos/Data/Library/Application Support/Photos Desktop/0",
    ),
    (
        "QQMusic Cache",
        "Library/Containers/com.tencent.QQMusicMac/Data/Library/Application Support/QQMusicMac/iMusic",
    ),
    (
        "Tencent Video Cache",
        "Library/Containers/com.tencent.tenvideo/Data/Library/Application Support/Download/video",
    ),
    (
        "WeChat Data",
        "Library/Containers/com.tencent.xinWeChat/Data/Library/Application Support/com.tencent.xinWeChat/2.0b4.0.9",
    ),
    (
        "Youku Player Cache",
        "Library/Containers/com.youku.mac/Data/Documents/YTCORE_PLAYER_CACHE",
    ),
    (
        "Telegram Sandbox User Data",
        "Library/Containers/org.telegram.desktop/Data/Library/Application Support/Telegram Desktop/tdata/user_data",
    ),
    (
        "Telegram Group Container",
        "Library/Group Containers/6N38VWS5BX.ru.keepcoder.Telegram",
    ),
];

/// Runs all System Junk sub-scanners matching `SystemJunkScanning.framework` + `JunkCleanupModule`.
pub fn scan_system_junk(ctx: &ScanContext, filter_groups: Option<&[&str]>) -> Vec<ScanNode> {
    let want = |k: &str| -> bool { filter_groups.map(|fg| fg.contains(&k)).unwrap_or(true) };
    let mut groups = Vec::new();
    ctx.report_progress("System Junk", "user caches", 0.05);

    if want("user_caches")
        && let Some(g) = scan_user_caches(ctx)
    {
        groups.push(g);
    }
    if want("system_caches")
        && let Some(g) = scan_system_caches(ctx)
    {
        groups.push(g);
    }
    ctx.report_progress("System Junk", "logs", 0.25);
    if want("user_logs")
        && let Some(g) = scan_user_logs(ctx)
    {
        groups.push(g);
    }
    if want("system_logs")
        && let Some(g) = scan_system_logs(ctx)
    {
        groups.push(g);
    }
    ctx.report_progress("System Junk", "preferences & login items", 0.45);
    if want("broken_preferences")
        && let Some(g) = scan_broken_preferences(ctx)
    {
        groups.push(g);
    }
    if want("broken_login_items")
        && let Some(g) = scan_broken_launch_agents(ctx)
    {
        groups.push(g);
    }
    ctx.report_progress("System Junk", "Xcode junk", 0.6);
    if want("xcode_junk")
        && let Some(g) = scan_xcode_junk(ctx)
    {
        groups.push(g);
    }
    ctx.report_progress("System Junk", "iOS backups", 0.75);
    if want("ios_backups")
        && let Some(g) = scan_ios_backups(ctx)
    {
        groups.push(g);
    }
    ctx.report_progress("System Junk", "language files", 0.85);
    if want("language_files")
        && let Some(g) = scan_language_files(ctx)
    {
        groups.push(g);
    }
    if want("universal_binaries")
        && let Some(g) = scan_universal_binaries(ctx)
    {
        groups.push(g);
    }
    ctx.report_progress("System Junk", "document versions", 0.95);
    if want("document_versions")
        && let Some(g) = scan_document_versions(ctx)
    {
        groups.push(g);
    }
    if want("deleted_users")
        && let Some(g) = scan_deleted_users(ctx)
    {
        groups.push(g);
    }
    groups
}

/// Document Versions (`/.DocumentRevisions-V100`): APFS version snapshots kept by
/// per-document versioning (`DocumentsVersionsMapper`). Only present at the volume root.
fn scan_document_versions(ctx: &ScanContext) -> Option<ScanNode> {
    let root = Path::new("/.DocumentRevisions-V100");
    if !root.is_dir() || ctx.is_skipped(root, "system_junk") {
        return None;
    }
    let sz = measure_path(root, &ctx.cancel).physical_bytes;
    if sz == 0 {
        return None;
    }
    let mut node = ScanNode::leaf(
        ScanCategory::SystemJunk,
        "document_versions",
        "Document Versions",
        root.to_path_buf(),
        sz,
        false,
    );
    node.removal_action = RemovalAction::ManualOnly;
    node.subtitle = Some(
        "Requires administrator privileges (tmutil deletedLocalSnapshots/version store)".into(),
    );
    wrap_group(
        ScanCategory::SystemJunk,
        "document_versions",
        "Document Versions",
        vec![node],
    )
}

/// Resolves a login name through Open Directory (`getpwnam`); on macOS
/// `/etc/passwd` only lists system accounts, not real user homes.
fn user_exists(name: &str) -> bool {
    let Ok(cname) = std::ffi::CString::new(name) else {
        return false;
    };
    // SAFETY: `cname` is a valid NUL-terminated string; `getpwnam` only reads it.
    !unsafe { libc::getpwnam(cname.as_ptr()) }.is_null()
}

/// Deleted Users (`/Users/*` home folders left behind by removed accounts).
/// Only reports home folders that are not present in the local user database.
fn scan_deleted_users(ctx: &ScanContext) -> Option<ScanNode> {
    let users = Path::new("/Users");
    let Ok(rd) = fs::read_dir(users) else {
        return None;
    };
    let mut items = Vec::new();
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if name == "Shared"
            || name == "Deleted Users"
            || name.starts_with('.')
            || user_exists(&name)
        {
            continue;
        }
        let p = ent.path();
        if !p.is_dir() || ctx.is_skipped(&p, "system_junk") {
            continue;
        }
        let sz = measure_path(&p, &ctx.cancel).physical_bytes;
        if sz > 0 {
            let mut n = ScanNode::leaf(
                ScanCategory::SystemJunk,
                "deleted_users",
                format!("Deleted User: {name}"),
                p,
                sz,
                false,
            );
            n.removal_action = RemovalAction::ManualOnly;
            n.subtitle = Some("Home root is protected; review and remove manually".into());
            items.push(n);
        }
    }
    wrap_group(
        ScanCategory::SystemJunk,
        "deleted_users",
        "Deleted Users",
        items,
    )
}

fn kb_excluded(
    ctx: &ScanContext,
    scanner_ids: &[i64],
    path: Option<&Path>,
    bid: Option<&str>,
) -> bool {
    KbCatalog::global().is_excluded(scanner_ids, path, &ctx.home, &ctx.system_library, bid)
}

fn filter_kb_nodes(ctx: &ScanContext, scanner_ids: &[i64], nodes: Vec<ScanNode>) -> Vec<ScanNode> {
    nodes
        .into_iter()
        .filter(|n| !kb_excluded(ctx, scanner_ids, n.path.as_deref(), n.bundle_id.as_deref()))
        .collect()
}

fn scan_user_caches(ctx: &ScanContext) -> Option<ScanNode> {
    let mut items = filter_kb_nodes(
        ctx,
        &[SCANNER_USER_CACHES],
        scan_directory_children(
            ctx,
            ScanCategory::SystemJunk,
            "user_caches",
            &ctx.home.join("Library/Caches"),
            true,
        ),
    );

    // Sandbox container caches: ~/Library/Containers/*/Data/Library/Caches
    let containers = ctx.home.join("Library/Containers");
    if let Ok(rd) = fs::read_dir(&containers) {
        for ent in rd.flatten() {
            if ctx.cancel.is_cancelled() {
                break;
            }
            let cpath = ent.path().join("Data/Library/Caches");
            let app = ent.file_name().to_string_lossy().to_string();
            if cpath.is_dir()
                && !ctx.is_skipped(&cpath, "system_junk")
                && !kb_excluded(ctx, &[SCANNER_USER_CACHES], Some(&cpath), Some(&app))
            {
                let sz = measure_path(&cpath, &ctx.cancel).physical_bytes;
                if sz > 0 {
                    let mut n = ScanNode::leaf(
                        ScanCategory::SystemJunk,
                        "user_caches",
                        format!("{app} (Container Cache)"),
                        cpath,
                        sz,
                        true,
                    );
                    n.bundle_id = Some(app.clone());
                    n.app_name = Some(app);
                    items.push(n);
                }
            }
        }
    }

    // Darwin user cache dir (confstr _CS_DARWIN_USER_CACHE_DIR) if outside sandbox test root
    if ctx.home == crate::core::home_dir()
        && let Some(darwin_cache) = darwin_user_cache_dir()
        && darwin_cache.exists()
        && !ctx.is_skipped(&darwin_cache, "system_junk")
    {
        items.extend(filter_kb_nodes(
            ctx,
            &[SCANNER_USER_CACHES],
            scan_directory_children(
                ctx,
                ScanCategory::SystemJunk,
                "user_caches",
                &darwin_cache,
                false,
            ),
        ));
    }

    // Electron app caches inside ~/Library/Application Support/*/Cache|Code Cache|GPUCache
    if let Ok(rd) = fs::read_dir(ctx.home.join("Library/Application Support")) {
        for ent in rd.flatten() {
            let app_dir = ent.path();
            if !app_dir.is_dir() {
                continue;
            }
            let app_name = ent.file_name().to_string_lossy().to_string();
            for sub in [
                "Cache",
                "Code Cache",
                "GPUCache",
                "DawnGraphiteCache",
                "DawnWebGPUCache",
            ] {
                let cpath = app_dir.join(sub);
                if cpath.is_dir()
                    && !ctx.is_skipped(&cpath, "system_junk")
                    && !kb_excluded(ctx, &[SCANNER_USER_CACHES], Some(&cpath), None)
                {
                    let sz = measure_path(&cpath, &ctx.cancel).physical_bytes;
                    if sz > 0 {
                        let mut node = ScanNode::leaf(
                            ScanCategory::SystemJunk,
                            "user_caches",
                            format!("{app_name} ({sub})"),
                            cpath,
                            sz,
                            true,
                        );
                        node.app_name = Some(app_name.clone());
                        items.push(node);
                    }
                }
            }
        }
    }

    // App-specific containers/caches from the shipped `CMCachesKnowledgeBase`
    for (label, rel) in APP_SPECIFIC_CACHES {
        let p = ctx.home.join(rel);
        if p.is_dir()
            && !ctx.is_skipped(&p, "system_junk")
            && !kb_excluded(ctx, &[SCANNER_USER_CACHES], Some(&p), None)
        {
            let sz = measure_path(&p, &ctx.cancel).physical_bytes;
            if sz > 0 {
                let is_app_data = matches!(
                    *label,
                    "WeChat Data"
                        | "Telegram Group Container"
                        | "Telegram Desktop User Data"
                        | "Telegram Sandbox User Data"
                );
                let mut node = ScanNode::leaf(
                    ScanCategory::SystemJunk,
                    "user_caches",
                    (*label).to_string(),
                    p,
                    sz,
                    !is_app_data,
                );
                if is_app_data {
                    node.removal_action = RemovalAction::MoveToTrash;
                    node.subtitle = Some("Application data — review before deleting".into());
                }
                node.app_name = Some((*label).to_string());
                items.push(node);
            }
        }
    }

    wrap_group(
        ScanCategory::SystemJunk,
        "user_caches",
        "User Cache Files",
        items,
    )
}

fn scan_system_caches(ctx: &ScanContext) -> Option<ScanNode> {
    let is_root = unsafe { libc::geteuid() == 0 };
    let mut items = filter_kb_nodes(
        ctx,
        &[SCANNER_SYSTEM_CACHES],
        scan_directory_children(
            ctx,
            ScanCategory::SystemJunk,
            "system_caches",
            &ctx.system_library.join("Caches"),
            is_root,
        ),
    );
    // coresymbolicationd caches (`SystemJunkScanning/CMCoreSymbolicationdCacheScanTask`)
    let coresym = ctx
        .system_library
        .join("Caches/com.apple.coresymbolicationd");
    let already_has_coresym = items.iter().any(|n| n.path.as_deref() == Some(coresym.as_path()));
    if !already_has_coresym
        && coresym.is_dir()
        && !ctx.is_skipped(&coresym, "system_junk")
        && !kb_excluded(ctx, &[SCANNER_SYSTEM_CACHES], Some(&coresym), None)
    {
        let sz = measure_path(&coresym, &ctx.cancel).physical_bytes;
        if sz > 0 {
            items.push(ScanNode::leaf(
                ScanCategory::SystemJunk,
                "system_caches",
                "CoreSymbolicationd Cache",
                coresym,
                sz,
                is_root,
            ));
        }
    }
    for node in &mut items {
        node.subtitle = Some("May require administrator privileges".into());
    }
    wrap_group(
        ScanCategory::SystemJunk,
        "system_caches",
        "System Cache Files",
        items,
    )
}

fn scan_user_logs(ctx: &ScanContext) -> Option<ScanNode> {
    let mut items = filter_kb_nodes(
        ctx,
        &[SCANNER_USER_LOGS],
        scan_directory_children(
            ctx,
            ScanCategory::SystemJunk,
            "user_logs",
            &ctx.home.join("Library/Logs"),
            true,
        ),
    );

    // Sandbox container logs
    if let Ok(rd) = fs::read_dir(ctx.home.join("Library/Containers")) {
        for ent in rd.flatten() {
            let lpath = ent.path().join("Data/Library/Logs");
            let app = ent.file_name().to_string_lossy().to_string();
            if lpath.is_dir()
                && !ctx.is_skipped(&lpath, "system_junk")
                && !kb_excluded(ctx, &[SCANNER_USER_LOGS], Some(&lpath), Some(&app))
            {
                let sz = measure_path(&lpath, &ctx.cancel).physical_bytes;
                if sz > 0 {
                    items.push(ScanNode::leaf(
                        ScanCategory::SystemJunk,
                        "user_logs",
                        format!("{app} (Container Logs)"),
                        lpath,
                        sz,
                        true,
                    ));
                }
            }
        }
    }

    // LaunchServices QuarantineEventsV2 DB (matching CMQuarantineLogsProvider — cleans rows in-place)
    let qdb = ctx
        .home
        .join("Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2");
    let qdb_is_regular = fs::symlink_metadata(&qdb)
        .map(|m| m.is_file() && !m.file_type().is_symlink())
        .unwrap_or(false);
    if qdb_is_regular && !ctx.is_skipped(&qdb, "system_junk") {
        let sz = measure_path(&qdb, &ctx.cancel).physical_bytes;
        if sz > 0 {
            let mut n = ScanNode::leaf(
                ScanCategory::SystemJunk,
                "quarantine_events",
                "Quarantine Events Database",
                qdb,
                sz,
                false,
            );
            n.removal_action = RemovalAction::ExternalCommand;
            n.subtitle = Some("LSQuarantineEvent SQLite history (cleared safely in-place)".into());
            items.push(n);
        }
    }

    wrap_group(
        ScanCategory::SystemJunk,
        "user_logs",
        "User Log Files",
        items,
    )
}

fn scan_system_logs(ctx: &ScanContext) -> Option<ScanNode> {
    let is_root = unsafe { libc::geteuid() == 0 };
    let mut items = filter_kb_nodes(
        ctx,
        &[SCANNER_SYSTEM_LOGS],
        scan_directory_children(
            ctx,
            ScanCategory::SystemJunk,
            "system_logs",
            &ctx.system_library.join("Logs"),
            is_root,
        ),
    );
    let asl_dir = Path::new("/private/var/log/asl");
    if ctx.home == crate::core::home_dir()
        && asl_dir.is_dir()
        && !ctx.is_skipped(asl_dir, "system_junk")
    {
        let sz = measure_path(asl_dir, &ctx.cancel).physical_bytes;
        if sz > 0 {
            let mut node = ScanNode::leaf(
                ScanCategory::SystemJunk,
                "asl_logs",
                "Apple System Logs (/var/log/asl)",
                asl_dir.to_path_buf(),
                sz,
                false,
            );
            node.removal_action = RemovalAction::ExternalCommand;
            node.subtitle = Some("Requires administrator privileges (syslogd/aslmanager)".into());
            items.push(node);
        }
    }
    wrap_group(
        ScanCategory::SystemJunk,
        "system_logs",
        "System Log Files",
        items,
    )
}

/// Detects corrupt/unparseable `.plist` preference files (`CMBrokenPreferencesScanTask`).
/// Never treats `PermissionDenied` or Apple (`com.apple.*`) system plists as corrupt.
fn scan_broken_preferences(ctx: &ScanContext) -> Option<ScanNode> {
    let mut items = Vec::new();
    for (dir, is_user_dir) in [
        (ctx.home.join("Library/Preferences"), true),
        (ctx.system_library.join("Preferences"), false),
    ] {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let path = ent.path();
            if path.extension().and_then(|e| e.to_str()) != Some("plist") {
                continue;
            }
            let name = ent.file_name().to_string_lossy().to_string();
            if name.starts_with("com.apple.")
                || ctx.is_skipped(&path, "system_junk")
                || kb_excluded(
                    ctx,
                    &[SCANNER_BROKEN_PREFS, SCANNER_PREFS_LEGACY],
                    Some(&path),
                    None,
                )
            {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            // Only flag as corrupt if we can actually read the file and parsing fails (or empty).
            let Ok(bytes) = crate::fs_guard::read_file_bytes_bounded_nofollow(&path, 1024 * 1024)
            else {
                continue;
            };
            if bytes.is_empty() || plist::from_bytes::<plist::Value>(&bytes).is_err() {
                let sz = measure_path(&path, &ctx.cancel)
                    .physical_bytes
                    .max(meta.len());
                items.push(ScanNode::leaf(
                    ScanCategory::SystemJunk,
                    "broken_preferences",
                    name,
                    path,
                    sz,
                    is_user_dir,
                ));
            }
        }
    }
    wrap_group(
        ScanCategory::SystemJunk,
        "broken_preferences",
        "Broken Preferences",
        items,
    )
}

/// Detects LaunchAgents whose `Program` or `ProgramArguments[0]` executable no longer exists (`CMBrokenLaunchdAgentsItemsScanTask`).
/// Never treats unreadable/root-protected plists (`PermissionDenied`) or Apple jobs as broken.
fn scan_broken_launch_agents(ctx: &ScanContext) -> Option<ScanNode> {
    let mut items = Vec::new();
    for (dir, is_user_dir) in [
        (ctx.home.join("Library/LaunchAgents"), true),
        (ctx.system_library.join("LaunchAgents"), false),
        (ctx.system_library.join("LaunchDaemons"), false),
    ] {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let path = ent.path();
            if path.extension().and_then(|e| e.to_str()) != Some("plist") {
                continue;
            }
            let name = ent.file_name().to_string_lossy().to_string();
            if name.starts_with("com.apple.")
                || ctx.is_skipped(&path, "system_junk")
                || kb_excluded(
                    ctx,
                    &[
                        SCANNER_LOGIN_DAEMONS,
                        SCANNER_LAUNCH_ITEMS,
                        SCANNER_SELF_EXCLUDE,
                    ],
                    Some(&path),
                    None,
                )
            {
                continue;
            }
            if is_launchd_plist_broken(&path) {
                let sz = measure_path(&path, &ctx.cancel).physical_bytes.max(4096);
                let mut n = ScanNode::leaf(
                    ScanCategory::SystemJunk,
                    "broken_login_items",
                    name,
                    path,
                    sz,
                    is_user_dir,
                );
                n.subtitle = Some("Target executable missing".into());
                items.push(n);
            }
        }
    }
    // Background Task Management (`sfltool dumpbtm`) login items / app items whose
    // recorded URL no longer exists (removed app or deleted helper bundle).
    if ctx.home == crate::core::home_dir() {
        items.extend(scan_broken_btm_login_items());
    }
    wrap_group(
        ScanCategory::SystemJunk,
        "broken_login_items",
        "Broken Login & Launch Items",
        items,
    )
}

/// Parses `sfltool dumpbtm` for `app` / `login item` / `legacy agent|daemon` records
/// whose URL points at a path that no longer exists on disk.
fn scan_broken_btm_login_items() -> Vec<ScanNode> {
    let mut cmd = Command::new("/usr/bin/sfltool");
    cmd.arg("dumpbtm");
    let Ok(stdout) = crate::protection::run_cmd_stdout_bounded_timeout(
        cmd,
        16 * 1024 * 1024,
        std::time::Duration::from_secs(15),
    ) else {
        return Vec::new();
    };
    let dump = String::from_utf8_lossy(&stdout);
    parse_btm(&dump)
}

#[derive(Debug, Default)]
pub(crate) struct BtmRecord {
    pub(crate) name: Option<String>,
    pub(crate) url: Option<String>,
    pub(crate) kind: Option<String>,
    pub(crate) identifier: Option<String>,
    pub(crate) bundle_id: Option<String>,
    pub(crate) disposition: Option<String>,
}

/// Parses `sfltool dumpbtm` output into structured records shared by junk and MCP scanners.
pub(crate) fn parse_btm_records(dump: &str) -> Vec<BtmRecord> {
    let mut records = Vec::new();
    let mut cur = BtmRecord::default();
    let mut started = false;
    let flush = |cur: &mut BtmRecord, started: &mut bool, records: &mut Vec<BtmRecord>| {
        if *started {
            records.push(std::mem::take(cur));
            *started = false;
        }
    };
    for line in dump.lines() {
        let t = line.trim();
        if t.starts_with("UUID: ") {
            flush(&mut cur, &mut started, &mut records);
            started = true;
        } else if let Some(v) = t.strip_prefix("Name: ") {
            if v != "(null)" {
                cur.name = Some(v.to_string());
                started = true;
            }
        } else if let Some(v) = t.strip_prefix("Type: ") {
            cur.kind = Some(v.to_string());
            started = true;
        } else if let Some(v) = t.strip_prefix("URL: ") {
            if v != "(null)" {
                cur.url = Some(v.to_string());
                started = true;
            }
        } else if let Some(v) = t.strip_prefix("Identifier: ") {
            if v != "(null)" {
                cur.identifier = Some(v.to_string());
                started = true;
            }
        } else if let Some(v) = t.strip_prefix("Bundle Identifier: ") {
            if v != "(null)" {
                cur.bundle_id = Some(v.to_string());
                started = true;
            }
        } else if let Some(v) = t.strip_prefix("Disposition: ") {
            cur.disposition = Some(v.to_string());
            started = true;
        }
    }
    flush(&mut cur, &mut started, &mut records);
    records
}

fn parse_btm(dump: &str) -> Vec<ScanNode> {
    let mut items = Vec::new();
    for rec in parse_btm_records(dump) {
        let (Some(k), Some(u)) = (rec.kind, rec.url) else {
            continue;
        };
        if !(k.starts_with("app ") || k.starts_with("login item") || k.starts_with("legacy ")) {
            continue;
        }
        // Only absolute filesystem URLs can be checked; helper-relative URLs are
        // resolved against their parent app and are not treated as broken.
        if u.starts_with('/') && !std::path::Path::new(&u).exists() {
            let label = rec.name.unwrap_or_else(|| u.clone());
            let id = rec.identifier.unwrap_or_else(|| u.clone());
            let mut n = ScanNode::leaf(
                ScanCategory::SystemJunk,
                "broken_login_items",
                format!("Broken Login Item: {label}"),
                PathBuf::from(&u),
                4096,
                false,
            );
            n.removal_action = RemovalAction::ManualOnly;
            n.subtitle = Some(format!("{k} target missing ({id})"));
            items.push(n);
        }
    }
    items
}

fn is_launchd_plist_broken(plist_path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(plist_path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    let Ok(bytes) = crate::fs_guard::read_file_bytes_bounded_nofollow(plist_path, 1024 * 1024)
    else {
        // PermissionDenied, oversized, or unreadable root plist is NOT a broken plist!
        return false;
    };
    let Ok(val) = plist::from_bytes::<plist::Value>(&bytes) else {
        return true;
    };
    let Some(dict) = val.as_dictionary() else {
        return true;
    };
    let exe = dict
        .get("Program")
        .and_then(|v| v.as_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            dict.get("ProgramArguments")
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.first())
                .and_then(|v| v.as_string())
                .filter(|s| !s.is_empty())
        });
    match exe {
        Some(p) => {
            let ep = Path::new(p);
            if ep.is_absolute() {
                !ep.exists()
            } else if p.contains('/') {
                match dict.get("WorkingDirectory").and_then(|v| v.as_string()) {
                    Some(wd) if Path::new(wd).is_absolute() => !Path::new(wd).join(ep).exists(),
                    _ => false,
                }
            } else {
                // Bare command name is resolved against launchd's runtime PATH, which may differ from ours.
                false
            }
        }
        None => false,
    }
}

/// Scans Xcode DerivedData, Archives, DeviceSupport, ModuleCache, and CoreSimulator caches.
fn scan_xcode_junk(ctx: &ScanContext) -> Option<ScanNode> {
    let dev = ctx.home.join("Library/Developer");
    let targets = [
        ("Xcode DerivedData", dev.join("Xcode/DerivedData"), true),
        ("Xcode Archives", dev.join("Xcode/Archives"), false),
        (
            "iOS DeviceSupport",
            dev.join("Xcode/iOS DeviceSupport"),
            true,
        ),
        (
            "watchOS DeviceSupport",
            dev.join("Xcode/watchOS DeviceSupport"),
            true,
        ),
        (
            "tvOS DeviceSupport",
            dev.join("Xcode/tvOS DeviceSupport"),
            true,
        ),
        (
            "macOS DeviceSupport",
            dev.join("Xcode/macOS DeviceSupport"),
            true,
        ),
        (
            "Xcode Documentation Cache",
            dev.join("Xcode/DocumentationCache"),
            true,
        ),
        (
            "CoreSimulator Caches",
            dev.join("CoreSimulator/Caches"),
            true,
        ),
    ];

    let mut items = Vec::new();
    for (label, path, rec) in targets {
        if !path.exists() || ctx.is_skipped(&path, "system_junk") {
            continue;
        }
        let sz = measure_path(&path, &ctx.cancel).physical_bytes;
        if sz > 0 {
            items.push(ScanNode::leaf(
                ScanCategory::SystemJunk,
                "xcode_junk",
                label,
                path,
                sz,
                rec,
            ));
        }
    }

    // Also inspect unavailable CoreSimulator devices via `xcrun simctl` when running on host.
    if ctx.home == crate::core::home_dir() {
        let mut cmd = Command::new("/usr/bin/xcrun");
        cmd.args(["simctl", "list", "devices", "unavailable", "-j"]);
        if let Ok(stdout) = crate::protection::run_cmd_stdout_bounded_timeout(
            cmd,
            16 * 1024 * 1024,
            std::time::Duration::from_secs(15),
        )
            && let Ok(json) = serde_json::from_slice::<serde_json::Value>(&stdout)
            && let Some(devices_map) = json.get("devices").and_then(|d| d.as_object())
        {
        for (runtime, arr) in devices_map {
            if let Some(list) = arr.as_array() {
                for dev_obj in list {
                    if let (Some(udid), Some(name)) = (
                        dev_obj.get("udid").and_then(|u| u.as_str()),
                        dev_obj.get("name").and_then(|n| n.as_str()),
                    ) {
                        let dev_path = dev.join("CoreSimulator/Devices").join(udid);
                        let sz = if dev_path.exists() {
                            measure_path(&dev_path, &ctx.cancel).physical_bytes
                        } else {
                            0
                        };
                        if sz > 0 {
                            let mut node = ScanNode::leaf(
                                ScanCategory::SystemJunk,
                                "xcode_junk",
                                format!("Unavailable Simulator: {name} ({runtime})"),
                                dev_path,
                                sz,
                                true,
                            );
                            node.removal_action = RemovalAction::ExternalCommand;
                            items.push(node);
                        }
                    }
                }
            }
        }
        }
    }

    wrap_group(ScanCategory::SystemJunk, "xcode_junk", "Xcode Junk", items)
}

/// Detects broken/incomplete iOS device backups (`Status.plist` `IsFullBackup == false` or missing `Manifest.plist`).
fn scan_ios_backups(ctx: &ScanContext) -> Option<ScanNode> {
    let backup_root = ctx
        .home
        .join("Library/Application Support/MobileSync/Backup");
    let Ok(rd) = fs::read_dir(&backup_root) else {
        return None;
    };
    let mut items = Vec::new();
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_dir() || ctx.is_skipped(&p, "system_junk") {
            continue;
        }
        let status_p = p.join("Status.plist");
        let manifest_p = p.join("Manifest.plist");
        let is_broken = if !status_p.exists() || !manifest_p.exists() {
            true
        } else {
            match crate::fs_guard::read_file_bytes_bounded_nofollow(&status_p, 1024 * 1024)
                .ok()
                .and_then(|b| plist::Value::from_reader(std::io::Cursor::new(&b)).ok())
            {
                Some(v) => {
                    v.as_dictionary()
                        .and_then(|d| d.get("IsFullBackup"))
                        .and_then(|b| b.as_boolean())
                        == Some(false)
                }
                None => continue,
            }
        };

        let sz = measure_path(&p, &ctx.cancel).physical_bytes;
        if sz > 0 {
            let name = ent.file_name().to_string_lossy().to_string();
            let title = if is_broken {
                format!("Broken iOS Backup: {name}")
            } else {
                format!("iOS Backup: {name}")
            };
            let mut node = ScanNode::leaf(
                ScanCategory::SystemJunk,
                "ios_backups",
                title,
                p,
                sz,
                false,
            );
            node.removal_action = RemovalAction::MoveToTrash;
            items.push(node);
        }
    }
    wrap_group(
        ScanCategory::SystemJunk,
        "ios_backups",
        "iOS Device Backups",
        items,
    )
}

/// Scans `.app/Contents/Resources/*.lproj` for unused language packs, keeping Base/English/system languages.
fn scan_language_files(ctx: &ScanContext) -> Option<ScanNode> {
    let keep = kept_languages();
    let mut items = Vec::new();
    for app_dir in &ctx.applications_dirs {
        let Ok(rd) = fs::read_dir(app_dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let app_path = ent.path();
            if app_path.extension().and_then(|e| e.to_str()) != Some("app") {
                continue;
            }
            let bid = app_bundle_id(&app_path);
            // Third-party signed apps ARE eligible (strips unused
            // localizations there); only Apple / MAS / SIP-protected bundles are skipped.
            if is_apple_or_mas_app(&app_path)
                || app_path.starts_with("/System")
                || ctx.is_skipped(&app_path, "system_junk")
                || kb_excluded(
                    ctx,
                    &[
                        SCANNER_LOCALIZATION_SYSTEM,
                        SCANNER_LOCALIZATION_3P,
                        SCANNER_PLUGINS_LEGACY,
                        SCANNER_DICTIONARIES_QT,
                        SCANNER_AUDIO_CODECS,
                    ],
                    Some(&app_path),
                    bid.as_deref(),
                )
            {
                continue;
            }
            let res_dir = app_path.join("Contents/Resources");
            let Ok(res_rd) = fs::read_dir(&res_dir) else {
                continue;
            };
            let app_name = app_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("App")
                .to_string();

            let mut app_signed: Option<bool> = None;
            for lproj in res_rd.flatten() {
                let lp = lproj.path();
                if lp.extension().and_then(|e| e.to_str()) != Some("lproj") {
                    continue;
                }
                let lang = lp
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if is_kept_language(&keep, &lang) {
                    continue;
                }
                let sz = measure_path(&lp, &ctx.cancel).physical_bytes;
                if sz > 0 {
                    let signed = *app_signed.get_or_insert_with(|| {
                        crate::fs_guard::inspect_codesign(&app_path, false, false).signed
                    });
                    let mut node = ScanNode::leaf(
                        ScanCategory::SystemJunk,
                        "language_files",
                        format!("{app_name} — {lang}.lproj"),
                        lp,
                        sz,
                        !signed,
                    );
                    node.app_name = Some(app_name.clone());
                    // Stripping resources from a signed bundle can invalidate its
                    // signature; recoverable via Trash if an app misbehaves.
                    node.removal_action = RemovalAction::MoveToTrash;
                    items.push(node);
                }
            }
        }
    }
    wrap_group(
        ScanCategory::SystemJunk,
        "language_files",
        "Language Files",
        items,
    )
}

fn normalize_language_code(code: &str) -> String {
    code.trim().to_ascii_lowercase().replace('_', "-")
}

fn is_kept_language(keep: &HashSet<String>, lang: &str) -> bool {
    let norm = normalize_language_code(lang);
    if keep.contains(&norm) {
        return true;
    }
    let primary = norm.split('-').next().unwrap_or("");
    !primary.is_empty() && keep.contains(primary)
}

fn kept_languages() -> HashSet<String> {
    let mut set: HashSet<String> = ["base", "en", "english"]
        .into_iter()
        .map(String::from)
        .collect();
    let mut cmd = Command::new("/usr/bin/defaults");
    cmd.args(["read", "-g", "AppleLanguages"]);
    if let Ok(stdout) = crate::protection::run_cmd_stdout_bounded_timeout(
        cmd,
        256 * 1024,
        std::time::Duration::from_secs(5),
    ) {
        let txt = String::from_utf8_lossy(&stdout);
        for line in txt.lines() {
            let trimmed = line
                .trim()
                .trim_matches(|c| c == '"' || c == ',' || c == '(' || c == ')');
            if !trimmed.is_empty() {
                let lc = normalize_language_code(trimmed);
                if let Some((prefix, _)) = lc.split_once('-') {
                    set.insert(prefix.to_string());
                    if let Some(full) = iso_to_macos_lang_name(prefix) {
                        set.insert(full.to_string());
                    }
                } else if let Some(full) = iso_to_macos_lang_name(&lc) {
                    set.insert(full.to_string());
                }
                set.insert(lc);
            }
        }
    }
    set
}

fn iso_to_macos_lang_name(code: &str) -> Option<&'static str> {
    match code {
        "en" => Some("english"),
        "fr" => Some("french"),
        "de" => Some("german"),
        "es" => Some("spanish"),
        "it" => Some("italian"),
        "pt" => Some("portuguese"),
        "nl" => Some("dutch"),
        "ja" => Some("japanese"),
        "ko" => Some("korean"),
        "zh" => Some("chinese"),
        "ru" => Some("russian"),
        "sv" => Some("swedish"),
        "da" => Some("danish"),
        "fi" => Some("finnish"),
        "nb" | "no" => Some("norwegian"),
        "pl" => Some("polish"),
        "tr" => Some("turkish"),
        "ar" => Some("arabic"),
        _ => None,
    }
}

/// Inspects Mach-O universal binaries in user/third-party apps (`SystemJunkScanning/UniversalBinaryThinner`).
fn scan_universal_binaries(ctx: &ScanContext) -> Option<ScanNode> {
    let host_cpu = host_cpu_type();
    let mut items = Vec::new();
    for app_dir in &ctx.applications_dirs {
        let Ok(rd) = fs::read_dir(app_dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let app_path = ent.path();
            if app_path.extension().and_then(|e| e.to_str()) != Some("app") {
                continue;
            }
            let bid = app_bundle_id(&app_path);
            if is_apple_or_mas_app(&app_path)
                || ctx.is_skipped(&app_path, "system_junk")
                || kb_excluded(
                    ctx,
                    &[
                        SCANNER_UNIVERSAL_BINARIES,
                        SCANNER_LOCALIZATION_SYSTEM,
                        SCANNER_DICTIONARIES_QT,
                        SCANNER_AUDIO_CODECS,
                    ],
                    Some(&app_path),
                    bid.as_deref(),
                )
            {
                continue;
            }
            let macos_dir = app_path.join("Contents/MacOS");
            let Ok(m_rd) = fs::read_dir(&macos_dir) else {
                continue;
            };
            let app_name = app_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("App")
                .to_string();
            for bin in m_rd.flatten() {
                let bp = bin.path();
                let Ok(bmeta) = fs::symlink_metadata(&bp) else {
                    continue;
                };
                if bmeta.file_type().is_symlink() || !bmeta.is_file() {
                    continue;
                }
                if let Some(reclaimable) = universal_reclaimable_bytes(&bp, host_cpu)
                    && reclaimable > 0
                {
                    let cs = crate::fs_guard::inspect_codesign(&bp, false, false);
                    if !cs.is_definitely_unsigned() {
                        continue;
                    }
                    let mut node = ScanNode::leaf(
                        ScanCategory::SystemJunk,
                        "universal_binaries",
                        format!("{app_name} ({})", bin.file_name().to_string_lossy()),
                        bp,
                        reclaimable,
                        false, // Thinning signed bundles breaks code signatures; opt-in by default
                    );
                    node.app_name = Some(app_name.clone());
                    node.removal_action = RemovalAction::ExternalCommand;
                    node.subtitle = Some("Unused Mach-O architecture slice".into());
                    items.push(node);
                }
            }
        }
    }
    wrap_group(
        ScanCategory::SystemJunk,
        "universal_binaries",
        "Universal Binaries",
        items,
    )
}

fn host_cpu_type() -> u32 {
    if cfg!(target_arch = "aarch64") {
        CPU_TYPE_ARM64
    } else {
        CPU_TYPE_X86_64
    }
}

/// Parses Mach-O `fat_header` + `fat_arch` / `fat_arch_64` and returns sum of non-host slice bytes.
pub fn universal_reclaimable_bytes(path: &Path, keep_cputype: u32) -> Option<u64> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let meta = f.metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let slices = crate::fs_guard::parse_fat_macho_slices(&mut f, meta.len())??;
    if slices.len() < 2 {
        return None;
    }
    let mut has_host = false;
    let mut extra_bytes = 0u64;
    for (cputype, _offset, size) in slices {
        if cputype == keep_cputype {
            has_host = true;
        } else {
            extra_bytes = extra_bytes.saturating_add(size);
        }
    }
    (has_host && extra_bytes > 0).then_some(extra_bytes)
}

fn app_bundle_id(app_path: &Path) -> Option<String> {
    let info = app_path.join("Contents/Info.plist");
    let bytes = crate::fs_guard::read_file_bytes_bounded_nofollow(&info, 1024 * 1024).ok()?;
    if let Ok(plist::Value::Dictionary(d)) = plist::Value::from_reader(std::io::Cursor::new(&bytes)) {
        return d
            .get("CFBundleIdentifier")
            .and_then(|v| v.as_string())
            .map(String::from);
    }
    None
}

fn is_apple_or_mas_app(app_path: &Path) -> bool {
    if app_path.starts_with("/System") || app_path.join("Contents/_MASReceipt").exists() {
        return true;
    }
    app_bundle_id(app_path)
        .map(|bid| bid.starts_with("com.apple."))
        .unwrap_or(false)
}

fn darwin_user_cache_dir() -> Option<PathBuf> {
    let mut buf = vec![0u8; 1024];
    let len = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_CACHE_DIR,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
        )
    };
    if len == 0 {
        return None;
    }
    let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let s = String::from_utf8_lossy(&buf[..nul]).to_string();
    if s.is_empty() {
        None
    } else {
        Some(PathBuf::from(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kb::IgnoreMatcher;
    use tempfile::tempdir;

    #[test]
    fn parses_btm_dump_broken_and_existing_urls() {
        let dump = "\
UUID: 11111111-2222-3333-4444-555555555555
Name: GhostApp
Type: app (0)
URL: /nonexistent/nocruft-btm-test/GhostApp.app
Identifier: com.ghost.app
UUID: 22222222-3333-4444-5555-666666666666
Name: RealApp
Type: app (0)
URL: /bin/ls
Identifier: com.real.app
";
        let items = parse_btm(dump);
        assert_eq!(items.len(), 1);
        assert!(items[0].title.contains("GhostApp"));
        assert_eq!(
            items[0].path.as_deref(),
            Some(Path::new("/nonexistent/nocruft-btm-test/GhostApp.app"))
        );
        assert_eq!(items[0].removal_action, RemovalAction::ManualOnly);
    }

    #[test]
    fn deleted_user_detection_uses_open_directory() {
        assert!(user_exists("root"));
        if let Ok(user) = std::env::var("USER") {
            assert!(
                user_exists(&user),
                "current user {user} must resolve via Open Directory"
            );
        }
        assert!(!user_exists("nocruft-nonexistent-user-xyz"));
    }

    #[test]
    fn wechat_data_is_not_recommended_and_uses_trash() {
        let dir = tempdir().unwrap();
        let rel = "Library/Containers/com.tencent.xinWeChat/Data/Library/Application Support/com.tencent.xinWeChat/2.0b4.0.9";
        let data = dir.path().join(rel);
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join("msg.db"), vec![1u8; 4096]).unwrap();
        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let group = scan_user_caches(&ctx).unwrap();
        let node = group
            .children
            .iter()
            .find(|n| n.title == "WeChat Data")
            .expect("WeChat Data node");
        assert_eq!(node.selected, crate::core::SelectionState::Deselected);
        assert_eq!(node.removal_action, RemovalAction::MoveToTrash);

        let telegram_rel = "Library/Application Support/Telegram Desktop/tdata/user_data";
        let telegram = dir.path().join(telegram_rel);
        fs::create_dir_all(&telegram).unwrap();
        fs::write(telegram.join("cache.bin"), vec![2u8; 4096]).unwrap();
        let group = scan_user_caches(&ctx).unwrap();
        let telegram_node = group
            .children
            .iter()
            .find(|n| n.title == "Telegram Desktop User Data")
            .expect("Telegram Desktop User Data node");
        assert_eq!(
            telegram_node.selected,
            crate::core::SelectionState::Deselected
        );
        assert_eq!(telegram_node.removal_action, RemovalAction::MoveToTrash);
    }

    #[test]
    fn detects_broken_plist_and_broken_launch_agent() {
        let dir = tempdir().unwrap();
        let prefs = dir.path().join("Library/Preferences");
        fs::create_dir_all(&prefs).unwrap();
        fs::write(prefs.join("corrupt.plist"), b"not valid xml or bplist").unwrap();
        let valid_dict = plist::Dictionary::new();
        plist::Value::Dictionary(valid_dict)
            .to_file_xml(prefs.join("ok.plist"))
            .unwrap();

        let agents = dir.path().join("Library/LaunchAgents");
        fs::create_dir_all(&agents).unwrap();
        let mut agent_dict = plist::Dictionary::new();
        agent_dict.insert(
            "Program".into(),
            plist::Value::String("/nonexistent/binary/xyz123".into()),
        );
        plist::Value::Dictionary(agent_dict)
            .to_file_xml(agents.join("com.broken.agent.plist"))
            .unwrap();

        // Apple system plists and unreadable (000) plists must NEVER be flagged as corrupt/broken.
        use std::os::unix::fs::PermissionsExt;
        fs::write(prefs.join("com.apple.system.plist"), b"").unwrap();
        let unreadable_pref = prefs.join("unreadable.plist");
        fs::write(&unreadable_pref, b"<plist/>").unwrap();
        fs::set_permissions(&unreadable_pref, fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable_agent = agents.join("com.rootonly.helper.plist");
        fs::write(&unreadable_agent, b"<plist/>").unwrap();
        fs::set_permissions(&unreadable_agent, fs::Permissions::from_mode(0o000)).unwrap();

        // Third-party signed app: unused .lproj IS flagged (Apple/MAS apps are not).
        // Use an Applications dir outside `~/Applications` (the KB excludes the
        // home Applications dir globally).
        let apps_root = dir.path().join("SystemApplications");
        let signed_lproj = apps_root.join("Signed.app/Contents/Resources/fr.lproj");
        fs::create_dir_all(&signed_lproj).unwrap();
        fs::write(signed_lproj.join("Localizable.strings"), b"abc").unwrap();
        fs::create_dir_all(apps_root.join("Signed.app/Contents/_CodeSignature")).unwrap();
        // Apple app must be skipped.
        let apple_lproj = apps_root.join("Apple.app/Contents/Resources/de.lproj");
        fs::create_dir_all(&apple_lproj).unwrap();
        fs::write(apple_lproj.join("Localizable.strings"), b"abc").unwrap();
        let mut apple_plist = plist::Dictionary::new();
        apple_plist.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String("com.apple.finder".into()),
        );
        plist::Value::Dictionary(apple_plist)
            .to_file_xml(apps_root.join("Apple.app/Contents/Info.plist"))
            .unwrap();

        let mut ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        ctx.applications_dirs = vec![apps_root.clone()];
        let groups = scan_system_junk(
            &ctx,
            Some(&["broken_preferences", "broken_login_items", "language_files"]),
        );
        let _ = fs::set_permissions(&unreadable_pref, fs::Permissions::from_mode(0o644));
        let _ = fs::set_permissions(&unreadable_agent, fs::Permissions::from_mode(0o644));

        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0].children.len(), 1);
        assert_eq!(groups[0].children[0].title, "corrupt.plist");
        assert_eq!(groups[1].children.len(), 1);
        assert_eq!(groups[1].children[0].title, "com.broken.agent.plist");
        let langs = &groups[2];
        assert_eq!(
            langs.children.len(),
            1,
            "signed app lproj: {:?}",
            langs.children
        );
        assert!(langs.children[0].title.contains("fr.lproj"));
    }

    #[test]
    fn parses_universal_fat_binary_slices() {
        const FAT_MAGIC: u32 = 0xCAFE_BABE;
        let dir = tempdir().unwrap();
        let bin = dir.path().join("fat");
        let mut data = Vec::new();
        data.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        data.extend_from_slice(&2u32.to_be_bytes());
        // Slice 0: arm64, size 10000
        data.extend_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        data.extend_from_slice(&0u32.to_be_bytes());
        data.extend_from_slice(&4096u32.to_be_bytes());
        data.extend_from_slice(&10_000u32.to_be_bytes());
        data.extend_from_slice(&14u32.to_be_bytes());
        // Slice 1: x86_64, size 25000
        data.extend_from_slice(&CPU_TYPE_X86_64.to_be_bytes());
        data.extend_from_slice(&3u32.to_be_bytes());
        data.extend_from_slice(&16384u32.to_be_bytes());
        data.extend_from_slice(&25_000u32.to_be_bytes());
        data.extend_from_slice(&12u32.to_be_bytes());
        // Truncated header-only fat binary declaring out-of-bounds slices must be rejected.
        fs::write(&bin, &data).unwrap();
        assert_eq!(universal_reclaimable_bytes(&bin, CPU_TYPE_ARM64), None);

        data.resize(16384 + 25_000, 0);
        fs::write(&bin, &data).unwrap();

        assert_eq!(
            universal_reclaimable_bytes(&bin, CPU_TYPE_ARM64),
            Some(25_000)
        );
        assert_eq!(
            universal_reclaimable_bytes(&bin, CPU_TYPE_X86_64),
            Some(10_000)
        );
        // Zero-sized slice, offset inside header, and overlapping slices must be rejected.
        let mut bad_zero = data.clone();
        bad_zero[8 + 12..8 + 16].copy_from_slice(&0u32.to_be_bytes());
        fs::write(&bin, &bad_zero).unwrap();
        assert_eq!(universal_reclaimable_bytes(&bin, CPU_TYPE_ARM64), None);

        let mut bad_off = data.clone();
        bad_off[8 + 8..8 + 12].copy_from_slice(&8u32.to_be_bytes());
        fs::write(&bin, &bad_off).unwrap();
        assert_eq!(universal_reclaimable_bytes(&bin, CPU_TYPE_ARM64), None);

        let mut bad_overlap = data;
        bad_overlap[8 + 20 + 8..8 + 20 + 12].copy_from_slice(&5000u32.to_be_bytes());
        fs::write(&bin, &bad_overlap).unwrap();
        assert_eq!(universal_reclaimable_bytes(&bin, CPU_TYPE_ARM64), None);
    }

    #[test]
    fn enforces_kb_exclusions_for_caches_plists_and_universal_binaries() {
        const FAT_MAGIC: u32 = 0xCAFE_BABE;
        let dir = tempdir().unwrap();
        let caches = dir.path().join("Library/Caches");
        let sys_caches = dir.path().join("SystemLibrary/Caches");
        let prefs = dir.path().join("Library/Preferences");
        let app_dir = dir.path().join("Applications/MampPro.app");
        fs::create_dir_all(caches.join("GeoServices")).unwrap();
        fs::write(caches.join("GeoServices/tiles.db"), b"keep").unwrap();
        fs::create_dir_all(&sys_caches).unwrap();
        fs::write(
            sys_caches.join("com.apple.LaunchServices-501.csstore"),
            b"keep",
        )
        .unwrap();
        fs::create_dir_all(&prefs).unwrap();
        fs::write(prefs.join("edu.mit.csail.plist"), b"not xml").unwrap();

        fs::create_dir_all(app_dir.join("Contents/MacOS")).unwrap();
        let mut dict = plist::Dictionary::new();
        dict.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String("de.living-e.mamppro".into()),
        );
        plist::Value::Dictionary(dict)
            .to_file_xml(app_dir.join("Contents/Info.plist"))
            .unwrap();
        let mut fat = Vec::new();
        fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        fat.extend_from_slice(&2u32.to_be_bytes());
        fat.extend_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        fat.extend_from_slice(&[0; 8]);
        fat.extend_from_slice(&100u32.to_be_bytes());
        fat.extend_from_slice(&0u32.to_be_bytes());
        fat.extend_from_slice(&CPU_TYPE_X86_64.to_be_bytes());
        fat.extend_from_slice(&[0; 8]);
        fat.extend_from_slice(&200u32.to_be_bytes());
        fat.extend_from_slice(&0u32.to_be_bytes());
        fs::write(app_dir.join("Contents/MacOS/mamp"), fat).unwrap();

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let groups = scan_system_junk(
            &ctx,
            Some(&[
                "user_caches",
                "system_caches",
                "broken_preferences",
                "universal_binaries",
            ]),
        );
        assert!(
            groups.is_empty(),
            "excluded items must not be flagged: {groups:?}"
        );
    }

    #[test]
    fn keeps_active_regional_language_codes() {
        let keep: HashSet<String> = ["base", "en", "english", "fr", "fr-fr", "zh", "zh-hans-cn"]
            .into_iter()
            .map(String::from)
            .collect();
        assert!(is_kept_language(&keep, "fr"));
        assert!(is_kept_language(&keep, "fr_FR"));
        assert!(is_kept_language(&keep, "fr_CA"));
        assert!(is_kept_language(&keep, "zh_Hans"));
        assert!(is_kept_language(&keep, "zh_Hans_CN"));
        assert!(is_kept_language(&keep, "en_GB"));
        assert!(!is_kept_language(&keep, "de_DE"));
    }

    #[test]
    fn unreadable_ios_backup_status_is_skipped() {
        let dir = tempdir().unwrap();
        let backup = dir
            .path()
            .join("Library/Application Support/MobileSync/Backup/UDID1");
        fs::create_dir_all(&backup).unwrap();
        fs::write(backup.join("Manifest.plist"), b"manifest").unwrap();
        // Invalid XML makes the status unreadable rather than IsFullBackup=false.
        fs::write(backup.join("Status.plist"), b"not a plist").unwrap();
        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        assert!(scan_ios_backups(&ctx).is_none());
    }

    #[test]
    fn launchd_plist_check_handles_path_commands_working_dir_and_empty_program() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("bin/agent");
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(&bin, b"#!/bin/sh\n").unwrap();

        let write_plist = |name: &str, entries: Vec<(&str, plist::Value)>| {
            let mut d = plist::Dictionary::new();
            for (k, v) in entries {
                d.insert(k.into(), v);
            }
            let p = dir.path().join(name);
            plist::Value::Dictionary(d).to_file_xml(&p).unwrap();
            p
        };

        // Bare PATH command must not be flagged as broken.
        let bare = write_plist(
            "bare.plist",
            vec![(
                "ProgramArguments",
                plist::Value::Array(vec![plist::Value::String("sh".into())]),
            )],
        );
        assert!(!is_launchd_plist_broken(&bare));

        // Relative Program resolved against absolute WorkingDirectory must not be flagged.
        let rel_ok = write_plist(
            "rel_ok.plist",
            vec![
                ("WorkingDirectory", plist::Value::String(dir.path().to_string_lossy().into())),
                ("Program", plist::Value::String("bin/agent".into())),
            ],
        );
        assert!(!is_launchd_plist_broken(&rel_ok));

        // Empty Program falls back to ProgramArguments[0].
        let empty_prog = write_plist(
            "empty_prog.plist",
            vec![
                ("Program", plist::Value::String(String::new())),
                (
                    "ProgramArguments",
                    plist::Value::Array(vec![plist::Value::String(
                        dir.path().join("missing-bin").to_string_lossy().into(),
                    )]),
                ),
            ],
        );
        assert!(is_launchd_plist_broken(&empty_prog));
    }
}
