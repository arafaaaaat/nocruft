use crate::core::{
    CancellationToken, DeletionLedger, DeletionOutcome, RemovalAction, ScanCategory, ScanNode,
    SelectionState,
};
use crate::fs_guard::{SafeRemover, measure_path};
use crate::kb::{
    KbCatalog, SCANNER_APP_CONTAINERS, SCANNER_BROKEN_PREFS, SCANNER_SELF_EXCLUDE,
    SCANNER_IMAZING, SCANNER_LAUNCH_ITEMS, SCANNER_LOGIN_DAEMONS, SCANNER_UNINSTALLER_SKIP,
    SCANNER_UPDATER_SKIP,
};
use crate::optimize::is_process_running;
use crate::scanners::{ScanContext, wrap_group};
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Where an installed macOS application originated (`AppFacts.source`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppSource {
    AppStore,
    Setapp,
    Steam,
    BattleNet,
    Other,
}

/// CPU architecture classification for an app's main executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchSupport {
    Universal,
    Arm64,
    Intel64Only,
    Bit32Obsolete,
    Unknown,
}

/// Discovered macOS `.app` bundle with related support/cache/preference footprint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledApp {
    pub name: String,
    pub bundle_id: String,
    pub version: String,
    pub app_path: PathBuf,
    pub executable_name: Option<String>,
    pub source: AppSource,
    pub arch: ArchSupport,
    pub sparkle_feed_url: Option<String>,
    pub bundle_bytes: u64,
    pub related_paths: Vec<PathBuf>,
    pub related_bytes: u64,
    pub is_protected_apple: bool,
    pub is_running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_warning: Option<String>,
}

impl InstalledApp {
    pub fn total_bytes(&self) -> u64 {
        self.bundle_bytes.saturating_add(self.related_bytes)
    }
}

/// Discovers installed applications across `/Applications`, `~/Applications`, and `/Applications/Setapp`.
pub fn scan_installed_apps(ctx: &ScanContext) -> Vec<InstalledApp> {
    let mut search_dirs = ctx.applications_dirs.clone();
    for root in &ctx.applications_dirs {
        let setapp = root.join("Setapp");
        if setapp.is_dir() {
            search_dirs.push(setapp);
        }
    }

    let mut apps = Vec::new();
    let mut seen_paths = HashSet::new();
    let running_processes = crate::optimize::running_process_names();

    for dir in search_dirs {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            if ctx.cancel.is_cancelled() {
                break;
            }
            let path = ent.path();
            if path.extension().and_then(|e| e.to_str()) != Some("app")
                || !seen_paths.insert(path.clone())
                || ctx.is_skipped(&path, "applications")
            {
                continue;
            }
            if let Some(app) = inspect_app_bundle(&path, ctx, &running_processes) {
                apps.push(app);
            }
        }
    }

    // Live Spotlight MDQuery fallback via `mdfind` for apps installed outside /Applications.
    if ctx.home == crate::core::home_dir()
        && std::env::var_os("NOCRUFT_APPLICATIONS_DIR").is_none()
    {
        let mut cmd = Command::new("/usr/bin/mdfind");
        cmd.arg("kMDItemContentType == 'com.apple.application-bundle'");
        if let Ok(stdout) = crate::protection::run_cmd_stdout_bounded_timeout(
            cmd,
            16 * 1024 * 1024,
            std::time::Duration::from_secs(15),
        ) {
            for line in String::from_utf8_lossy(&stdout).lines() {
            if ctx.cancel.is_cancelled() {
                break;
            }
            let path = PathBuf::from(line.trim());
            if path.starts_with("/System")
                || path.starts_with("/Volumes")
                || path.to_string_lossy().contains("/.Trash/")
                || path.extension().and_then(|e| e.to_str()) != Some("app")
                || !seen_paths.insert(path.clone())
                || ctx.is_skipped(&path, "applications")
            {
                continue;
            }
            if let Some(app) = inspect_app_bundle(&path, ctx, &running_processes) {
                apps.push(app);
            }
            }
        }
    }

    apps.sort_by_key(|a| std::cmp::Reverse(a.total_bytes()));
    apps
}

fn is_safe_path_component(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed != "."
        && trimmed != ".."
        && !trimmed.contains('/')
        && !trimmed.contains('\\')
        && !trimmed.chars().any(|c| c.is_control())
}

fn inspect_app_bundle(
    app_path: &Path,
    ctx: &ScanContext,
    running_processes: &HashSet<String>,
) -> Option<InstalledApp> {
    let info_plist = app_path.join("Contents/Info.plist");
    let plist_bytes =
        crate::fs_guard::read_file_bytes_bounded_nofollow(&info_plist, 1024 * 1024).ok()?;
    let plist_val = plist::Value::from_reader(std::io::Cursor::new(&plist_bytes)).ok()?;
    let dict = plist_val.as_dictionary()?;

    let bundle_id = dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())?
        .trim()
        .to_string();
    if !is_safe_path_component(&bundle_id) {
        return None;
    }
    let fallback_name = app_path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s.trim().to_string())
        .filter(|s| is_safe_path_component(s));
    let name = dict
        .get("CFBundleDisplayName")
        .or_else(|| dict.get("CFBundleName"))
        .and_then(|v| v.as_string())
        .map(|s| s.trim().to_string())
        .filter(|s| is_safe_path_component(s))
        .or(fallback_name)?;
    let version = dict
        .get("CFBundleShortVersionString")
        .or_else(|| dict.get("CFBundleVersion"))
        .and_then(|v| v.as_string())
        .unwrap_or("0")
        .to_string();
    let executable_name = dict
        .get("CFBundleExecutable")
        .and_then(|v| v.as_string())
        .filter(|s| is_safe_path_component(s))
        .map(String::from);
    let sparkle_feed_url = dict
        .get("SUFeedURL")
        .and_then(|v| v.as_string())
        .map(String::from);

    let source = if app_path.join("Contents/_MASReceipt/receipt").exists() {
        AppSource::AppStore
    } else if app_path.to_string_lossy().contains("/Setapp/") || bundle_id.contains("setapp") {
        AppSource::Setapp
    } else if bundle_id.contains("valvesoftware.steam") {
        AppSource::Steam
    } else if bundle_id.contains("blizzard") {
        AppSource::BattleNet
    } else {
        AppSource::Other
    };

    let arch = executable_name
        .as_deref()
        .map(|exe| detect_macho_arch(&app_path.join("Contents/MacOS").join(exe)))
        .unwrap_or(ArchSupport::Unknown);

    let bundle_bytes = measure_path(app_path, &ctx.cancel).physical_bytes;
    let related_paths =
        find_related_paths_for_bundle(&ctx.home, &ctx.system_library, &bundle_id, &name);
    let related_bytes: u64 = related_paths
        .iter()
        .map(|p| measure_path(p, &ctx.cancel).physical_bytes)
        .sum();
    let is_protected_apple = bundle_id.starts_with("com.apple.") || app_path.starts_with("/System");
    let is_running = executable_name
        .as_deref()
        .is_some_and(|exe| running_processes.contains(exe));
    let vendor_warning = KbCatalog::global().flagged_vendor_warning(&bundle_id, &name);

    Some(InstalledApp {
        name,
        bundle_id,
        version,
        app_path: app_path.to_path_buf(),
        executable_name,
        source,
        arch,
        sparkle_feed_url,
        bundle_bytes,
        related_paths,
        related_bytes,
        is_protected_apple,
        is_running,
        vendor_warning,
    })
}

/// Discovers supporting files (Application Support, Caches, Logs, Preferences, Containers, Saved State, LaunchAgents)
/// matching `UninstallerScanning.framework`.
pub fn find_related_paths_for_bundle(
    home: &Path,
    sys_lib: &Path,
    bundle_id: &str,
    app_name: &str,
) -> Vec<PathBuf> {
    let bundle_id = bundle_id.trim();
    let app_name = app_name.trim();
    if !is_safe_path_component(bundle_id) || !is_safe_path_component(app_name) {
        return Vec::new();
    }
    let mut found = Vec::new();
    let user_lib = home.join("Library");
    let id_lower = bundle_id.to_ascii_lowercase();

    let is_apple_app = id_lower.starts_with("com.apple.");
    let safe_id_token = id_lower.contains('.') && !id_lower.starts_with('.');
    let name_lower = app_name.to_ascii_lowercase();
    let generic_or_apple_name = !is_apple_app
        && (name_lower.starts_with("com.apple.")
            || name_lower.starts_with("group.com.apple.")
            || matches!(
                name_lower.as_str(),
                "addressbook"
                    | "app"
                    | "books"
                    | "calendar"
                    | "callhistorydb"
                    | "clouddocs"
                    | "contacts"
                    | "crashreporter"
                    | "dock"
                    | "finder"
                    | "knowledge"
                    | "mail"
                    | "maps"
                    | "messages"
                    | "mobilesync"
                    | "music"
                    | "news"
                    | "notes"
                    | "photos"
                    | "podcasts"
                    | "preview"
                    | "reminders"
                    | "safari"
                    | "settings"
                    | "system settings"
                    | "terminal"
                    | "textedit"
                    | "tv"
                    | "xcode"
            ));
    let mut exact_candidates = vec![
        user_lib.join("Application Support").join(bundle_id),
        user_lib.join("Caches").join(bundle_id),
        user_lib.join("Logs").join(bundle_id),
        user_lib
            .join("Preferences")
            .join(format!("{bundle_id}.plist")),
        user_lib.join("Containers").join(bundle_id),
        user_lib
            .join("Saved Application State")
            .join(format!("{bundle_id}.savedState")),
        user_lib
            .join("Cookies")
            .join(format!("{bundle_id}.binarycookies")),
        user_lib.join("WebKit").join(bundle_id),
        user_lib.join("HTTPStorages").join(bundle_id),
        user_lib.join("Application Scripts").join(bundle_id),
        user_lib.join("Logs/DiagnosticReports"),
        user_lib.join("Application Support/CrashReporter"),
        sys_lib.join("Caches").join(bundle_id),
    ];
    if !generic_or_apple_name {
        exact_candidates.push(user_lib.join("Application Support").join(app_name));
        exact_candidates.push(user_lib.join("Caches").join(app_name));
        exact_candidates.push(user_lib.join("Logs").join(app_name));
        exact_candidates.push(sys_lib.join("Application Support").join(app_name));
        exact_candidates.push(sys_lib.join("Logs").join(app_name));
    }
    let push_unique = |found: &mut Vec<PathBuf>, p: PathBuf| {
        let key = crate::fs_guard::norm_path_key_icase(&p);
        if !found
            .iter()
            .any(|e| crate::fs_guard::norm_path_key_icase(e) == key)
        {
            found.push(p);
        }
    };

    for cand in exact_candidates {
        if cand.ends_with("DiagnosticReports") || cand.ends_with("CrashReporter") {
            if let Ok(rd) = fs::read_dir(&cand) {
                for ent in rd.flatten() {
                    let fname = ent.file_name().to_string_lossy().to_ascii_lowercase();
                    if !is_apple_app
                        && (fname.starts_with("com.apple.") || fname.starts_with("group.com.apple."))
                    {
                        continue;
                    }
                    if safe_id_token
                        && crate::folder_intel::contains_bounded_token(&fname, &id_lower)
                    {
                        push_unique(&mut found, ent.path());
                    }
                }
            }
            continue;
        }
        if cand.exists() {
            push_unique(&mut found, cand);
        }
    }

    // Group Containers & LaunchAgents often prefix with TeamID (`<TEAM>.<bundle_id>`).
    // Match strictly on `bundle_id` (never bare app name) and never sweep Apple items for non-Apple apps.
    for dir in [
        user_lib.join("Group Containers"),
        user_lib.join("LaunchAgents"),
        sys_lib.join("LaunchAgents"),
        sys_lib.join("LaunchDaemons"),
    ] {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().to_ascii_lowercase();
            if !is_apple_app
                && (fname.starts_with("com.apple.") || fname.starts_with("group.com.apple."))
            {
                continue;
            }
            if safe_id_token && crate::folder_intel::contains_bounded_token(&fname, &id_lower) {
                push_unique(&mut found, ent.path());
            }
        }
    }

    // Merge all explicit ApplicationInfo/ApplicationFiles rules from the bundled knowledge base.
    for kb_path in KbCatalog::global().app_leftovers_for(app_name, Some(bundle_id), home, sys_lib) {
        push_unique(&mut found, kb_path);
    }

    found
}

/// KB skip-list check shared by uninstall/reset UI and execution.
pub(crate) fn kb_app_protected(app: &InstalledApp, reset_only: bool) -> bool {
    let scanner_ids: &[i64] = if reset_only {
        &[SCANNER_UNINSTALLER_SKIP, SCANNER_UPDATER_SKIP]
    } else {
        &[SCANNER_UNINSTALLER_SKIP]
    };
    KbCatalog::global().is_excluded(
        scanner_ids,
        Some(&app.app_path),
        Path::new(""),
        Path::new(""),
        Some(&app.bundle_id),
    )
}

/// Converts installed apps into a `ScanNode` tree (`reset = true` selects data only and leaves `.app`).
pub fn build_applications_scan_tree(
    apps: &[InstalledApp],
    reset_only: bool,
    only_32bit: bool,
) -> Option<ScanNode> {
    build_applications_scan_tree_with_cancel(
        apps,
        reset_only,
        only_32bit,
        &CancellationToken::new(),
    )
}

pub fn build_applications_scan_tree_with_cancel(
    apps: &[InstalledApp],
    reset_only: bool,
    only_32bit: bool,
    cancel: &CancellationToken,
) -> Option<ScanNode> {
    let mut nodes = Vec::new();
    for app in apps {
        if cancel.is_cancelled() {
            break;
        }
        if only_32bit && app.arch != ArchSupport::Bit32Obsolete {
            continue;
        }
        let mut children = Vec::new();
        if !reset_only {
            let mut bundle_node = ScanNode::leaf(
                ScanCategory::Applications,
                "app_bundle",
                format!("{}.app", app.name),
                app.app_path.clone(),
                app.bundle_bytes,
                false,
            );
            bundle_node.removal_action = RemovalAction::MoveToTrash;
            bundle_node.can_be_selected = !app.is_protected_apple;
            bundle_node.app_name = Some(app.name.clone());
            children.push(bundle_node);
        }
        for rel in &app.related_paths {
            if cancel.is_cancelled() {
                break;
            }
            let sz = measure_path(rel, cancel).physical_bytes;
            if sz > 0 {
                let title = rel
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("Support File")
                    .to_string();
                let mut child = ScanNode::leaf(
                    ScanCategory::Applications,
                    "app_support",
                    title,
                    rel.clone(),
                    sz,
                    reset_only,
                );
                child.can_be_selected = !app.is_protected_apple;
                child.removal_action = RemovalAction::MoveToTrash;
                child.app_name = Some(app.name.clone());
                children.push(child);
            }
        }
        if children.is_empty() {
            continue;
        }
        let mut app_node = ScanNode::leaf(
            ScanCategory::Applications,
            "applications",
            format!("{} ({})", app.name, app.version),
            app.app_path.clone(),
            0,
            false,
        );
        app_node.bundle_id = Some(app.bundle_id.clone());
        app_node.app_name = Some(app.name.clone());
        app_node.children = children;
        let reset_protected = kb_app_protected(app, reset_only);
        let app_selectable = !app.is_protected_apple && !reset_protected;
        // Protected/excluded apps must have no selectable descendants either.
        if !app_selectable {
            for child in &mut app_node.children {
                child.can_be_selected = false;
                child.selected = SelectionState::Deselected;
            }
        }
        app_node.can_be_selected = app_selectable;
        if let Some(ref w) = app.vendor_warning {
            app_node.subtitle = Some(w.clone());
        }
        app_node.recompute();
        if !reset_only {
            app_node.selected = SelectionState::Deselected;
        }
        nodes.push(app_node);
    }
    wrap_group(
        ScanCategory::Applications,
        if only_32bit {
            "apps_32bit"
        } else {
            "applications"
        },
        if only_32bit {
            "32-Bit Applications"
        } else if reset_only {
            "Application Data Reset"
        } else {
            "Installed Applications"
        },
        nodes,
    )
}

/// Scans `~/Library` for orphaned app leftovers whose owning `.app` is no longer installed (`LeftoversFetcher`).
pub fn scan_app_leftovers(ctx: &ScanContext, installed: &[InstalledApp]) -> Option<ScanNode> {
    let mut installed_ids: HashSet<String> = installed
        .iter()
        .map(|a| a.bundle_id.to_ascii_lowercase())
        .collect();
    let mut installed_names: HashSet<String> = installed
        .iter()
        .map(|a| a.name.to_ascii_lowercase())
        .collect();

    // Include installed PreferencePanes (`app_type = 2|5`), Widgets (`app_type = 1|4`), and /System/Applications
    let mut extra_bundle_dirs = vec![
        ctx.home.join("Library/PreferencePanes"),
        ctx.system_library.join("PreferencePanes"),
        ctx.home.join("Library/Widgets"),
        ctx.system_library.join("Widgets"),
    ];
    if ctx.home == crate::core::home_dir() {
        extra_bundle_dirs.push(PathBuf::from("/System/Applications"));
        extra_bundle_dirs.push(PathBuf::from("/System/Applications/Utilities"));
    }
    for bdir in extra_bundle_dirs {
        let Ok(rd) = fs::read_dir(&bdir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !matches!(ext, "app" | "prefPane" | "wdgt") {
                continue;
            }
            if let Ok(bytes) = crate::fs_guard::read_file_bytes_bounded_nofollow(
                &p.join("Contents/Info.plist"),
                1024 * 1024,
            ) && let Ok(plist::Value::Dictionary(dict)) =
                plist::Value::from_reader(std::io::Cursor::new(&bytes))
            {
                if let Some(bid) = dict.get("CFBundleIdentifier").and_then(|v| v.as_string()) {
                    let bid = bid.trim();
                    if !bid.is_empty() {
                        installed_ids.insert(bid.to_ascii_lowercase());
                    }
                }
                if let Some(nm) = dict
                    .get("CFBundleDisplayName")
                    .or_else(|| dict.get("CFBundleName"))
                    .and_then(|v| v.as_string())
                {
                    let nm = nm.trim();
                    if !nm.is_empty() {
                        installed_names.insert(nm.to_ascii_lowercase());
                    }
                }
            }
        }
    }

    let installed_compact: Vec<String> = installed_names
        .iter()
        .map(|n| {
            n.chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
        })
        .filter(|s| s.len() >= 5)
        .collect();

    let mut items = Vec::new();
    let user_lib = ctx.home.join("Library");
    let dirs = [
        ("Containers", user_lib.join("Containers")),
        ("Saved State", user_lib.join("Saved Application State")),
        ("Preferences", user_lib.join("Preferences")),
        ("Application Support", user_lib.join("Application Support")),
    ];

    for (kind, dir) in dirs {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let p = ent.path();
            let fname = ent.file_name().to_string_lossy().to_string();
            if fname.starts_with('.')
                || (kind == "Preferences" && !fname.to_ascii_lowercase().ends_with(".plist"))
            {
                continue;
            }
            if ctx.is_skipped(&p, "app_leftovers")
                || KbCatalog::global().is_excluded(
                    &[
                        SCANNER_BROKEN_PREFS,
                        SCANNER_APP_CONTAINERS,
                        SCANNER_IMAZING,
                        SCANNER_SELF_EXCLUDE,
                        SCANNER_LAUNCH_ITEMS,
                        SCANNER_LOGIN_DAEMONS,
                    ],
                    Some(&p),
                    &ctx.home,
                    &ctx.system_library,
                    None,
                )
            {
                continue;
            }
            let low = fname.to_ascii_lowercase();
            let key = low
                .strip_suffix(".savedstate")
                .or_else(|| low.strip_suffix(".plist"))
                .unwrap_or(&low)
                .to_string();

            // Skip Apple system & current tool containers to avoid false positives.
            if key.starts_with("com.apple.")
                || key.starts_with("group.com.apple.")
                || key == ".globalpreferences"
                || key.starts_with("pbs")
                || !key.contains('.')
            {
                continue;
            }

            let compact_key: String = key.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
            let is_installed = installed_ids.contains(&key)
                || installed_ids
                    .iter()
                    .any(|id| !id.is_empty() && key.starts_with(id))
                || installed_names
                    .iter()
                    .any(|n| n.len() >= 4 && key.contains(n))
                || installed_compact.iter().any(|n| compact_key.contains(n));
            if is_installed {
                continue;
            }

            let sz = measure_path(&p, &ctx.cancel).physical_bytes;
            if sz > 0 {
                let mut node = ScanNode::leaf(
                    ScanCategory::AppLeftovers,
                    "app_leftovers",
                    format!("{fname} [{kind}]"),
                    p,
                    sz,
                    true,
                );
                node.removal_action = RemovalAction::MoveToTrash;
                items.push(node);
            }
        }
    }

    // Explicit orphaned ApplicationFiles leftovers from the bundled knowledge base.
    let mut seen_kb: HashSet<PathBuf> = items.iter().filter_map(|i| i.path.clone()).collect();
    let kb_orphans = KbCatalog::global().orphaned_app_leftovers(
        |bid, name| {
            let bl = bid.to_ascii_lowercase();
            let nl = name.to_ascii_lowercase();
            installed_ids.contains(&bl) || (!nl.is_empty() && installed_names.contains(&nl))
        },
        &ctx.home,
        &ctx.system_library,
    );
    for (owner_name, p) in kb_orphans {
        if ctx.is_skipped(&p, "app_leftovers")
            || KbCatalog::global().is_excluded(
                &[
                    SCANNER_BROKEN_PREFS,
                    SCANNER_APP_CONTAINERS,
                    SCANNER_IMAZING,
                    SCANNER_SELF_EXCLUDE,
                    SCANNER_LAUNCH_ITEMS,
                    SCANNER_LOGIN_DAEMONS,
                ],
                Some(&p),
                &ctx.home,
                &ctx.system_library,
                None,
            )
            || !seen_kb.insert(p.clone())
        {
            continue;
        }
        let sz = measure_path(&p, &ctx.cancel).physical_bytes;
        if sz > 0 {
            let fname = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("leftover")
                .to_string();
            let mut node = ScanNode::leaf(
                ScanCategory::AppLeftovers,
                "app_leftovers",
                format!("{fname} [{owner_name} KB]"),
                p,
                sz,
                true,
            );
            node.removal_action = RemovalAction::MoveToTrash;
            items.push(node);
        }
    }

    wrap_group(
        ScanCategory::AppLeftovers,
        "app_leftovers",
        "Application Leftovers",
        items,
    )
}

/// Scans `~/Downloads` for `.dmg`, `.pkg`, and `.mpkg` installer packages (`UnusedDiskImagesScanning`).
pub fn scan_installers(ctx: &ScanContext, installed: &[InstalledApp]) -> Option<ScanNode> {
    let dl_dir = ctx.home.join("Downloads");
    let Ok(rd) = fs::read_dir(&dl_dir) else {
        return None;
    };
    let installed_names: Vec<String> = installed
        .iter()
        .map(|a| a.name.to_ascii_lowercase())
        .collect();

    let mut items = Vec::new();
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_file() || ctx.is_skipped(&p, "installers") {
            continue;
        }
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase());
        if !matches!(ext.as_deref(), Some("dmg" | "pkg" | "mpkg" | "zip")) {
            continue;
        }
        let sz = measure_path(&p, &ctx.cancel).physical_bytes;
        if sz == 0 {
            continue;
        }
        let fname = ent.file_name().to_string_lossy().to_string();
        let lower = fname.to_ascii_lowercase();
        let is_package = matches!(ext.as_deref(), Some("dmg" | "pkg" | "mpkg"));
        let app_already_installed = is_package
            && installed_names
                .iter()
                .any(|n| n.chars().count() >= 3 && crate::folder_intel::contains_bounded_token(&lower, n));
        let mut node = ScanNode::leaf(
            ScanCategory::Installers,
            "installers",
            fname,
            p,
            sz,
            app_already_installed,
        );
        node.removal_action = RemovalAction::MoveToTrash;
        node.subtitle = Some(if app_already_installed {
            "App is already installed".into()
        } else if ext.as_deref() == Some("zip") {
            "Archive (kept deselected)".into()
        } else {
            "App not found in Applications (kept deselected)".into()
        });
        items.push(node);
    }

    wrap_group(
        ScanCategory::Installers,
        "installers",
        "Old Installers",
        items,
    )
}

/// Available update entry detected from a Sparkle `SUFeedURL` appcast XML.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUpdateInfo {
    pub app_name: String,
    pub bundle_id: String,
    pub installed_version: String,
    pub latest_version: String,
    pub download_url: Option<String>,
}

/// Parses a Sparkle appcast RSS XML document and returns the newest enclosure `(version, url)`.
pub fn parse_sparkle_appcast(xml: &str) -> Option<(String, Option<String>)> {
    let mut reader = Reader::from_str(xml);
    let mut best_ver: Option<String> = None;
    let mut best_url: Option<String> = None;
    let mut cur_short_ver: Option<String> = None;
    let mut cur_ver: Option<String> = None;
    let mut cur_url: Option<String> = None;
    let mut in_item = false;
    let mut seen_enclosure = false;
    let mut deltas_depth: usize = 0;
    let mut active_tag: Option<u8> = None; // 1 = shortVersionString, 2 = version
    let mut active_text = String::new();

    let consider = |short_ver: Option<String>,
                    ver: Option<String>,
                    url: Option<String>,
                    best_ver: &mut Option<String>,
                    best_url: &mut Option<String>| {
        if let Some(candidate) = short_ver.or(ver) {
            let take = match (best_ver.as_deref(), best_url.is_some(), url.is_some()) {
                (None, _, _) => true,
                (Some(_), false, true) => true,
                (Some(_), true, false) => false,
                (Some(cur), _, _) => compare_versions(&candidate, cur).is_gt(),
            };
            if take {
                *best_ver = Some(candidate);
                *best_url = url;
            }
        }
    };

    let parse_enclosure = |e: &quick_xml::events::BytesStart<'_>| {
        let mut short_ver = None;
        let mut ver = None;
        let mut url = None;
        let mut non_macos = false;
        for attr in e.attributes().flatten() {
            let k = String::from_utf8_lossy(attr.key.as_ref());
            let Ok(v) = attr.unescape_value() else {
                continue;
            };
            let v = v.into_owned();
            if v.is_empty() {
                continue;
            }
            if matches!(k.as_ref(), "shortVersionString" | "sparkle:shortVersionString") {
                short_ver = Some(v);
            } else if matches!(k.as_ref(), "version" | "sparkle:version") && ver.is_none() {
                ver = Some(v);
            } else if k == "url" {
                url = Some(v);
            } else if matches!(k.as_ref(), "sparkle:os" | "os")
                && !v.eq_ignore_ascii_case("macos")
                && !v.eq_ignore_ascii_case("osx")
            {
                non_macos = true;
            }
        }
        (short_ver, ver, url, non_macos)
    };

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let name = e.name();
                if name.as_ref() == b"item" {
                    in_item = true;
                    seen_enclosure = false;
                    deltas_depth = 0;
                    active_tag = None;
                    active_text.clear();
                    cur_short_ver = None;
                    cur_ver = None;
                    cur_url = None;
                } else if matches!(name.as_ref(), b"sparkle:deltas" | b"deltas") {
                    deltas_depth += 1;
                } else if name.as_ref() == b"enclosure" && deltas_depth == 0 {
                    let (short_ver, ver, url, non_macos) = parse_enclosure(e);
                    if non_macos {
                        continue;
                    }
                    if in_item {
                        if !seen_enclosure {
                            seen_enclosure = true;
                            cur_short_ver = short_ver.or(cur_short_ver);
                            cur_ver = ver.or(cur_ver);
                            cur_url = url.or(cur_url);
                        }
                    } else {
                        consider(short_ver, ver, url, &mut best_ver, &mut best_url);
                    }
                } else if in_item && deltas_depth == 0 {
                    match name.as_ref() {
                        b"sparkle:shortVersionString" | b"shortVersionString" => {
                            active_tag = Some(1);
                            active_text.clear();
                        }
                        b"sparkle:version" | b"version" => {
                            active_tag = Some(2);
                            active_text.clear();
                        }
                        _ => {}
                    }
                }
            }
            Ok(Event::Empty(ref e)) if e.name().as_ref() == b"enclosure" && deltas_depth == 0 => {
                let (short_ver, ver, url, non_macos) = parse_enclosure(e);
                if non_macos {
                    continue;
                }
                if in_item {
                    if !seen_enclosure {
                        seen_enclosure = true;
                        cur_short_ver = short_ver.or(cur_short_ver);
                        cur_ver = ver.or(cur_ver);
                        cur_url = url.or(cur_url);
                    }
                } else {
                    consider(short_ver, ver, url, &mut best_ver, &mut best_url);
                }
            }
            Ok(Event::Text(ref t)) => {
                if active_tag.is_some()
                    && let Ok(txt) = t.unescape()
                {
                    active_text.push_str(&txt);
                }
            }
            Ok(Event::CData(ref c)) => {
                if active_tag.is_some() {
                    active_text.push_str(&String::from_utf8_lossy(c.as_ref()));
                }
            }
            Ok(Event::End(ref e)) => match e.name().as_ref() {
                b"sparkle:shortVersionString" | b"shortVersionString"
                | b"sparkle:version" | b"version" => {
                    let is_short = matches!(
                        e.name().as_ref(),
                        b"sparkle:shortVersionString" | b"shortVersionString"
                    );
                    let matches_active =
                        (is_short && active_tag == Some(1)) || (!is_short && active_tag == Some(2));
                    if matches_active {
                        let trimmed = active_text.trim();
                        if !trimmed.is_empty() {
                            if is_short && cur_short_ver.is_none() {
                                cur_short_ver = Some(trimmed.to_string());
                            } else if !is_short && cur_ver.is_none() {
                                cur_ver = Some(trimmed.to_string());
                            }
                        }
                        active_text.clear();
                        active_tag = None;
                    }
                }
                b"sparkle:deltas" | b"deltas" => {
                    deltas_depth = deltas_depth.saturating_sub(1);
                }
                b"item" => {
                    consider(
                        cur_short_ver.take(),
                        cur_ver.take(),
                        cur_url.take(),
                        &mut best_ver,
                        &mut best_url,
                    );
                    in_item = false;
                    seen_enclosure = false;
                    deltas_depth = 0;
                    active_tag = None;
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(_) => break,
            _ => {}
        }
    }

    best_ver.map(|v| (v, best_url))
}

fn is_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_this_net = o[0] == 0; // 0.0.0.0/8
            let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]); // 100.64.0.0/10
            let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19); // 198.18.0.0/15
            !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && !v4.is_documentation()
                && !is_this_net
                && !is_cgnat
                && !is_benchmark
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(std::net::IpAddr::V4(v4));
            }
            let seg = v6.segments();
            let is_nat64 = seg[0] == 0x0064
                && ((seg[1] == 0xff9b && seg[2] == 0 && seg[3] == 0)
                    || (seg[1] == 0xff9b && seg[2] == 0x0001)); // 64:ff9b::/96 & 64:ff9b:1::/48
            let is_ipv4_compat = seg[..6] == [0, 0, 0, 0, 0, 0]; // ::/96
            let is_6to4 = seg[0] == 0x2002; // 2002::/16
            let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000; // 2001:0000::/32
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && (seg[0] & 0xfe00) != 0xfc00 // unique local fc00::/7
                && (seg[0] & 0xffc0) != 0xfe80 // link-local fe80::/10
                && !is_nat64
                && !is_ipv4_compat
                && !is_6to4
                && !is_teredo
        }
    }
}

fn resolve_public_sparkle_url(url: &str) -> Option<(String, Vec<std::net::SocketAddr>)> {
    use std::net::ToSocketAddrs;
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = if let Some(h) = authority.strip_prefix('[') {
        let (ipv6, after) = h.split_once(']')?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else if after.is_empty() {
            443
        } else {
            return None;
        };
        (ipv6, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h, p.parse::<u16>().ok()?)
    } else {
        (authority, 443)
    };
    if port == 0 {
        return None;
    }
    let host_lc = host.to_ascii_lowercase();
    if host_lc.is_empty()
        || host_lc == "localhost"
        || host_lc.ends_with(".localhost")
        || host_lc.ends_with(".local")
    {
        return None;
    }
    let addrs: Vec<std::net::SocketAddr> = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if !is_public_ip(ip) {
            return None;
        }
        vec![std::net::SocketAddr::new(ip, port)]
    } else {
        let mut out = Vec::new();
        for addr in (host, port).to_socket_addrs().ok()? {
            if !is_public_ip(addr.ip()) {
                return None;
            }
            out.push(addr);
        }
        out
    };
    if addrs.is_empty() {
        return None;
    }
    Some((format!("https://{authority}"), addrs))
}

pub(crate) fn fetch_https_public_bounded(
    initial_url: &str,
    max_bytes: u64,
    timeout: std::time::Duration,
) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut url = initial_url.to_string();
    for _ in 0..5 {
        let (origin, pinned_addrs) = resolve_public_sparkle_url(&url)?;
        // Pin the already-validated SocketAddrs on this request to prevent DNS rebinding TOCTOU.
        let agent = ureq::AgentBuilder::new()
            .timeout(timeout)
            .redirects(0)
            .resolver(move |_netloc: &str| Ok(pinned_addrs.clone()))
            .build();
        let resp = agent.get(&url).call().ok()?;
        let status = resp.status();
        if (300..400).contains(&status) {
            let loc = resp.header("Location")?.trim();
            if loc.starts_with("https://") {
                url = loc.to_string();
                continue;
            }
            if loc.starts_with('/') && !loc.starts_with("//") {
                url = format!("{origin}{loc}");
                continue;
            }
            return None;
        }
        if !(200..300).contains(&status) {
            return None;
        }
        let mut buf = Vec::new();
        resp.into_reader()
            .take(max_bytes + 1)
            .read_to_end(&mut buf)
            .ok()?;
        if buf.len() as u64 > max_bytes {
            return None;
        }
        return Some(buf);
    }
    None
}

fn fetch_sparkle_appcast_safe(initial_url: &str) -> Option<String> {
    let buf = fetch_https_public_bounded(
        initial_url,
        2 * 1024 * 1024,
        std::time::Duration::from_secs(5),
    )?;
    String::from_utf8(buf).ok()
}

/// Checks Sparkle `SUFeedURL` feeds and Homebrew Casks when `online` is true (`UpdaterScanning`).
pub fn check_sparkle_updates(apps: &[InstalledApp], online: bool) -> Vec<AppUpdateInfo> {
    if !online {
        return Vec::new();
    }
    let mut updates = Vec::new();
    let mut seen_ids = HashSet::new();

    let candidates: Vec<&InstalledApp> = apps
        .iter()
        .filter(|app| {
            app.sparkle_feed_url.is_some()
                && !KbCatalog::global().is_excluded(
                    &[SCANNER_UPDATER_SKIP, SCANNER_UNINSTALLER_SKIP],
                    Some(&app.app_path),
                    Path::new(""),
                    Path::new(""),
                    Some(&app.bundle_id),
                )
        })
        .collect();
    if !candidates.is_empty() {
        use rayon::prelude::*;
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(candidates.len().min(6))
            .build();
        let check_one = |app: &&InstalledApp| -> Option<AppUpdateInfo> {
            let feed = app.sparkle_feed_url.as_deref()?;
            let body = fetch_sparkle_appcast_safe(feed)?;
            let (latest, url) = parse_sparkle_appcast(&body)?;
            compare_versions(&latest, &app.version).is_gt().then(|| {
                AppUpdateInfo {
                    app_name: app.name.clone(),
                    bundle_id: app.bundle_id.clone(),
                    installed_version: app.version.clone(),
                    latest_version: latest,
                    download_url: url,
                }
            })
        };
        let fetched: Vec<AppUpdateInfo> = match pool {
            Ok(p) => p.install(|| candidates.par_iter().filter_map(check_one).collect()),
            Err(_) => candidates.iter().filter_map(check_one).collect(),
        };
        for u in fetched {
            let key = if u.bundle_id.is_empty() {
                u.app_name.to_ascii_lowercase()
            } else {
                u.bundle_id.to_ascii_lowercase()
            };
            if seen_ids.insert(key) {
                updates.push(u);
            }
        }
    }

    // Supplement with Homebrew Cask outdated metadata when `brew` is available.
    let brew_path = ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"]
        .into_iter()
        .map(Path::new)
        .find(|p| p.is_file());
    if let Some(brew) = brew_path {
        let mut cmd = Command::new(brew);
        cmd.args(["outdated", "--cask", "--json=v2"]);
        if let Ok(stdout) = crate::protection::run_cmd_stdout_bounded_timeout(
            cmd,
            16 * 1024 * 1024,
            std::time::Duration::from_secs(30),
        ) {
            for u in parse_brew_outdated_casks(&stdout, apps) {
                if seen_ids.insert(u.app_name.to_ascii_lowercase()) {
                    updates.push(u);
                }
            }
        }
    }
    updates
}

/// Parses `brew outdated --cask --json=v2` JSON output into `AppUpdateInfo`.
pub fn parse_brew_outdated_casks(json_bytes: &[u8], apps: &[InstalledApp]) -> Vec<AppUpdateInfo> {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(json_bytes) else {
        return Vec::new();
    };
    let Some(casks) = val.get("casks").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for c in casks {
        let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let installed = c
            .get("installed_versions")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_str())
            .unwrap_or("0");
        let current = c
            .get("current_version")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if name.is_empty() || current.is_empty() {
            continue;
        }
        let matched = apps.iter().find(|a| {
            a.name.eq_ignore_ascii_case(name)
                || a.name.to_ascii_lowercase().replace(' ', "-") == name
        });
        out.push(AppUpdateInfo {
            app_name: matched
                .map(|m| m.name.clone())
                .unwrap_or_else(|| name.to_string()),
            bundle_id: matched
                .map(|m| m.bundle_id.clone())
                .unwrap_or_else(|| format!("homebrew.cask.{name}")),
            installed_version: installed.to_string(),
            latest_version: current.to_string(),
            download_url: Some(format!("brew://upgrade/--cask/{name}")),
        });
    }
    out
}

/// Numeric-segment version comparator (`CMVersionComparator`), ordering prereleases below releases.
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    fn split_pre(s: &str) -> (&str, Option<&str>) {
        let base = s.split('+').next().unwrap_or(s);
        match base.split_once('-') {
            Some((core, pre)) if !pre.is_empty() => (core, Some(pre)),
            _ => (base, None),
        }
    }
    fn cmp_num_str(a: &str, b: &str) -> std::cmp::Ordering {
        let ta = a.trim_start_matches('0');
        let tb = b.trim_start_matches('0');
        ta.len().cmp(&tb.len()).then_with(|| ta.cmp(tb))
    }
    fn split_tokens(s: &str) -> Vec<String> {
        let mut tokens = Vec::new();
        for part in s.split(['.', '-']) {
            if part.is_empty() {
                continue;
            }
            let bytes = part.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                let start = i;
                let is_num = bytes[i].is_ascii_digit();
                while i < bytes.len() && bytes[i].is_ascii_digit() == is_num {
                    i += 1;
                }
                tokens.push(part[start..i].to_ascii_lowercase());
            }
        }
        tokens
    }
    fn cmp_token(x: &str, y: &str) -> std::cmp::Ordering {
        let xn = x.as_bytes().first().is_some_and(u8::is_ascii_digit);
        let yn = y.as_bytes().first().is_some_and(u8::is_ascii_digit);
        match (xn, yn) {
            (true, true) => cmp_num_str(x, y),
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (false, false) => x.cmp(y),
        }
    }
    fn split_core_parts(s: &str) -> Vec<(&str, String)> {
        let mut out = Vec::new();
        for part in s.split('.') {
            if part.is_empty() {
                continue;
            }
            let bytes = part.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                let nstart = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let num = if i > nstart { &part[nstart..i] } else { "0" };
                let sstart = i;
                while i < bytes.len() && !bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let suf = part[sstart..i].to_ascii_lowercase();
                out.push((num, suf));
            }
        }
        out
    }
    let (ca, pa) = split_pre(a.trim());
    let (cb, pb) = split_pre(b.trim());
    let va = split_core_parts(ca);
    let vb = split_core_parts(cb);
    let max_len = va.len().max(vb.len());
    for i in 0..max_len {
        let (xa, sa) = va.get(i).map(|(n, s)| (*n, s.as_str())).unwrap_or(("0", ""));
        let (xb, sb) = vb.get(i).map(|(n, s)| (*n, s.as_str())).unwrap_or(("0", ""));
        let ord = cmp_num_str(xa, xb).then_with(|| sa.cmp(sb));
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    match (pa, pb) {
        (None, None) => std::cmp::Ordering::Equal,
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (Some(sa), Some(sb)) => {
            let ra = split_tokens(sa);
            let rb = split_tokens(sb);
            for j in 0..ra.len().min(rb.len()) {
                let ord = cmp_token(&ra[j], &rb[j]);
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            ra.len().cmp(&rb.len())
        }
    }
}

/// Requests a running app to quit gracefully via AppleEvents (`NSRunningApplication`-equivalent).
pub fn quit_app_gracefully(bundle_id: &str) -> bool {
    if bundle_id.is_empty() || bundle_id.starts_with('-') {
        return false;
    }
    let mut cmd = Command::new("/usr/bin/osascript");
    cmd.args([
        "-e",
        "on run argv",
        "-e",
        "tell application id (item 1 of argv) to quit",
        "-e",
        "end run",
        "--",
    ])
    .arg(bundle_id);
    crate::protection::run_cmd_stdout_bounded_timeout(
        cmd,
        16 * 1024,
        std::time::Duration::from_secs(10),
    )
    .is_ok()
}

/// Uninstalls or resets an app safely (refuses protected Apple apps and running apps unless stopped).
pub fn uninstall_or_reset_app(
    app: &InstalledApp,
    reset_only: bool,
    remover: &SafeRemover,
    cancel: &CancellationToken,
) -> DeletionLedger {
    if app.is_protected_apple || kb_app_protected(app, reset_only) {
        let mut ledger = DeletionLedger::default();
        ledger.record(
            app.app_path.clone(),
            app.total_bytes(),
            DeletionOutcome::SkippedProtected(format!(
                "{} is protected or excluded by policy and cannot be {}",
                app.name,
                if reset_only { "reset" } else { "uninstalled" }
            )),
        );
        return ledger;
    }
    let exe_name = app
        .executable_name
        .clone()
        .unwrap_or_else(|| app.name.clone());
    if is_process_running(&exe_name) && !remover.dry_run {
        let _ = quit_app_gracefully(&app.bundle_id);
        let mut still_running = true;
        for _ in 0..10 {
            if !is_process_running(&exe_name) {
                still_running = false;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        if still_running {
            still_running = is_process_running(&exe_name);
        }
        if still_running {
            let mut ledger = DeletionLedger::default();
            ledger.record(
                app.app_path.clone(),
                app.total_bytes(),
                DeletionOutcome::SkippedOpenApp(app.name.clone()),
            );
            return ledger;
        }
    }
    let mut batch = Vec::new();
    if !reset_only {
        batch.push((app.app_path.clone(), app.bundle_bytes, true));
    }
    for rel in &app.related_paths {
        let sz = measure_path(rel, cancel).physical_bytes;
        // Related data is user data: move to Trash (never a permanent unlink).
        batch.push((rel.clone(), sz, true));
    }
    remover.execute_batch(&batch, cancel)
}

/// Detects Mach-O architecture slices (`arm64`, `x86_64`, `i386`, or `Universal`).
pub fn detect_macho_arch(path: &Path) -> ArchSupport {
    let Ok(mut f) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return ArchSupport::Unknown;
    };
    let Ok(meta) = f.metadata() else {
        return ArchSupport::Unknown;
    };
    if !meta.file_type().is_file() {
        return ArchSupport::Unknown;
    }
    let file_len = meta.len();
    match crate::fs_guard::parse_fat_macho_slices(&mut f, file_len) {
        None => ArchSupport::Unknown,
        Some(Some(slices)) => {
            let mut has_arm64 = false;
            let mut has_x86_64 = false;
            let mut has_32 = false;
            for (cpu, _, _) in slices {
                match cpu {
                    0x0100_000C => has_arm64 = true,
                    0x0100_0007 => has_x86_64 = true,
                    7 | 12 => has_32 = true,
                    _ => {}
                }
            }
            if has_arm64 && has_x86_64 {
                ArchSupport::Universal
            } else if has_arm64 {
                ArchSupport::Arm64
            } else if has_x86_64 {
                ArchSupport::Intel64Only
            } else if has_32 {
                ArchSupport::Bit32Obsolete
            } else {
                ArchSupport::Unknown
            }
        }
        Some(None) => {
            let mut hdr = [0u8; 8];
            if f.seek(SeekFrom::Start(0)).is_err() || f.read_exact(&mut hdr).is_err() {
                return ArchSupport::Unknown;
            }
            let magic_le = u32::from_le_bytes(hdr[0..4].try_into().unwrap_or([0; 4]));
            match magic_le {
                0xFEED_FACF | 0xCFFA_EDFE => {
                    let cpu = if magic_le == 0xCFFA_EDFE {
                        u32::from_be_bytes(hdr[4..8].try_into().unwrap_or([0; 4]))
                    } else {
                        u32::from_le_bytes(hdr[4..8].try_into().unwrap_or([0; 4]))
                    };
                    match cpu {
                        0x0100_000C => ArchSupport::Arm64,
                        0x0100_0007 => ArchSupport::Intel64Only,
                        _ => ArchSupport::Unknown,
                    }
                }
                0xFEED_FACE | 0xCEFA_EDFE => ArchSupport::Bit32Obsolete,
                _ => ArchSupport::Unknown,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kb::IgnoreMatcher;
    use tempfile::tempdir;

    #[test]
    fn app_tree_propagates_app_name_to_bundle_and_support_leaves() {
        let dir = tempdir().unwrap();
        let app_path = dir.path().join("Foo.app");
        let support = dir.path().join("Library/Caches/com.test.foo");
        fs::create_dir_all(&app_path).unwrap();
        fs::create_dir_all(&support).unwrap();
        fs::write(support.join("x"), b"data").unwrap();
        let app = InstalledApp {
            name: "Foo".into(),
            bundle_id: "com.test.foo".into(),
            version: "1.0".into(),
            app_path,
            executable_name: Some("Foo".into()),
            source: AppSource::Other,
            arch: ArchSupport::Unknown,
            sparkle_feed_url: None,
            bundle_bytes: 10,
            related_paths: vec![support],
            related_bytes: 4,
            is_protected_apple: false,
            is_running: false,
            vendor_warning: None,
        };
        let root = build_applications_scan_tree(&[app], false, false).unwrap();
        let app_node = &root.children[0];
        assert_eq!(app_node.children.len(), 2);
        for leaf in &app_node.children {
            assert_eq!(leaf.app_name.as_deref(), Some("Foo"), "leaf {}", leaf.title);
        }
    }

    #[test]
    fn reset_tree_blocks_kb_skipped_app_children() {
        let dir = tempdir().unwrap();
        let app_path = dir.path().join("TeamViewer.app");
        let support = dir.path().join("Library/Application Support/TeamViewer");
        fs::create_dir_all(&app_path).unwrap();
        fs::create_dir_all(&support).unwrap();
        fs::write(support.join("data"), b"data").unwrap();
        let app = InstalledApp {
            name: "TeamViewer".into(),
            bundle_id: "com.teamviewer.TeamViewer".into(),
            version: "1.0".into(),
            app_path,
            executable_name: Some("TeamViewer".into()),
            source: AppSource::Other,
            arch: ArchSupport::Unknown,
            sparkle_feed_url: None,
            bundle_bytes: 10,
            related_paths: vec![support.clone()],
            related_bytes: 4,
            is_protected_apple: false,
            is_running: false,
            vendor_warning: None,
        };
        let root = build_applications_scan_tree(std::slice::from_ref(&app), true, false).unwrap();
        let app_node = &root.children[0];
        assert!(!app_node.can_be_selected);
        assert!(app_node.children.iter().all(|c| !c.can_be_selected));
        assert!(app_node.selected_leaves().is_empty());

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let remover = SafeRemover::with_protected(ctx.protected.clone(), true);
        let ledger = uninstall_or_reset_app(&app, true, &remover, &ctx.cancel);
        assert!(
            ledger
                .entries
                .iter()
                .all(|e| matches!(e.outcome, DeletionOutcome::SkippedProtected(_)))
        );
        assert!(support.join("data").exists());
    }

    #[test]
    fn parses_sparkle_appcast_and_compares_versions() {
        let xml = r#"
        <rss><channel>
          <item><enclosure url="https://example.com/1.2.dmg" sparkle:shortVersionString="1.2.0" /></item>
          <item><enclosure url="https://example.com/2.0.dmg" sparkle:shortVersionString="2.0.1" /></item>
        </channel></rss>"#;
        let (ver, url) = parse_sparkle_appcast(xml).unwrap();
        assert_eq!(ver, "2.0.1");
        assert_eq!(url.as_deref(), Some("https://example.com/2.0.dmg"));
        assert!(compare_versions("2.0.1", "1.9.9").is_gt());
        assert!(compare_versions("2.0.0-beta.1", "2.0.0").is_lt());
        assert!(compare_versions("2.0-beta.2", "2.0.1").is_lt());

        let xml2 = r#"
        <rss><channel>
          <item>
            <sparkle:shortVersionString>3.1.0</sparkle:shortVersionString>
            <enclosure url="https://example.com/app.dmg?a=1&amp;b=2" data-version="9.9.9" />
          </item>
        </channel></rss>"#;
        let (ver2, url2) = parse_sparkle_appcast(xml2).unwrap();
        assert_eq!(ver2, "3.1.0");
        assert_eq!(url2.as_deref(), Some("https://example.com/app.dmg?a=1&b=2"));
    }

    #[test]
    fn scans_installed_app_and_leftover_containers() {
        let dir = tempdir().unwrap();
        let apps_dir = dir.path().join("Applications");
        let app_macos = apps_dir.join("MyTool.app/Contents/MacOS");
        fs::create_dir_all(&app_macos).unwrap();

        let mut dict = plist::Dictionary::new();
        dict.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String("com.test.mytool".into()),
        );
        dict.insert("CFBundleName".into(), plist::Value::String("MyTool".into()));
        dict.insert(
            "CFBundleShortVersionString".into(),
            plist::Value::String("1.4".into()),
        );
        dict.insert(
            "CFBundleExecutable".into(),
            plist::Value::String("MyTool".into()),
        );
        plist::Value::Dictionary(dict)
            .to_file_xml(apps_dir.join("MyTool.app/Contents/Info.plist"))
            .unwrap();
        // Thin arm64 MH_MAGIC_64 header
        let mut bin = vec![0u8; 16];
        bin[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
        bin[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes());
        fs::write(app_macos.join("MyTool"), bin).unwrap();

        // Related cache for installed app + orphaned leftover for uninstalled app
        let rel_cache = dir.path().join("Library/Caches/com.test.mytool");
        fs::create_dir_all(&rel_cache).unwrap();
        fs::write(rel_cache.join("c.bin"), vec![1u8; 4096]).unwrap();

        let orphan = dir
            .path()
            .join("Library/Containers/com.old.uninstalled/Data");
        fs::create_dir_all(&orphan).unwrap();
        fs::write(orphan.join("x.dat"), vec![2u8; 4096]).unwrap();

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let apps = scan_installed_apps(&ctx);
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].arch, ArchSupport::Arm64);
        assert_eq!(apps[0].related_paths.len(), 1);

        let leftovers = scan_app_leftovers(&ctx, &apps).unwrap();
        assert_eq!(leftovers.children.len(), 1);
        assert!(leftovers.children[0].title.contains("com.old.uninstalled"));

        // Running app refuses uninstall with SkippedOpenApp when still open (e.g. "kernel_task" or self).
        let mut running = apps[0].clone();
        running.is_running = true;
        running.executable_name = Some("cargo".into());
        running.bundle_id = "com.nonexistent.openapp.test".into();
        if is_process_running("cargo") {
            let remover = SafeRemover::with_protected(ctx.protected.clone(), false);
            let led = uninstall_or_reset_app(&running, false, &remover, &ctx.cancel);
            assert!(matches!(
                led.entries[0].outcome,
                DeletionOutcome::SkippedOpenApp(_)
            ));
            assert!(running.app_path.exists());
        }

        // Brew outdated cask parser check
        let brew_json = br#"{"casks":[{"name":"mytool","installed_versions":["1.4"],"current_version":"1.9"}]}"#;
        let brew_updates = parse_brew_outdated_casks(brew_json, &apps);
        assert_eq!(brew_updates.len(), 1);
        assert_eq!(brew_updates[0].latest_version, "1.9");
    }

    #[test]
    fn resolves_kb_app_leftovers_and_scanner84_vendor_warnings() {
        let dir = tempdir().unwrap();
        let genieo_plist = dir
            .path()
            .join("Library/LaunchAgents/com.genieo.completer.download.plist");
        let ds_store = dir.path().join("Library/Containers/.DS_Store");
        let pem = dir.path().join("Library/Preferences/key.pem");
        let oracle_plist = dir
            .path()
            .join("Library/Preferences/com.oracle.javadeployment.plist");
        fs::create_dir_all(genieo_plist.parent().unwrap()).unwrap();
        fs::create_dir_all(ds_store.parent().unwrap()).unwrap();
        fs::create_dir_all(pem.parent().unwrap()).unwrap();
        fs::write(&genieo_plist, vec![1u8; 4096]).unwrap();
        fs::write(&ds_store, vec![2u8; 4096]).unwrap();
        fs::write(&pem, vec![3u8; 4096]).unwrap();
        fs::write(&oracle_plist, vec![4u8; 4096]).unwrap();

        // Installed PreferencePane (`app_type=5`) protects its own leftover files
        let pref_pane = dir
            .path()
            .join("SystemLibrary/PreferencePanes/DefaultFolderX.prefPane/Contents");
        let dfx_plist = dir
            .path()
            .join("Library/Preferences/com.stclairsoft.DefaultFolderX.plist");
        fs::create_dir_all(&pref_pane).unwrap();
        let mut dfx = plist::Dictionary::new();
        dfx.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String("com.stclairsoft.prefpane.DefaultFolderX".into()),
        );
        dfx.insert(
            "CFBundleName".into(),
            plist::Value::String("Default Folder X".into()),
        );
        plist::Value::Dictionary(dfx)
            .to_file_xml(pref_pane.join("Info.plist"))
            .unwrap();
        fs::write(&dfx_plist, vec![5u8; 4096]).unwrap();

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let leftovers = scan_app_leftovers(&ctx, &[]).unwrap();
        assert!(
            leftovers
                .children
                .iter()
                .any(|n| n.path.as_deref() == Some(genieo_plist.as_path()))
        );
        assert!(
            !leftovers
                .children
                .iter()
                .any(|n| n.path.as_deref() == Some(ds_store.as_path()))
        );
        assert!(
            !leftovers
                .children
                .iter()
                .any(|n| n.path.as_deref() == Some(pem.as_path()))
        );
        assert!(
            !leftovers
                .children
                .iter()
                .any(|n| n.path.as_deref() == Some(oracle_plist.as_path()))
        );
        assert!(
            !leftovers
                .children
                .iter()
                .any(|n| n.path.as_deref() == Some(dfx_plist.as_path()))
        );

        let apps_dir = dir.path().join("Applications");
        let kas = apps_dir.join("Kaspersky.app/Contents");
        let tg = apps_dir.join("Telegram.app/Contents");
        fs::create_dir_all(&kas).unwrap();
        fs::create_dir_all(&tg).unwrap();
        for (p, bid, name) in [
            (&kas, "com.kaspersky.kav", "Kaspersky"),
            (&tg, "ru.keepcoder.Telegram", "Telegram"),
        ] {
            let mut d = plist::Dictionary::new();
            d.insert(
                "CFBundleIdentifier".into(),
                plist::Value::String(bid.into()),
            );
            d.insert("CFBundleName".into(), plist::Value::String(name.into()));
            plist::Value::Dictionary(d)
                .to_file_xml(p.join("Info.plist"))
                .unwrap();
        }
        let found = scan_installed_apps(&ctx);
        let kas_app = found.iter().find(|a| a.name == "Kaspersky").unwrap();
        let tg_app = found.iter().find(|a| a.name == "Telegram").unwrap();
        assert!(kas_app.vendor_warning.is_some());
        assert!(tg_app.vendor_warning.is_none());
    }

    #[test]
    fn app_support_and_leftovers_use_trash() {
        let dir = tempdir().unwrap();
        let app_path = dir.path().join("Foo.app");
        let support = dir.path().join("Library/Caches/com.test.foo");
        fs::create_dir_all(&app_path).unwrap();
        fs::create_dir_all(&support).unwrap();
        fs::write(support.join("x"), b"data").unwrap();
        let app = InstalledApp {
            name: "Foo".into(),
            bundle_id: "com.test.foo".into(),
            version: "1.0".into(),
            app_path,
            executable_name: Some("Foo".into()),
            source: AppSource::Other,
            arch: ArchSupport::Unknown,
            sparkle_feed_url: None,
            bundle_bytes: 10,
            related_paths: vec![support],
            related_bytes: 4,
            is_protected_apple: false,
            is_running: false,
            vendor_warning: None,
        };
        let root = build_applications_scan_tree(&[app], false, false).unwrap();
        let app_node = &root.children[0];
        assert!(
            app_node
                .children
                .iter()
                .all(|c| c.removal_action == RemovalAction::MoveToTrash)
        );

        let orphan = dir.path().join("Library/Containers/com.old.demo/Data");
        fs::create_dir_all(&orphan).unwrap();
        fs::write(orphan.join("x"), b"data").unwrap();
        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let leftovers = scan_app_leftovers(&ctx, &[]).unwrap();
        assert!(
            leftovers
                .children
                .iter()
                .all(|c| c.removal_action == RemovalAction::MoveToTrash)
        );
    }

    #[test]
    fn installer_scan_does_not_autoselect_unrelated_archives() {
        let dir = tempdir().unwrap();
        let dl = dir.path().join("Downloads");
        fs::create_dir_all(&dl).unwrap();
        fs::write(dl.join("email-backup.zip"), vec![1u8; 4096]).unwrap();
        fs::write(dl.join("Mail-2.0.dmg"), vec![2u8; 4096]).unwrap();
        fs::write(dl.join("Firefox-123.dmg"), vec![3u8; 4096]).unwrap();
        let installed = InstalledApp {
            name: "Mail".into(),
            bundle_id: "com.test.mail".into(),
            version: "1.0".into(),
            app_path: dir.path().join("Applications/Mail.app"),
            executable_name: Some("Mail".into()),
            source: AppSource::Other,
            arch: ArchSupport::Unknown,
            sparkle_feed_url: None,
            bundle_bytes: 0,
            related_paths: Vec::new(),
            related_bytes: 0,
            is_protected_apple: false,
            is_running: false,
            vendor_warning: None,
        };
        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let group = scan_installers(&ctx, &[installed]).unwrap();
        let zip = group
            .children
            .iter()
            .find(|n| n.title == "email-backup.zip")
            .unwrap();
        assert!(!zip.recommended);
        assert_eq!(zip.selected, SelectionState::Deselected);
        let dmg = group
            .children
            .iter()
            .find(|n| n.title == "Mail-2.0.dmg")
            .unwrap();
        assert!(dmg.recommended);
        assert_eq!(dmg.selected, SelectionState::Selected);
        let ff = group
            .children
            .iter()
            .find(|n| n.title == "Firefox-123.dmg")
            .unwrap();
        assert!(!ff.recommended);
    }

    #[test]
    fn rejects_empty_and_path_traversal_bundle_metadata() {
        let dir = tempdir().unwrap();
        let apps_dir = dir.path().join("Applications");
        let make_app = |name: &str, bundle_id: &str, display: &str| {
            let contents = apps_dir.join(name).join("Contents");
            fs::create_dir_all(&contents).unwrap();
            let mut d = plist::Dictionary::new();
            d.insert(
                "CFBundleIdentifier".into(),
                plist::Value::String(bundle_id.into()),
            );
            d.insert(
                "CFBundleDisplayName".into(),
                plist::Value::String(display.into()),
            );
            plist::Value::Dictionary(d)
                .to_file_xml(contents.join("Info.plist"))
                .unwrap();
        };
        make_app("EmptyID.app", "", "EmptyID");
        make_app("BadID.app", "../../.evil", "BadID");
        make_app("BadName.app", "com.test.badname", "../../.ssh");
        // A decoy .ssh directory that must not be picked up as related data.
        fs::create_dir_all(dir.path().join(".ssh")).unwrap();

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let apps = scan_installed_apps(&ctx);
        assert_eq!(apps.len(), 1, "apps={apps:?}");
        assert_eq!(apps[0].name, "BadName");
        assert!(
            apps[0].related_paths.iter().all(|p| !p.ends_with(".ssh")),
            "unexpected related paths: {:?}",
            apps[0].related_paths
        );
        assert!(
            find_related_paths_for_bundle(
                dir.path(),
                &dir.path().join("SysLib"),
                "com.test.badname",
                "../../.ssh"
            )
            .is_empty()
        );
    }

    #[test]
    fn related_paths_reject_substring_vendor_collisions() {
        let dir = tempdir().unwrap();
        let home = dir.path();
        let sys_lib = home.join("SysLib");
        let agents = home.join("Library/LaunchAgents");
        let group_c = home.join("Library/Group Containers");
        let crashes = home.join("Library/Logs/DiagnosticReports");
        fs::create_dir_all(&agents).unwrap();
        fs::create_dir_all(&group_c).unwrap();
        fs::create_dir_all(&crashes).unwrap();

        let owned_agent = agents.join("com.foo.helper.plist");
        let owned_group = group_c.join("TEAM123.com.foo");
        let owned_crash = crashes.join("com.foo.crash");
        let other_agent = agents.join("com.foobar.agent.plist");
        let other_group = group_c.join("group.com.foobar");
        let other_crash = crashes.join("com.foobar.crash");
        for p in [
            &owned_agent,
            &owned_group,
            &owned_crash,
            &other_agent,
            &other_group,
            &other_crash,
        ] {
            fs::write(p, b"data").unwrap();
        }

        let related = find_related_paths_for_bundle(home, &sys_lib, "com.foo", "FooApp");
        assert!(related.contains(&owned_agent), "related={related:?}");
        assert!(related.contains(&owned_group), "related={related:?}");
        assert!(related.contains(&owned_crash), "related={related:?}");
        assert!(!related.contains(&other_agent), "related={related:?}");
        assert!(!related.contains(&other_group), "related={related:?}");
        assert!(!related.contains(&other_crash), "related={related:?}");
    }

    #[test]
    fn related_paths_do_not_match_apple_by_bare_name_or_duplicate_matching_bundle_id() {
        let dir = tempdir().unwrap();
        let home = dir.path();
        let sys_lib = home.join("SysLib");
        let gc = home.join("Library/Group Containers");
        let la = home.join("Library/LaunchAgents");
        let sup = home.join("Library/Application Support/com.same.id");
        let cache = home.join("Library/Caches/com.same.id");
        fs::create_dir_all(&gc).unwrap();
        fs::create_dir_all(&la).unwrap();
        fs::create_dir_all(&sup).unwrap();
        fs::create_dir_all(&cache).unwrap();

        let apple_mail = gc.join("group.com.apple.mail");
        let keystone = la.join("com.google.keystone.agent.plist");
        fs::create_dir_all(&apple_mail).unwrap();
        fs::write(&keystone, b"plist").unwrap();

        let mail_related = find_related_paths_for_bundle(home, &sys_lib, "com.thirdparty.mail", "Mail");
        assert!(!mail_related.contains(&apple_mail), "related={mail_related:?}");
        let agent_related = find_related_paths_for_bundle(home, &sys_lib, "com.thirdparty.ag", "Agent");
        assert!(!agent_related.contains(&keystone), "related={agent_related:?}");

        let same_related = find_related_paths_for_bundle(home, &sys_lib, "com.same.id", "com.same.id");
        assert_eq!(
            same_related.iter().filter(|p| *p == &sup).count(),
            1,
            "duplicate Application Support path: {same_related:?}"
        );
        assert_eq!(
            same_related.iter().filter(|p| *p == &cache).count(),
            1,
            "duplicate Caches path: {same_related:?}"
        );
    }

    #[test]
    fn sparkle_url_validator_blocks_ssrf_and_http() {
        let valid = |u| resolve_public_sparkle_url(u).is_some();
        assert!(!valid("http://example.com/appcast.xml"));
        assert!(!valid("https://127.0.0.1/appcast.xml"));
        assert!(!valid("https://localhost/appcast.xml"));
        assert!(!valid("https://169.254.169.254/latest/meta-data"));
        assert!(!valid("https://10.0.0.1/feed.xml"));
        assert!(!valid("https://192.168.1.1/feed.xml"));
        assert!(!valid("https://100.64.0.1/feed.xml"));
        assert!(!valid("https://0.0.0.1/feed.xml"));
        assert!(!valid("https://198.18.0.1/feed.xml"));
        assert!(!valid("https://[64:ff9b::1]/feed.xml"));
        assert!(!valid("https://93.184.216.34:0/feed.xml"));
        assert!(!valid("https://[::1]/feed.xml"));
        assert!(!valid("https://user:pass@93.184.216.34/feed.xml"));
        assert!(valid("https://93.184.216.34/appcast.xml"));
    }

    #[test]
    fn sparkle_parser_ignores_deltas_and_secondary_enclosures() {
        let xml = r#"<rss><channel><item>
            <enclosure url="https://example.com/App-2.0.dmg" sparkle:shortVersionString="2.0" sparkle:version="200"/>
            <sparkle:deltas>
                <enclosure url="https://example.com/App-1.9-2.0.delta" sparkle:shortVersionString="2.0-delta" sparkle:version="201"/>
            </sparkle:deltas>
            <enclosure url="https://example.com/App-2.0-alt.dmg" sparkle:shortVersionString="9.9" sparkle:version="999"/>
        </item></channel></rss>"#;
        let (ver, url) = parse_sparkle_appcast(xml).unwrap();
        assert_eq!(ver, "2.0");
        assert_eq!(url.as_deref(), Some("https://example.com/App-2.0.dmg"));
        assert!(compare_versions("2.0-beta.10", "2.0-beta.2").is_gt());

        let xml2 = r#"<rss><channel><item>
            <enclosure url="https://example.com/App-1.0.dmg" sparkle:shortVersionString="1.0"/>
            <enclosure url="https://example.com/App-9.9.dmg" sparkle:shortVersionString="9.9" sparkle:version="999"/>
            <sparkle:shortVersionString>8.8</sparkle:shortVersionString>
        </item></channel></rss>"#;
        let (ver2, url2) = parse_sparkle_appcast(xml2).unwrap();
        assert_eq!(ver2, "1.0");
        assert_eq!(url2.as_deref(), Some("https://example.com/App-1.0.dmg"));

        assert!(compare_versions("1.0-rc1", "1.0-rc.2").is_lt());
        assert!(compare_versions("1.0-rc-1", "1.0-rc.2").is_lt());
        assert!(compare_versions("2.0-beta10", "2.0-beta2").is_gt());
        assert!(compare_versions("1.0-alpha", "1.0-beta").is_lt());
        assert!(compare_versions("1.0-01", "1.0-1").is_eq());
        assert!(compare_versions("1.0-1", "1.0-rc.1").is_lt());

        let xml3 = r#"<rss><channel>
            <item><sparkle:shortVersionString>1.0<item>
                <enclosure url="https://example.com/App-2.0.dmg" sparkle:shortVersionString="" sparkle:version="200"/>
            </item></channel></rss>"#;
        let (ver3, url3) = parse_sparkle_appcast(xml3).unwrap();
        assert_eq!(ver3, "200");
        assert_eq!(url3.as_deref(), Some("https://example.com/App-2.0.dmg"));

        // CDATA version text, non-macOS sparkle:os skipping, and preserving download URL
        // when a newer enclosure-less item appears.
        let xml4 = r#"<rss><channel>
            <item>
                <sparkle:shortVersionString><![CDATA[2.1]]></sparkle:shortVersionString>
                <enclosure url="https://example.com/App-2.1-win.exe" sparkle:os="windows" sparkle:shortVersionString="9.0"/>
                <enclosure url="https://example.com/App-2.1.dmg"/>
            </item>
            <item>
                <sparkle:shortVersionString>3.0</sparkle:shortVersionString>
            </item>
        </channel></rss>"#;
        let (ver4, url4) = parse_sparkle_appcast(xml4).unwrap();
        assert_eq!(ver4, "2.1");
        assert_eq!(url4.as_deref(), Some("https://example.com/App-2.1.dmg"));

        // Core alpha suffix, uppercase prerelease, and >u64 segments.
        assert!(compare_versions("1.0.2b", "1.0.2a").is_gt());
        assert!(compare_versions("1.0.2a", "1.0.2").is_gt());
        assert!(compare_versions("1.0-BETA.2", "1.0-alpha.9").is_gt());
        assert!(compare_versions("999999999999999999999999.1", "999999999999999999999998.1").is_gt());
    }

    #[test]
    fn detect_macho_arch_rejects_jdk_class_file() {
        let dir = tempdir().unwrap();
        let cls = dir.path().join("Demo.class");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
        bytes.extend_from_slice(&50u32.to_be_bytes()); // Java 6 major version 50
        bytes.resize(128, 0);
        fs::write(&cls, bytes).unwrap();
        assert_eq!(detect_macho_arch(&cls), ArchSupport::Unknown);
    }

    #[test]
    fn third_party_generic_name_does_not_match_apple_support_dirs() {
        let dir = tempdir().unwrap();
        let mail_dir = dir.path().join("Library/Application Support/Mail");
        fs::create_dir_all(&mail_dir).unwrap();
        let found = find_related_paths_for_bundle(
            dir.path(),
            &dir.path().join("SystemLibrary"),
            "com.example.mailclone",
            "Mail",
        );
        assert!(!found.contains(&mail_dir), "leaked Apple dir: {found:?}");

        let mobile_sync = dir.path().join("Library/Application Support/MobileSync");
        let apple_plist_dir = dir
            .path()
            .join("Library/Application Support/com.apple.sharedfilelist");
        let launch_agent = dir.path().join("Library/LaunchAgents/com.other.app.plist");
        fs::create_dir_all(&mobile_sync).unwrap();
        fs::create_dir_all(&apple_plist_dir).unwrap();
        fs::create_dir_all(launch_agent.parent().unwrap()).unwrap();
        fs::write(&launch_agent, b"").unwrap();
        let sys = dir.path().join("SystemLibrary");
        assert!(
            !find_related_paths_for_bundle(dir.path(), &sys, "com.example.t", "MobileSync")
                .contains(&mobile_sync)
        );
        assert!(
            !find_related_paths_for_bundle(
                dir.path(),
                &sys,
                "com.example.t",
                "com.apple.sharedfilelist",
            )
            .contains(&apple_plist_dir)
        );
        assert!(
            !find_related_paths_for_bundle(dir.path(), &sys, "com", "ComTool")
                .contains(&launch_agent)
        );
        assert!(!quit_app_gracefully("-eproperty p : 1"));
    }
}
