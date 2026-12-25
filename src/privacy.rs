use crate::core::{NocruftError, Result, deterministic_node_id};
use crate::optimize::is_process_running;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserKind {
    Safari,
    Chrome,
    Brave,
    Edge,
    Arc,
    Vivaldi,
    Opera,
    Firefox,
    /// macOS system-level privacy stores (Wi-Fi networks, recent items, TCC).
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyDataKind {
    BrowsingHistory,
    Cookies,
    Autofill,
    DownloadsHistory,
    SearchTerms,
    SavedPasswords,
    LocalStorage,
    WebsiteData,
    RecentHistory,
    /// `/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist`
    WifiNetworks,
    /// `~/Library/Application Support/com.apple.sharedfilelist/*Recent*`
    RecentItems,
    /// `/Library/Application Support/com.apple.TCC/TCC.db` (read-only inventory)
    TccPermissions,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyItem {
    pub id: String,
    pub browser: BrowserKind,
    pub kind: PrivacyDataKind,
    pub db_path: PathBuf,
    pub item_count: usize,
    pub browser_running: bool,
}

fn safari_download_history_len(val: &plist::Value) -> Option<usize> {
    match val {
        plist::Value::Array(arr) => Some(arr.len()),
        plist::Value::Dictionary(dict) => dict
            .get("DownloadHistory")
            .and_then(|v| v.as_array())
            .map(|arr| arr.len()),
        _ => None,
    }
}

/// Resolves the real account home from the password database, not the `HOME` env.
fn real_user_home() -> Option<PathBuf> {
    crate::agent::passwd_for_uid(unsafe { libc::getuid() }).map(|(_, dir)| dir)
}

fn is_real_user_home(home: &Path) -> bool {
    let Some(real) = real_user_home() else {
        return false;
    };
    if home == real {
        return true;
    }
    match (home.canonicalize(), real.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Scans installed browser SQLite stores (read-only) for privacy-sensitive records matching `PrivacyService`.
pub fn scan_browser_privacy(home: &Path) -> Vec<PrivacyItem> {
    let mut items = Vec::new();
    let app_sup = home.join("Library/Application Support");

    // 1. Safari (`~/Library/Safari/History.db`, `Downloads.plist`, `Cookies.binarycookies`, `LocalStorage`)
    let running_processes = crate::optimize::running_process_names();
    let safari_running = running_processes.contains("Safari");
    let safari_hist = home.join("Library/Safari/History.db");
    if safari_hist.is_file() {
        let count = count_sqlite(&safari_hist, "SELECT COUNT(*) FROM history_visits");
        if count > 0 {
            items.push(PrivacyItem {
                id: deterministic_node_id(
                    "privacy",
                    "safari_history",
                    &safari_hist.to_string_lossy(),
                ),
                browser: BrowserKind::Safari,
                kind: PrivacyDataKind::BrowsingHistory,
                db_path: safari_hist,
                item_count: count,
                browser_running: safari_running,
            });
        }
    }
    let safari_dl = home.join("Library/Safari/Downloads.plist");
    if let Ok(bytes) =
        crate::fs_guard::read_file_bytes_bounded_nofollow(&safari_dl, 16 * 1024 * 1024)
        && let Ok(val) = plist::Value::from_reader(std::io::Cursor::new(&bytes))
        && let Some(len) = safari_download_history_len(&val)
        && len > 0
    {
        items.push(PrivacyItem {
            id: deterministic_node_id("privacy", "safari_downloads", &safari_dl.to_string_lossy()),
            browser: BrowserKind::Safari,
            kind: PrivacyDataKind::DownloadsHistory,
            db_path: safari_dl,
            item_count: len,
            browser_running: safari_running,
        });
    }
    for cpath in [
        home.join("Library/Cookies/Cookies.binarycookies"),
        home.join("Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies"),
    ] {
        let cookie_count = binarycookies_count(&cpath);
        if cpath.is_file() && cookie_count > 0 {
            items.push(PrivacyItem {
                id: deterministic_node_id("privacy", "safari_cookies", &cpath.to_string_lossy()),
                browser: BrowserKind::Safari,
                kind: PrivacyDataKind::Cookies,
                db_path: cpath,
                item_count: cookie_count,
                browser_running: safari_running,
            });
        }
    }
    let safari_ls = home.join("Library/Safari/LocalStorage");
    if safari_ls.is_dir() {
        let cnt = fs::read_dir(&safari_ls)
            .map(|r| r.flatten().filter(|e| e.path().is_file()).count())
            .unwrap_or(0);
        if cnt > 0 {
            items.push(PrivacyItem {
                id: deterministic_node_id(
                    "privacy",
                    "safari_localstorage",
                    &safari_ls.to_string_lossy(),
                ),
                browser: BrowserKind::Safari,
                kind: PrivacyDataKind::LocalStorage,
                db_path: safari_ls,
                item_count: cnt,
                browser_running: safari_running,
            });
        }
    }
    for wd_dir in [
        home.join("Library/WebKit/com.apple.Safari/WebsiteData"),
        home.join("Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData"),
        home.join("Library/Safari/Databases"),
    ] {
        if wd_dir.is_dir() {
            let cnt = fs::read_dir(&wd_dir)
                .map(|r| r.flatten().count())
                .unwrap_or(0);
            if cnt > 0 {
                items.push(PrivacyItem {
                    id: deterministic_node_id(
                        "privacy",
                        "safari_websitedata",
                        &wd_dir.to_string_lossy(),
                    ),
                    browser: BrowserKind::Safari,
                    kind: PrivacyDataKind::WebsiteData,
                    db_path: wd_dir,
                    item_count: cnt,
                    browser_running: safari_running,
                });
            }
        }
    }
    let safari_recent = home.join("Library/Safari/RecentlyClosedTabs.plist");
    if let Ok(bytes) =
        crate::fs_guard::read_file_bytes_bounded_nofollow(&safari_recent, 16 * 1024 * 1024)
        && let Ok(plist::Value::Dictionary(dict)) =
            plist::Value::from_reader(std::io::Cursor::new(&bytes))
        && let Some(plist::Value::Array(arr)) = dict.get("ClosedTabOrWindowPersistentStates")
        && !arr.is_empty()
    {
        items.push(PrivacyItem {
            id: deterministic_node_id("privacy", "safari_recent", &safari_recent.to_string_lossy()),
            browser: BrowserKind::Safari,
            kind: PrivacyDataKind::RecentHistory,
            db_path: safari_recent,
            item_count: arr.len(),
            browser_running: safari_running,
        });
    }

    // 2. Chromium-family browsers across ALL profiles (`Default`, `Profile *`):
    //    `History` (visits, downloads, keyword_search_terms), `Cookies`, `Web Data` (autofill), `Login Data`
    let chromium_roots = [
        (
            BrowserKind::Chrome,
            "Google Chrome",
            app_sup.join("Google/Chrome"),
        ),
        (
            BrowserKind::Brave,
            "Brave Browser",
            app_sup.join("BraveSoftware/Brave-Browser"),
        ),
        (
            BrowserKind::Edge,
            "Microsoft Edge",
            app_sup.join("Microsoft Edge"),
        ),
        (BrowserKind::Arc, "Arc", app_sup.join("Arc/User Data")),
        (BrowserKind::Vivaldi, "Vivaldi", app_sup.join("Vivaldi")),
        (
            BrowserKind::Opera,
            "Opera",
            app_sup.join("com.operasoftware.Opera"),
        ),
    ];

    for (browser, proc_name, user_data_dir) in chromium_roots {
        if !user_data_dir.is_dir() {
            continue;
        }
        let running = running_processes.contains(proc_name);
        for prof_dir in discover_chromium_profiles(&user_data_dir) {
            let hist_db = prof_dir.join("History");
            if let Ok(conn) = crate::fs_guard::open_sqlite_nofollow_verified(
                &hist_db,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
                None,
            ) {
                let visits = count_sqlite_conn(&conn, "SELECT COUNT(*) FROM visits");
                if visits > 0 {
                    items.push(PrivacyItem {
                        id: deterministic_node_id(
                            "privacy",
                            "chromium_history",
                            &hist_db.to_string_lossy(),
                        ),
                        browser,
                        kind: PrivacyDataKind::BrowsingHistory,
                        db_path: hist_db.clone(),
                        item_count: visits,
                        browser_running: running,
                    });
                }
                let dls = count_sqlite_conn(&conn, "SELECT COUNT(*) FROM downloads");
                if dls > 0 {
                    items.push(PrivacyItem {
                        id: deterministic_node_id(
                            "privacy",
                            "chromium_downloads",
                            &hist_db.to_string_lossy(),
                        ),
                        browser,
                        kind: PrivacyDataKind::DownloadsHistory,
                        db_path: hist_db.clone(),
                        item_count: dls,
                        browser_running: running,
                    });
                }
                // Only `keyword_search_terms` holds typed search history; `keywords` stores
                // configured search engines and custom `@shortcut` definitions.
                let terms = count_sqlite_conn(&conn, "SELECT COUNT(*) FROM keyword_search_terms");
                if terms > 0 {
                    items.push(PrivacyItem {
                        id: deterministic_node_id(
                            "privacy",
                            "chromium_search",
                            &hist_db.to_string_lossy(),
                        ),
                        browser,
                        kind: PrivacyDataKind::SearchTerms,
                        db_path: hist_db,
                        item_count: terms,
                        browser_running: running,
                    });
                }
            }

            for cookies_db in [prof_dir.join("Network/Cookies"), prof_dir.join("Cookies")]
                .into_iter()
                .filter(|p| p.is_file())
            {
                let cnt = count_sqlite(&cookies_db, "SELECT COUNT(*) FROM cookies");
                if cnt > 0 {
                    items.push(PrivacyItem {
                        id: deterministic_node_id(
                            "privacy",
                            "chromium_cookies",
                            &cookies_db.to_string_lossy(),
                        ),
                        browser,
                        kind: PrivacyDataKind::Cookies,
                        db_path: cookies_db,
                        item_count: cnt,
                        browser_running: running,
                    });
                }
            }

            let web_data = prof_dir.join("Web Data");
            if web_data.is_file() {
                let cnt = count_sqlite(&web_data, "SELECT COUNT(*) FROM autofill");
                if cnt > 0 {
                    items.push(PrivacyItem {
                        id: deterministic_node_id(
                            "privacy",
                            "chromium_autofill",
                            &web_data.to_string_lossy(),
                        ),
                        browser,
                        kind: PrivacyDataKind::Autofill,
                        db_path: web_data,
                        item_count: cnt,
                        browser_running: running,
                    });
                }
            }

            let login_data = prof_dir.join("Login Data");
            if login_data.is_file() {
                let cnt = count_sqlite(&login_data, "SELECT COUNT(*) FROM logins");
                if cnt > 0 {
                    items.push(PrivacyItem {
                        id: deterministic_node_id(
                            "privacy",
                            "chromium_logins",
                            &login_data.to_string_lossy(),
                        ),
                        browser,
                        kind: PrivacyDataKind::SavedPasswords,
                        db_path: login_data,
                        item_count: cnt,
                        browser_running: running,
                    });
                }
            }
        }
    }

    // 3. Firefox profiles (`profiles.ini` -> `places.sqlite`, `cookies.sqlite`, `formhistory.sqlite`)
    let ff_dir = app_sup.join("Firefox");
    let ff_running = running_processes.contains("firefox");
    for prof in discover_firefox_profiles(&ff_dir) {
        let places = prof.join("places.sqlite");
        if places.is_file() {
            let cnt = count_sqlite(&places, "SELECT COUNT(*) FROM moz_historyvisits");
            if cnt > 0 {
                items.push(PrivacyItem {
                    id: deterministic_node_id(
                        "privacy",
                        "firefox_history",
                        &places.to_string_lossy(),
                    ),
                    browser: BrowserKind::Firefox,
                    kind: PrivacyDataKind::BrowsingHistory,
                    db_path: places,
                    item_count: cnt,
                    browser_running: ff_running,
                });
            }
        }
        let cookies = prof.join("cookies.sqlite");
        if cookies.is_file() {
            let cnt = count_sqlite(&cookies, "SELECT COUNT(*) FROM moz_cookies");
            if cnt > 0 {
                items.push(PrivacyItem {
                    id: deterministic_node_id(
                        "privacy",
                        "firefox_cookies",
                        &cookies.to_string_lossy(),
                    ),
                    browser: BrowserKind::Firefox,
                    kind: PrivacyDataKind::Cookies,
                    db_path: cookies,
                    item_count: cnt,
                    browser_running: ff_running,
                });
            }
        }
        let formhist = prof.join("formhistory.sqlite");
        if formhist.is_file() {
            let cnt = count_sqlite(&formhist, "SELECT COUNT(*) FROM moz_formhistory");
            if cnt > 0 {
                items.push(PrivacyItem {
                    id: deterministic_node_id(
                        "privacy",
                        "firefox_autofill",
                        &formhist.to_string_lossy(),
                    ),
                    browser: BrowserKind::Firefox,
                    kind: PrivacyDataKind::Autofill,
                    db_path: formhist,
                    item_count: cnt,
                    browser_running: ff_running,
                });
            }
        }
        let logins_json = prof.join("logins.json");
        if let Ok(bytes) =
            crate::fs_guard::read_file_bytes_bounded_nofollow(&logins_json, 16 * 1024 * 1024)
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
            && let Some(arr) = val.get("logins").and_then(|v| v.as_array())
            && !arr.is_empty()
        {
            items.push(PrivacyItem {
                id: deterministic_node_id(
                    "privacy",
                    "firefox_logins",
                    &logins_json.to_string_lossy(),
                ),
                browser: BrowserKind::Firefox,
                kind: PrivacyDataKind::SavedPasswords,
                db_path: logins_json,
                item_count: arr.len(),
                browser_running: ff_running,
            });
        }
    }

    // 4. System-level privacy stores (Wi-Fi, recent items shared file lists, TCC inventory).
    // Only for the real account home — temp/overridden HOME roots must not scan host data.
    if is_real_user_home(home) {
        items.extend(scan_system_privacy(home));
    }

    items
}

/// Scans system-level privacy stores: known Wi-Fi networks, recent items, TCC permissions.
fn scan_system_privacy(home: &Path) -> Vec<PrivacyItem> {
    let mut items = Vec::new();

    // Wi-Fi known networks (`/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist`)
    let airport =
        Path::new("/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist");
    if let Ok(bytes) =
        crate::fs_guard::read_file_bytes_bounded_nofollow(airport, 16 * 1024 * 1024)
        && let Ok(plist::Value::Dictionary(d)) =
            plist::Value::from_reader(std::io::Cursor::new(&bytes))
        && let Some(networks) = d.get("KnownNetworks").and_then(|v| v.as_dictionary())
        && !networks.is_empty()
    {
        items.push(PrivacyItem {
            id: deterministic_node_id("privacy", "system_wifi", "airport.preferences"),
            browser: BrowserKind::System,
            kind: PrivacyDataKind::WifiNetworks,
            db_path: airport.to_path_buf(),
            item_count: networks.len(),
            browser_running: false,
        });
    }

    // Recent items shared-file lists (`~/Library/Application Support/com.apple.sharedfilelist/*Recent*`)
    let sfl_dir = home.join("Library/Application Support/com.apple.sharedfilelist");
    if sfl_dir.is_dir()
        && let Ok(rd) = fs::read_dir(&sfl_dir)
    {
        let recent: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.contains("Recent"))
                    .unwrap_or(false)
            })
            .collect();
        if !recent.is_empty() {
            let total_files: usize = recent.len();
            items.push(PrivacyItem {
                id: deterministic_node_id("privacy", "system_recent_items", "sfl"),
                browser: BrowserKind::System,
                kind: PrivacyDataKind::RecentItems,
                db_path: sfl_dir,
                item_count: total_files,
                browser_running: false,
            });
        }
    }

    // TCC permissions count (`/Library/Application Support/com.apple.TCC/TCC.db`, system DB)
    let tcc_db = Path::new("/Library/Application Support/com.apple.TCC/TCC.db");
    if tcc_db.is_file() {
        let cnt = count_sqlite(tcc_db, "SELECT COUNT(*) FROM access");
        if cnt > 0 {
            items.push(PrivacyItem {
                id: deterministic_node_id("privacy", "system_tcc", "tcc.db"),
                browser: BrowserKind::System,
                kind: PrivacyDataKind::TccPermissions,
                db_path: tcc_db.to_path_buf(),
                item_count: cnt,
                browser_running: false,
            });
        }
    }

    items
}

/// Counts cookies in a Safari `Cookies.binarycookies` file (`cook` header followed
/// by `numPages` big-endian page sizes; pages sit sequentially starting at `8 + 4 * numPages`).
/// Returns 0 for a missing/empty/unparseable file so an emptied store is not
/// reported again.
fn binarycookies_count(path: &Path) -> usize {
    let Ok(bytes) = crate::fs_guard::read_file_bytes_bounded_nofollow(path, 16 * 1024 * 1024)
    else {
        return 0;
    };
    if bytes.len() < 8 || &bytes[..4] != b"cook" {
        return 0;
    }
    let num_pages = u32::from_be_bytes(bytes[4..8].try_into().unwrap_or([0; 4])) as usize;
    let Some(mut offset) = num_pages.checked_mul(4).and_then(|n| 8usize.checked_add(n)) else {
        return 0;
    };
    if num_pages == 0 || bytes.len() < offset {
        return 0;
    }
    let mut total = 0usize;
    for i in 0..num_pages {
        let size_pos = 8 + i * 4;
        let page_size =
            u32::from_be_bytes(bytes[size_pos..size_pos + 4].try_into().unwrap_or([0; 4])) as usize;
        let Some(page_end) = offset.checked_add(page_size) else {
            break;
        };
        if page_size < 8 || page_end > bytes.len() {
            break;
        }
        let count = u32::from_le_bytes(
            bytes[offset + 4..offset + 8]
                .try_into()
                .unwrap_or([0; 4]),
        ) as usize;
        total = total.saturating_add(count);
        offset = page_end;
    }
    total
}

fn discover_chromium_profiles(user_data_dir: &Path) -> Vec<PathBuf> {
    let mut profiles = Vec::new();
    let def = user_data_dir.join("Default");
    if def.is_dir() {
        profiles.push(def);
    }
    if let Ok(rd) = fs::read_dir(user_data_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            let name = ent.file_name().to_string_lossy().to_string();
            if p.is_dir() && name.starts_with("Profile ") && !profiles.contains(&p) {
                profiles.push(p);
            }
        }
    }
    if profiles.is_empty()
        && (user_data_dir.join("History").is_file()
            || user_data_dir.join("Cookies").is_file()
            || user_data_dir.join("Network/Cookies").is_file())
    {
        profiles.push(user_data_dir.to_path_buf());
    }
    profiles
}

/// Process name for a browser family (used for a live running check at clean time).
fn browser_process_name(browser: BrowserKind) -> &'static str {
    match browser {
        BrowserKind::Safari => "Safari",
        BrowserKind::Chrome => "Google Chrome",
        BrowserKind::Brave => "Brave Browser",
        BrowserKind::Edge => "Microsoft Edge",
        BrowserKind::Arc => "Arc",
        BrowserKind::Vivaldi => "Vivaldi",
        BrowserKind::Opera => "Opera",
        BrowserKind::Firefox => "firefox",
        BrowserKind::System => "system",
    }
}

/// True when the browser is running right now. The scan-time flag is only a
/// hint; a browser launched after the scan must still block mutation.
fn browser_is_running_now(item: &PrivacyItem) -> bool {
    if item.browser == BrowserKind::System {
        return false;
    }
    if item.browser_running {
        return true;
    }
    // Only consult the live process table for the real user profile; temp test
    // fixtures under a synthetic root are not affected by real running browsers.
    let home = real_user_home().unwrap_or_else(crate::core::home_dir);
    if crate::fs_guard::norm_path_key_icase(&item.db_path)
        .starts_with(crate::fs_guard::norm_path_key_icase(&home))
    {
        return is_process_running(browser_process_name(item.browser));
    }
    false
}

/// Writes `bytes` to a sibling temp file, flushes, then renames over `path`
/// (atomic replace so a crash never leaves a truncated browser data file).
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    crate::fs_guard::ensure_no_symlink_chain(path)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("data");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(".{fname}.nocruft.{}_{}.tmp", std::process::id(), nanos));
    let original = fs::symlink_metadata(path).ok();
    if original.as_ref().is_some_and(|m| m.file_type().is_symlink()) {
        return Err(NocruftError::SymlinkEscape(format!(
            "refused to replace symlink privacy file '{}'",
            path.display()
        )));
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    if let Err(e) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    drop(file);
    if let Some(meta) = &original {
        if let Err(e) = fs::set_permissions(&tmp, meta.permissions()) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        if unsafe { libc::geteuid() } == 0 {
            let c_tmp = match CString::new(tmp.as_os_str().as_bytes()) {
                Ok(c) => c,
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    return Err(NocruftError::InvalidInput(format!("invalid temp path: {e}")));
                }
            };
            let rc = unsafe { libc::chown(c_tmp.as_ptr(), meta.uid(), meta.gid()) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                let _ = fs::remove_file(&tmp);
                return Err(err.into());
            }
        }
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// Minimal valid header-only Safari `Cookies.binarycookies` file (zero cookies).
fn empty_binarycookies() -> Vec<u8> {
    // "cook" + numPages(1) + pageSize(12); page = 0x00000100 + numCookies(0) + pageFooter(0)
    let mut out = Vec::new();
    out.extend_from_slice(b"cook");
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&12u32.to_be_bytes()); // page size (magic + count + footer)
    out.extend_from_slice(&0x0000_0100u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // page footer
    out.extend_from_slice(&0u32.to_be_bytes()); // file footer
    out
}

/// Clears selected browser privacy records using the exact SQL statements observed in `PrivacyService`,
/// refusing mutation while the browser is running.
pub fn clean_privacy_item(item: &PrivacyItem, dry_run: bool) -> Result<usize> {
    if browser_is_running_now(item) {
        return Err(NocruftError::Protected(format!(
            "{:?} is currently running — quit it before clearing privacy data",
            item.browser
        )));
    }
    if item.browser == BrowserKind::System && item.kind == PrivacyDataKind::TccPermissions {
        return Err(NocruftError::Protected(
            "TCC permissions are system-managed and can only be reset in System Settings".into(),
        ));
    }
    if dry_run {
        return Ok(item.item_count);
    }
    crate::fs_guard::ensure_no_symlink_chain(&item.db_path)?;

    if item.browser == BrowserKind::System {
        match item.kind {
            PrivacyDataKind::WifiNetworks => {
                // Remove the KnownNetworks dictionary, preserving other plist keys.
                let bytes = crate::fs_guard::read_file_bytes_bounded_nofollow(
                    &item.db_path,
                    16 * 1024 * 1024,
                )
                .map_err(|e| NocruftError::InvalidInput(format!("failed to read Wi-Fi preferences plist: {e}")))?;
                let mut d = match plist::Value::from_reader(std::io::Cursor::new(&bytes)) {
                    Ok(plist::Value::Dictionary(d)) => d,
                    Ok(_) => {
                        return Err(NocruftError::InvalidInput(
                            "unexpected Wi-Fi preferences plist root type".into(),
                        ));
                    }
                    Err(e) => {
                        return Err(NocruftError::InvalidInput(format!(
                            "failed to read Wi-Fi preferences plist: {e}"
                        )));
                    }
                };
                d.remove("KnownNetworks");
                let mut buf = Vec::new();
                plist::Value::Dictionary(d)
                    .to_writer_binary(&mut buf)
                    .map_err(|e| NocruftError::InvalidInput(e.to_string()))?;
                write_atomic(&item.db_path, &buf)?;
                return Ok(item.item_count);
            }
            PrivacyDataKind::RecentItems => {
                // Remove the recent-items .sfl4 files inside the sharedfilelist dir.
                let rd = match fs::read_dir(&item.db_path) {
                    Ok(rd) => rd,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
                    Err(e) => return Err(e.into()),
                };
                let mut removed = 0usize;
                for ent in rd {
                    let p = ent?.path();
                    if let Some(n) = p.file_name().and_then(|n| n.to_str())
                        && n.contains("Recent")
                        && fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file())
                    {
                        match fs::remove_file(&p) {
                            Ok(()) => removed += 1,
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => return Err(e.into()),
                        }
                    }
                }
                return Ok(removed);
            }
            _ => {
                return Err(NocruftError::InvalidInput(
                    "unsupported system privacy kind".into(),
                ));
            }
        }
    }

    if item.browser == BrowserKind::Safari && item.kind == PrivacyDataKind::DownloadsHistory {
        let bytes =
            crate::fs_guard::read_file_bytes_bounded_nofollow(&item.db_path, 16 * 1024 * 1024)
                .map_err(|e| NocruftError::InvalidInput(e.to_string()))?;
        let mut val = plist::Value::from_reader(std::io::Cursor::new(&bytes))
            .map_err(|e| NocruftError::InvalidInput(e.to_string()))?;
        match &mut val {
            plist::Value::Array(arr) => arr.clear(),
            plist::Value::Dictionary(dict) => {
                dict.insert("DownloadHistory".into(), plist::Value::Array(Vec::new()));
            }
            _ => {
                return Err(NocruftError::InvalidInput(
                    "unexpected Downloads.plist root type".into(),
                ));
            }
        }
        let mut buf = Vec::new();
        val.to_writer_binary(&mut buf)
            .map_err(|e| NocruftError::InvalidInput(e.to_string()))?;
        write_atomic(&item.db_path, &buf)?;
        return Ok(item.item_count);
    }
    if item.browser == BrowserKind::Safari && item.kind == PrivacyDataKind::Cookies {
        let meta = fs::symlink_metadata(&item.db_path)?;
        if meta.file_type().is_symlink() {
            return Err(NocruftError::SymlinkEscape(format!(
                "refused symlinked privacy file '{}'",
                item.db_path.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(NocruftError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("privacy file is not a regular file: {}", item.db_path.display()),
            )));
        }
        // Empty the cookie store in place (keep a valid binarycookies file)
        // rather than deleting the whole file.
        write_atomic(&item.db_path, &empty_binarycookies())?;
        return Ok(item.item_count);
    }
    if item.browser == BrowserKind::Safari && item.kind == PrivacyDataKind::LocalStorage {
        let rd = match fs::read_dir(&item.db_path) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let mut removed = 0usize;
        for ent in rd {
            let p = ent?.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_file() {
                match fs::remove_file(&p) {
                    Ok(()) => removed += 1,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        return Ok(removed);
    }
    if item.browser == BrowserKind::Safari && item.kind == PrivacyDataKind::WebsiteData {
        let rd = match fs::read_dir(&item.db_path) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let remover = crate::fs_guard::SafeRemover::with_protected(
            crate::fs_guard::ProtectedFolderSet::default_system(),
            false,
        );
        let mut removed = 0usize;
        for ent in rd {
            let p = ent?.path();
            match remover.remove_item(&p) {
                Ok(()) => removed += 1,
                Err(NocruftError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        return Ok(removed);
    }
    if item.browser == BrowserKind::Safari && item.kind == PrivacyDataKind::RecentHistory {
        // Preserve every other key in the plist; only clear the closed-tab list.
        let bytes =
            crate::fs_guard::read_file_bytes_bounded_nofollow(&item.db_path, 16 * 1024 * 1024)
                .map_err(|e| {
                    NocruftError::InvalidInput(format!("failed to read RecentlyClosedTabs.plist: {e}"))
                })?;
        let mut dict = match plist::Value::from_reader(std::io::Cursor::new(&bytes)) {
            Ok(plist::Value::Dictionary(d)) => d,
            Ok(_) => {
                return Err(NocruftError::InvalidInput(
                    "unexpected RecentlyClosedTabs.plist root type".into(),
                ));
            }
            Err(e) => {
                return Err(NocruftError::InvalidInput(format!(
                    "failed to read RecentlyClosedTabs.plist: {e}"
                )));
            }
        };
        dict.insert(
            "ClosedTabOrWindowPersistentStates".into(),
            plist::Value::Array(Vec::new()),
        );
        let mut buf = Vec::new();
        plist::Value::Dictionary(dict)
            .to_writer_binary(&mut buf)
            .map_err(|e| NocruftError::InvalidInput(e.to_string()))?;
        write_atomic(&item.db_path, &buf)?;
        return Ok(item.item_count);
    }
    if item.browser == BrowserKind::Firefox && item.kind == PrivacyDataKind::SavedPasswords {
        // Keep any other top-level keys (`potentiallyVulnerablePasswords`, etc.).
        let bytes =
            crate::fs_guard::read_file_bytes_bounded_nofollow(&item.db_path, 16 * 1024 * 1024)
                .map_err(|e| NocruftError::InvalidInput(format!("failed to read logins.json: {e}")))?;
        let raw = String::from_utf8(bytes)
            .map_err(|e| NocruftError::InvalidInput(format!("failed to read logins.json: {e}")))?;
        let mut val: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| NocruftError::InvalidInput(format!("invalid logins.json: {e}")))?;
        if !val.is_object() {
            return Err(NocruftError::InvalidInput(
                "unexpected logins.json root type".into(),
            ));
        }
        val["logins"] = serde_json::json!([]);
        let out = serde_json::to_string(&val)
            .map_err(|e| NocruftError::InvalidInput(format!("failed serializing logins.json: {e}")))?;
        write_atomic(&item.db_path, out.as_bytes())?;
        return Ok(item.item_count);
    }

    let sql = match (item.browser, item.kind) {
        (BrowserKind::Safari, PrivacyDataKind::BrowsingHistory) => {
            "DELETE FROM history_visits; DELETE FROM history_items WHERE id NOT IN (SELECT DISTINCT history_item FROM history_visits);"
        }
        (
            BrowserKind::Chrome
            | BrowserKind::Brave
            | BrowserKind::Edge
            | BrowserKind::Arc
            | BrowserKind::Vivaldi
            | BrowserKind::Opera,
            PrivacyDataKind::BrowsingHistory,
        ) => "DELETE FROM visits; DELETE FROM urls;",
        (
            BrowserKind::Chrome
            | BrowserKind::Brave
            | BrowserKind::Edge
            | BrowserKind::Arc
            | BrowserKind::Vivaldi
            | BrowserKind::Opera,
            PrivacyDataKind::DownloadsHistory,
        ) => "DELETE FROM downloads;",
        (
            BrowserKind::Chrome
            | BrowserKind::Brave
            | BrowserKind::Edge
            | BrowserKind::Arc
            | BrowserKind::Vivaldi
            | BrowserKind::Opera,
            PrivacyDataKind::SearchTerms,
        ) => "DELETE FROM keyword_search_terms;",
        (
            BrowserKind::Chrome
            | BrowserKind::Brave
            | BrowserKind::Edge
            | BrowserKind::Arc
            | BrowserKind::Vivaldi
            | BrowserKind::Opera,
            PrivacyDataKind::Cookies,
        ) => "DELETE FROM cookies;",
        (
            BrowserKind::Chrome
            | BrowserKind::Brave
            | BrowserKind::Edge
            | BrowserKind::Arc
            | BrowserKind::Vivaldi
            | BrowserKind::Opera,
            PrivacyDataKind::Autofill,
        ) => "DELETE FROM autofill;",
        (
            BrowserKind::Chrome
            | BrowserKind::Brave
            | BrowserKind::Edge
            | BrowserKind::Arc
            | BrowserKind::Vivaldi
            | BrowserKind::Opera,
            PrivacyDataKind::SavedPasswords,
        ) => "DELETE FROM logins;",
        (BrowserKind::Firefox, PrivacyDataKind::BrowsingHistory) => {
            // Preserve bookmarked URLs during history cleanup.
            "DELETE FROM moz_places WHERE id NOT IN (SELECT fk FROM moz_bookmarks WHERE fk NOT NULL); DELETE FROM moz_historyvisits;"
        }
        (BrowserKind::Firefox, PrivacyDataKind::Cookies) => "DELETE FROM moz_cookies;",
        (BrowserKind::Firefox, PrivacyDataKind::Autofill) => "DELETE FROM moz_formhistory;",
        _ => {
            return Err(NocruftError::InvalidInput(
                "unsupported privacy item combination".into(),
            ));
        }
    };

    let mut conn = crate::fs_guard::open_sqlite_nofollow_verified(
        &item.db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        None,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(2))?;
    // Overwrite deleted pages rather than leaving them in free pages / WAL.
    let _ = conn.execute_batch("PRAGMA secure_delete = ON;");
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute_batch(sql)?;
    if item.kind == PrivacyDataKind::DownloadsHistory
        && item.browser != BrowserKind::Safari
        && item.browser != BrowserKind::Firefox
    {
        let has_chains: bool = tx.query_row(
            "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name='downloads_url_chains'",
            [],
            |r| r.get(0),
        )?;
        if has_chains {
            tx.execute("DELETE FROM downloads_url_chains", [])?;
        }
    }
    tx.commit()?;
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    Ok(item.item_count)
}

fn discover_firefox_profiles(ff_dir: &Path) -> Vec<PathBuf> {
    let profiles_ini = ff_dir.join("profiles.ini");
    let Ok(bytes) =
        crate::fs_guard::read_file_bytes_bounded_nofollow(&profiles_ini, 16 * 1024 * 1024)
    else {
        return Vec::new();
    };
    let Ok(raw) = String::from_utf8(bytes) else {
        return Vec::new();
    };
    let mut is_relative = true;
    let mut out = Vec::new();
    for line in raw.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            is_relative = true;
        } else if let Some(val) = l.strip_prefix("IsRelative=") {
            is_relative = val.trim() == "1";
        } else if let Some(p) = l.strip_prefix("Path=") {
            let prof = if is_relative {
                ff_dir.join(p.trim())
            } else {
                PathBuf::from(p.trim())
            };
            if prof.is_dir() {
                out.push(prof);
            }
        }
    }
    out
}

fn count_sqlite_conn(conn: &Connection, query: &str) -> usize {
    conn.query_row(query, [], |r| r.get::<_, i64>(0))
        .map(|v| v.max(0) as usize)
        .unwrap_or(0)
}

fn count_sqlite(db_path: &Path, query: &str) -> usize {
    let Ok(conn) = crate::fs_guard::open_sqlite_nofollow_verified(
        db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        None,
    ) else {
        return 0;
    };
    count_sqlite_conn(&conn, query)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn binarycookies_parses_page_sizes_and_more_than_64_pages() {
        let bytes = empty_binarycookies();
        assert_eq!(u32::from_be_bytes(bytes[8..12].try_into().unwrap()), 12);
        let dir = tempdir().unwrap();
        let p = dir.path().join("Cookies.binarycookies");
        fs::write(&p, &bytes).unwrap();
        assert_eq!(binarycookies_count(&p), 0);

        // 70 pages with distinct page sizes and non-zero cookie counts.
        let num_pages = 70u32;
        let mut multi = Vec::new();
        multi.extend_from_slice(b"cook");
        multi.extend_from_slice(&num_pages.to_be_bytes());
        for i in 0..num_pages {
            let page_size = 16u32 + (i % 4) * 4;
            multi.extend_from_slice(&page_size.to_be_bytes());
        }
        let mut expected = 0usize;
        for i in 0..num_pages {
            let page_size = (16 + (i % 4) * 4) as usize;
            let count = (i % 5) + 1;
            expected += count as usize;
            multi.extend_from_slice(&0x0000_0100u32.to_be_bytes());
            multi.extend_from_slice(&count.to_le_bytes());
            multi.resize(multi.len() + (page_size - 8), 0);
        }
        multi.extend_from_slice(&0u32.to_be_bytes());
        let mp = dir.path().join("Multi.binarycookies");
        fs::write(&mp, &multi).unwrap();
        assert_eq!(binarycookies_count(&mp), expected);
    }

    #[test]
    fn cleans_safari_downloads_top_level_array() {
        let dir = tempdir().unwrap();
        let safari = dir.path().join("Library/Safari");
        fs::create_dir_all(&safari).unwrap();
        let plist_path = safari.join("Downloads.plist");
        plist::Value::Array(vec![
            plist::Value::String("a.dmg".into()),
            plist::Value::String("b.dmg".into()),
        ])
        .to_file_xml(&plist_path)
        .unwrap();
        let mut items = scan_browser_privacy(dir.path());
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].item_count, 2);
        items[0].browser_running = false;
        clean_privacy_item(&items[0], false).unwrap();
        let val = plist::Value::from_file(&plist_path).unwrap();
        assert!(matches!(val, plist::Value::Array(arr) if arr.is_empty()));
    }

    #[test]
    fn write_atomic_preserves_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let p = dir.path().join("logins.json");
        fs::write(&p, b"{}").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        write_atomic(&p, b"{\"logins\":[]}").unwrap();
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read_to_string(&p).unwrap(), "{\"logins\":[]}");
    }

    #[test]
    fn tcc_dry_run_is_rejected_not_cleared() {
        let item = PrivacyItem {
            id: "tcc".into(),
            browser: BrowserKind::System,
            kind: PrivacyDataKind::TccPermissions,
            db_path: PathBuf::from("/nonexistent/TCC.db"),
            item_count: 1,
            browser_running: false,
        };
        assert!(matches!(
            clean_privacy_item(&item, true),
            Err(NocruftError::Protected(_))
        ));
    }

    #[test]
    fn scans_and_cleans_firefox_preserving_bookmarks() {
        let dir = tempdir().unwrap();
        let ff_dir = dir.path().join("Library/Application Support/Firefox");
        let prof = ff_dir.join("Profiles/default");
        fs::create_dir_all(&prof).unwrap();
        fs::write(
            ff_dir.join("profiles.ini"),
            "[Profile0]\nIsRelative=1\nPath=Profiles/default\n",
        )
        .unwrap();

        let places = prof.join("places.sqlite");
        let conn = Connection::open(&places).unwrap();
        conn.execute_batch(
            "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT);
             CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, fk INTEGER);
             CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER);
             INSERT INTO moz_places VALUES (1, 'https://bookmarked.example'), (2, 'https://temp.example');
             INSERT INTO moz_bookmarks VALUES (10, 1);
             INSERT INTO moz_historyvisits VALUES (100, 1), (101, 2);",
        )
        .unwrap();
        drop(conn);

        let items = scan_browser_privacy(dir.path());
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].item_count, 2);

        clean_privacy_item(&items[0], false).unwrap();
        let conn2 = Connection::open(&places).unwrap();
        let remaining_places: i64 = conn2
            .query_row("SELECT COUNT(*) FROM moz_places", [], |r| r.get(0))
            .unwrap();
        let remaining_visits: i64 = conn2
            .query_row("SELECT COUNT(*) FROM moz_historyvisits", [], |r| r.get(0))
            .unwrap();
        assert_eq!(remaining_places, 1, "bookmarked place must be preserved");
        assert_eq!(remaining_visits, 0);
    }

    #[test]
    fn scans_and_cleans_chromium_profiles_safari_downloads_and_firefox_logins() {
        let dir = tempdir().unwrap();
        let chrome_p1 = dir
            .path()
            .join("Library/Application Support/Google/Chrome/Profile 1");
        fs::create_dir_all(&chrome_p1).unwrap();
        let login_db = chrome_p1.join("Login Data");
        let conn = Connection::open(&login_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE logins (origin_url TEXT); INSERT INTO logins VALUES ('https://a.test');",
        )
        .unwrap();
        drop(conn);

        let safari_dir = dir.path().join("Library/Safari");
        fs::create_dir_all(&safari_dir).unwrap();
        let mut dl_dict = plist::Dictionary::new();
        dl_dict.insert(
            "DownloadHistory".into(),
            plist::Value::Array(vec![plist::Value::String("file.dmg".into())]),
        );
        plist::Value::Dictionary(dl_dict)
            .to_file_xml(safari_dir.join("Downloads.plist"))
            .unwrap();

        let ff_dir = dir.path().join("Library/Application Support/Firefox");
        let prof = ff_dir.join("Profiles/p1");
        fs::create_dir_all(&prof).unwrap();
        fs::write(
            ff_dir.join("profiles.ini"),
            "[Profile0]\nIsRelative=1\nPath=Profiles/p1\n",
        )
        .unwrap();
        fs::write(prof.join("logins.json"), r#"{"logins":[{"id":1}]}"#).unwrap();

        let safari_wd = dir
            .path()
            .join("Library/WebKit/com.apple.Safari/WebsiteData/origin1");
        fs::create_dir_all(&safari_wd).unwrap();
        fs::write(safari_wd.join("data.sqlite3"), b"db").unwrap();

        let mut recent_dict = plist::Dictionary::new();
        recent_dict.insert(
            "ClosedTabOrWindowPersistentStates".into(),
            plist::Value::Array(vec![plist::Value::String("tab1".into())]),
        );
        plist::Value::Dictionary(recent_dict)
            .to_file_xml(safari_dir.join("RecentlyClosedTabs.plist"))
            .unwrap();

        let items = scan_browser_privacy(dir.path());
        assert_eq!(items.len(), 5);
        for mut item in items {
            if item.browser_running {
                assert!(matches!(
                    clean_privacy_item(&item, false),
                    Err(NocruftError::Protected(_))
                ));
                item.browser_running = false;
            }
            assert_eq!(clean_privacy_item(&item, false).unwrap(), 1);
        }
        assert!(scan_browser_privacy(dir.path()).is_empty());
    }

    #[test]
    fn system_privacy_is_skipped_for_overridden_home() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!is_real_user_home(dir.path()));
        if let Some(real) = real_user_home() {
            assert!(is_real_user_home(&real));
        }
    }

    #[test]
    fn cleans_local_storage_and_reports_real_removed_count() {
        let dir = tempdir().unwrap();
        let ls = dir.path().join("LocalStorage");
        fs::create_dir_all(&ls).unwrap();
        fs::write(ls.join("a.localstorage"), b"a").unwrap();
        fs::write(ls.join("b.localstorage"), b"b").unwrap();
        let item = PrivacyItem {
            id: "ls".into(),
            browser: BrowserKind::Safari,
            kind: PrivacyDataKind::LocalStorage,
            db_path: ls.clone(),
            item_count: 2,
            browser_running: false,
        };
        // Keep the live-browser check away from the real home.
        assert_eq!(clean_privacy_item(&item, false).unwrap(), 2);
        assert_eq!(fs::read_dir(&ls).unwrap().count(), 0);
    }

    #[test]
    fn malformed_browser_state_is_not_overwritten() {
        let dir = tempdir().unwrap();
        let recent = dir.path().join("RecentlyClosedTabs.plist");
        fs::write(&recent, b"not a plist").unwrap();
        let recent_item = PrivacyItem {
            id: "recent".into(),
            browser: BrowserKind::Safari,
            kind: PrivacyDataKind::RecentHistory,
            db_path: recent.clone(),
            item_count: 1,
            browser_running: false,
        };
        assert!(clean_privacy_item(&recent_item, false).is_err());
        assert_eq!(fs::read(&recent).unwrap(), b"not a plist");

        let logins = dir.path().join("logins.json");
        fs::write(&logins, b"{not json").unwrap();
        let login_item = PrivacyItem {
            id: "logins".into(),
            browser: BrowserKind::Firefox,
            kind: PrivacyDataKind::SavedPasswords,
            db_path: logins.clone(),
            item_count: 1,
            browser_running: false,
        };
        assert!(clean_privacy_item(&login_item, false).is_err());
        assert_eq!(fs::read(&logins).unwrap(), b"{not json");
    }

    #[test]
    fn clean_privacy_item_does_not_create_empty_db_for_stale_path() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("History");
        let item = PrivacyItem {
            id: "stale-history".into(),
            browser: BrowserKind::Chrome,
            kind: PrivacyDataKind::BrowsingHistory,
            db_path: missing.clone(),
            item_count: 3,
            browser_running: false,
        };
        let err = clean_privacy_item(&item, false).unwrap_err();
        assert!(matches!(err, NocruftError::Io(e) if e.kind() == std::io::ErrorKind::NotFound));
        assert!(!missing.exists(), "must not create an empty database file");
    }

    #[test]
    fn chromium_search_terms_cleanup_preserves_keywords_table() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("History");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE keyword_search_terms (keyword_id INTEGER, url_id INTEGER, term TEXT);
             CREATE TABLE keywords (id INTEGER PRIMARY KEY, short_name TEXT);
             INSERT INTO keyword_search_terms VALUES (1, 1, 'rust');
             INSERT INTO keywords VALUES (1, 'Google');",
        )
        .unwrap();
        drop(conn);

        let item = PrivacyItem {
            id: "search".into(),
            browser: BrowserKind::Chrome,
            kind: PrivacyDataKind::SearchTerms,
            db_path: db_path.clone(),
            item_count: 1,
            browser_running: false,
        };
        clean_privacy_item(&item, false).unwrap();

        let conn = Connection::open(&db_path).unwrap();
        let terms: i64 = conn
            .query_row("SELECT COUNT(*) FROM keyword_search_terms", [], |r| r.get(0))
            .unwrap();
        let keywords: i64 = conn
            .query_row("SELECT COUNT(*) FROM keywords", [], |r| r.get(0))
            .unwrap();
        assert_eq!(terms, 0);
        assert_eq!(keywords, 1, "saved search engines must survive cleanup");

        // clean_privacy_item refuses symlink and FIFO plist targets.
        let fifo = dir.path().join("Downloads.fifo");
        let c_fifo = CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let fifo_item = PrivacyItem {
            id: "fifo".into(),
            browser: BrowserKind::Safari,
            kind: PrivacyDataKind::DownloadsHistory,
            db_path: fifo,
            item_count: 1,
            browser_running: false,
        };
        assert!(clean_privacy_item(&fifo_item, false).is_err());
    }
}
