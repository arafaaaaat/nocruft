use crate::core::{RemovalAction, ScanCategory, ScanNode};
use crate::fs_guard::measure_path;
use crate::optimize::is_process_running;
use crate::scanners::{ScanContext, scan_directory_children, wrap_group};
use rusqlite::Connection;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Scans user Trash, mounted volume `.Trashes`, and iCloud trashes (`TrashJunkScanning.framework`).
pub fn scan_trash_bins(ctx: &ScanContext) -> Option<ScanNode> {
    let mut items = Vec::new();

    // 1. User ~/.Trash
    let user_trash = ctx.home.join(".Trash");
    if user_trash.is_dir() && !ctx.is_skipped(&user_trash, "trash_bins") {
        items.extend(scan_directory_children(
            ctx,
            ScanCategory::TrashBins,
            "trash_bins",
            &user_trash,
            true,
        ));
    }

    // 2. Mounted volume trashes: /Volumes/*/.Trashes/<uid>
    let uid = unsafe { libc::getuid() };
    if let Ok(vols) = fs::read_dir(&ctx.volumes_dir) {
        for vol in vols.flatten() {
            let vtrash = vol.path().join(format!(".Trashes/{uid}"));
            if vtrash.is_dir() && !ctx.is_skipped(&vtrash, "trash_bins") {
                items.extend(scan_directory_children(
                    ctx,
                    ScanCategory::TrashBins,
                    "trash_bins",
                    &vtrash,
                    true,
                ));
            }
        }
    }

    // 3. iCloud Drive trashes (items inside Mobile Documents/.Trash or CloudStorage/iCloud Drive/.Trash)
    for rel in [
        "Library/Mobile Documents/.Trash",
        "Library/Mobile Documents/com~apple~CloudDocs/.Trash",
        "Library/CloudStorage/iCloud Drive/.Trash",
    ] {
        let icloud_trash = ctx.home.join(rel);
        if icloud_trash.is_dir() && !ctx.is_skipped(&icloud_trash, "trash_bins") {
            items.extend(scan_directory_children(
                ctx,
                ScanCategory::TrashBins,
                "trash_bins",
                &icloud_trash,
                false,
            ));
        }
    }

    if let Some(mail_trash) = scan_mail_trash(ctx) {
        items.extend(mail_trash.children);
    }

    wrap_group(ScanCategory::TrashBins, "trash_bins", "Trash Bins", items)
}

/// Scans Apple Mail local attachment downloads (`MailJunkScanning.framework`).
pub fn scan_mail_attachments(ctx: &ScanContext) -> Option<ScanNode> {
    if is_process_running("Mail") {
        return None;
    }
    let mail_roots = [
        ctx.home.join("Library/Mail"),
        ctx.home
            .join("Library/Containers/com.apple.mail/Data/Library/Mail"),
    ];
    let mut items = Vec::new();
    for root in mail_roots {
        if !root.is_dir() || ctx.is_skipped(&root, "mail_attachments") {
            continue;
        }
        for entry in walkdir::WalkDir::new(&root)
            .max_depth(6)
            .follow_links(false)
            .follow_root_links(false)
            .into_iter()
            .flatten()
        {
            if ctx.cancel.is_cancelled() {
                break;
            }
            if !entry.file_type().is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy();
            if name == "Attachments" || name == "Mail Downloads" {
                let p = entry.path().to_path_buf();
                if ctx.is_skipped(&p, "mail_attachments") {
                    continue;
                }
                let sz = measure_path(&p, &ctx.cancel).physical_bytes;
                if sz > 0 {
                    let mut node = ScanNode::leaf(
                        ScanCategory::MailAttachments,
                        "mail_attachments",
                        format!("Mail {name}"),
                        p,
                        sz,
                        true,
                    );
                    node.removal_action = RemovalAction::MoveToTrash;
                    items.push(node);
                }
            }
        }
    }
    wrap_group(
        ScanCategory::MailAttachments,
        "mail_attachments",
        "Mail Attachments",
        items,
    )
}

/// Scans Apple Mail's Trash (`Deleted Messages.mbox`) and Junk (`Junk.mbox`) mailboxes
/// (`MailJunkScanning.framework` / `MailTrashMapper`).
pub fn scan_mail_trash(ctx: &ScanContext) -> Option<ScanNode> {
    if is_process_running("Mail") {
        return None;
    }
    let mail_roots = [
        ctx.home.join("Library/Mail"),
        ctx.home
            .join("Library/Containers/com.apple.mail/Data/Library/Mail"),
    ];
    let mut items = Vec::new();
    for root in mail_roots {
        if !root.is_dir() || ctx.is_skipped(&root, "trash_bins") {
            continue;
        }
        for entry in walkdir::WalkDir::new(&root)
            .max_depth(6)
            .follow_links(false)
            .follow_root_links(false)
            .into_iter()
            .flatten()
        {
            if ctx.cancel.is_cancelled() {
                break;
            }
            if !entry.file_type().is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy();
            if name == "Deleted Messages.mbox" || name == "Junk.mbox" {
                let p = entry.path().to_path_buf();
                if ctx.is_skipped(&p, "trash_bins") {
                    continue;
                }
                let sz = measure_path(&p, &ctx.cancel).physical_bytes;
                if sz > 0 {
                    let mut node = ScanNode::leaf(
                        ScanCategory::TrashBins,
                        "mail_trash",
                        format!("Mail {name}"),
                        p,
                        sz,
                        true,
                    );
                    node.app_name = Some("Mail".into());
                    node.removal_action = RemovalAction::MoveToTrash;
                    items.push(node);
                }
            }
        }
    }
    wrap_group(ScanCategory::TrashBins, "mail_trash", "Mail Trash", items)
}

/// Scans Safari, Chrome, and Slack download records (`DownloadsScanning.framework`).
pub fn scan_downloads(ctx: &ScanContext) -> Option<ScanNode> {
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    let mut push_download = |p: PathBuf, group_key: &str, fallback_title: &str, app_name: &str| {
        if !p.is_absolute()
            || fs::symlink_metadata(&p).is_err()
            || ctx.is_skipped(&p, "downloads")
            || !seen.insert(crate::fs_guard::norm_path_key_icase(&p))
        {
            return;
        }
        let sz = measure_path(&p, &ctx.cancel).physical_bytes;
        if sz == 0 {
            return;
        }
        let mut node = ScanNode::leaf(
            ScanCategory::Downloads,
            group_key,
            p.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(fallback_title)
                .to_string(),
            p,
            sz,
            false,
        );
        node.removal_action = RemovalAction::MoveToTrash;
        node.app_name = Some(app_name.into());
        items.push(node);
    };

    // Safari Downloads.plist: real Safari stores a top-level array of dicts;
    // older versions wrapped it in a `DownloadHistory` dictionary key.
    let safari_dl = ctx.home.join("Library/Safari/Downloads.plist");
    if let Ok(bytes) = crate::fs_guard::read_file_bytes_bounded_nofollow(&safari_dl, 16 * 1024 * 1024)
        && let Ok(val) = plist::Value::from_reader(std::io::Cursor::new(&bytes))
        && let Some(arr) = match &val {
            plist::Value::Array(a) => Some(a),
            plist::Value::Dictionary(d) => d.get("DownloadHistory").and_then(|v| v.as_array()),
            _ => None,
        }
    {
        for item in arr {
            if let Some(id) = item.as_dictionary()
                && let Some(path_str) = id.get("DownloadEntryPath").and_then(|v| v.as_string())
            {
                push_download(PathBuf::from(path_str), "safari_downloads", "Safari Download", "Safari");
            }
        }
    }

    // Chrome History downloads table (read-only temp snapshot so running Chrome locks don't drop rows).
    let chrome_dir = ctx.home.join("Library/Application Support/Google/Chrome");
    for chrome_hist in chromium_profile_histories(&chrome_dir) {
        let Ok(tmp_guard) = crate::fs_guard::TempDirGuard::new("nocruft_chrome_hist") else {
            continue;
        };
        let tmp_dir = &tmp_guard.0;
        let snap_db = tmp_dir.join("History");
        let copy_bounded = |src: &Path, dst: &Path| -> bool {
            use std::io::Read;
            use std::os::unix::fs::OpenOptionsExt;
            const MAX_HISTORY_BYTES: u64 = 512 * 1024 * 1024;
            let Ok(src_f) = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(src)
            else {
                return false;
            };
            let Ok(meta) = src_f.metadata() else {
                return false;
            };
            if !meta.file_type().is_file() || meta.len() > MAX_HISTORY_BYTES {
                return false;
            }
            let Ok(mut dst_f) = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dst)
            else {
                return false;
            };
            let Ok(copied_len) =
                std::io::copy(&mut src_f.take(MAX_HISTORY_BYTES + 1), &mut dst_f)
            else {
                let _ = fs::remove_file(dst);
                return false;
            };
            if copied_len > MAX_HISTORY_BYTES {
                let _ = fs::remove_file(dst);
                return false;
            }
            true
        };
        let mut copied = copy_bounded(&chrome_hist, &snap_db);
        if copied {
            for ext in ["-wal", "-shm", "-journal"] {
                let sidecar = chrome_hist.with_file_name(format!("History{ext}"));
                match fs::symlink_metadata(&sidecar) {
                    Ok(_) => {
                        if !copy_bounded(&sidecar, &tmp_dir.join(format!("History{ext}"))) {
                            copied = false;
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => {
                        copied = false;
                        break;
                    }
                }
            }
        }
        let conn = if copied {
            Connection::open_with_flags(
                &snap_db,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .ok()
        } else {
            None
        };
        if let Some(conn) = conn
            && let Ok(mut stmt) =
                conn.prepare("SELECT target_path FROM downloads WHERE target_path IS NOT NULL")
            && let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0))
        {
            for pstr in rows.flatten() {
                push_download(
                    PathBuf::from(pstr),
                    "chrome_downloads",
                    "Chrome Download",
                    "Google Chrome",
                );
            }
        }
    }

    // Slack storage/root-state.json download references
    for rel in [
        "Library/Application Support/Slack/storage/root-state.json",
        "Library/Containers/com.tinyspeck.slackmacgap/Data/Library/Application Support/Slack/storage/root-state.json",
    ] {
        let slack_state = ctx.home.join(rel);
        if let Ok(raw) = crate::fs_guard::read_file_bytes_bounded_nofollow(&slack_state, 16 * 1024 * 1024)
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw)
            && let Some(dls) = val.get("downloads").and_then(|d| d.as_object())
        {
            for (_k, dl) in dls {
                if let Some(dp) = dl.get("downloadPath").and_then(|s| s.as_str()) {
                    push_download(PathBuf::from(dp), "slack_downloads", "Slack Download", "Slack");
                }
            }
        }
    }

    wrap_group(
        ScanCategory::Downloads,
        "downloads",
        "Downloaded Files",
        items,
    )
}

fn chromium_profile_histories(user_data_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let default_history = user_data_dir.join("Default/History");
    if default_history.is_file() {
        out.push(default_history);
    }
    if let Ok(rd) = fs::read_dir(user_data_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_dir())
                && ent.file_name().to_string_lossy().starts_with("Profile ")
            {
                let history = p.join("History");
                if fs::symlink_metadata(&history).is_ok_and(|m| m.file_type().is_file())
                    && !out.contains(&history)
                {
                    out.push(history);
                }
            }
        }
    }
    if out.is_empty() {
        let history = user_data_dir.join("History");
        if history.is_file() {
            out.push(history);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kb::IgnoreMatcher;
    use tempfile::tempdir;

    #[test]
    fn finds_trash_items_and_mail_attachments() {
        let dir = tempdir().unwrap();
        let trash = dir.path().join(".Trash");
        fs::create_dir_all(&trash).unwrap();
        fs::write(trash.join("old.zip"), vec![9u8; 4096]).unwrap();

        let mail_att = dir.path().join("Library/Mail/V10/Account/Attachments");
        fs::create_dir_all(&mail_att).unwrap();
        fs::write(mail_att.join("invoice.pdf"), vec![5u8; 4096]).unwrap();

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let t = scan_trash_bins(&ctx).unwrap();
        let m = scan_mail_attachments(&ctx).unwrap();
        assert_eq!(t.children.len(), 1);
        assert_eq!(m.children.len(), 1);
    }

    #[test]
    fn scans_chrome_downloads_across_profiles() {
        let dir = tempdir().unwrap();
        let dl = dir.path().join("Downloads");
        fs::create_dir_all(&dl).unwrap();
        let f1 = dl.join("one.dmg");
        let f2 = dl.join("two.zip");
        fs::write(&f1, vec![1u8; 4096]).unwrap();
        fs::write(&f2, vec![2u8; 4096]).unwrap();
        let chrome = dir.path().join("Library/Application Support/Google/Chrome");
        for (profile, target) in [("Default", &f1), ("Profile 1", &f2)] {
            let pdir = chrome.join(profile);
            fs::create_dir_all(&pdir).unwrap();
            let conn = Connection::open(pdir.join("History")).unwrap();
            conn.execute_batch("CREATE TABLE downloads (target_path TEXT);")
                .unwrap();
            conn.execute(
                "INSERT INTO downloads VALUES (?1)",
                rusqlite::params![target.to_string_lossy()],
            )
            .unwrap();
        }
        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let group = scan_downloads(&ctx).unwrap();
        assert_eq!(group.children.len(), 2);
    }
}
