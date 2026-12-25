use crate::apps::{InstalledApp, scan_installed_apps};
use crate::core::{CancellationToken, Result, deterministic_node_id, home_dir};
use crate::fs_guard::{measure_path, measure_path_with_progress};
use crate::scanners::ScanContext;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

unsafe extern "C" {
    fn nocruft_watch_fsevents_multi(
        root_paths: *const *const libc::c_char,
        root_count: libc::size_t,
        duration_secs: f64,
        cb: extern "C" fn(*mut libc::c_void, *const libc::c_char, u32),
        user_ctx: *mut libc::c_void,
    ) -> bool;
}

/// Six folder archetypes classified by Folder Intelligence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FolderArchetype {
    CleanupChurn,
    ConfigStore,
    DormantStore,
    HotWorkspace,
    LargeStore,
    WarmRegular,
}

impl FolderArchetype {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CleanupChurn => "cleanup_churn",
            Self::ConfigStore => "config_store",
            Self::DormantStore => "dormant_store",
            Self::HotWorkspace => "hot_workspace",
            Self::LargeStore => "large_store",
            Self::WarmRegular => "warm_regular",
        }
    }

    pub fn human_kind(&self) -> &'static str {
        match self {
            Self::CleanupChurn => "caches and temporary files that are safe to clear",
            Self::ConfigStore => "settings and data saved by an app",
            Self::DormantStore => "stored files that rarely change",
            Self::HotWorkspace => "an active working folder",
            Self::LargeStore => "large files stored on disk",
            Self::WarmRegular => "a folder with occasional activity",
        }
    }
}

/// File-type byte breakdown matching `FolderFileTypes` / `ProfileFileTypes` in `ResultSchemaV2`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct FolderFileTypes {
    pub code: u64,
    pub document: u64,
    pub media_image: u64,
    pub media_video: u64,
    pub media_audio: u64,
    pub text: u64,
    pub compressed: u64,
    pub system: u64,
    pub app: u64,
    pub other: u64,
}

impl FolderFileTypes {
    pub fn add_assign(&mut self, other: &Self) {
        self.code = self.code.saturating_add(other.code);
        self.document = self.document.saturating_add(other.document);
        self.media_image = self.media_image.saturating_add(other.media_image);
        self.media_video = self.media_video.saturating_add(other.media_video);
        self.media_audio = self.media_audio.saturating_add(other.media_audio);
        self.text = self.text.saturating_add(other.text);
        self.compressed = self.compressed.saturating_add(other.compressed);
        self.system = self.system.saturating_add(other.system);
        self.app = self.app.saturating_add(other.app);
        self.other = self.other.saturating_add(other.other);
    }

    fn record_ext(&mut self, ext: &str, bytes: u64) {
        match ext {
            "rs" | "swift" | "c" | "cc" | "cpp" | "h" | "hpp" | "py" | "js" | "ts" | "tsx"
            | "jsx" | "go" | "java" | "kt" | "rb" | "sh" | "zsh" | "json" | "yaml" | "yml"
            | "toml" => self.code += bytes,
            "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "pages" | "numbers"
            | "key" => self.document += bytes,
            "png" | "jpg" | "jpeg" | "gif" | "webp" | "heic" | "heif" | "svg" | "bmp" | "raw"
            | "dng" => self.media_image += bytes,
            "mp4" | "mov" | "mkv" | "avi" | "webm" | "m4v" => self.media_video += bytes,
            "mp3" | "wav" | "flac" | "aac" | "m4a" | "ogg" => self.media_audio += bytes,
            "txt" | "md" | "rtf" | "log" | "csv" => self.text += bytes,
            "zip" | "tar" | "gz" | "xz" | "zst" | "7z" | "rar" | "dmg" | "iso" => {
                self.compressed += bytes
            }
            "plist" | "sqlite" | "db" | "dylib" | "so" | "framework" | "kext" => {
                self.system += bytes
            }
            "app" | "pkg" | "ipa" => self.app += bytes,
            _ => self.other += bytes,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderIntelEntry {
    pub folder_id: String,
    pub name: String,
    pub parent_name: Option<String>,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub file_count: u64,
    pub subfolder_count: u64,
    pub largest_file_bytes: u64,
    pub archetype: FolderArchetype,
    pub owner_name: Option<String>,
    pub owner_bundle_id: Option<String>,
    pub owner_installed: Option<bool>,
    pub days_quiet: u64,
    pub newest_mtime_secs: u64,
    pub oldest_mtime_secs: u64,
    pub writes_7d: u64,
    pub deletes_7d: u64,
    pub bytes_written_7d: u64,
    pub file_types: FolderFileTypes,
    pub confidence: String,
}

impl FolderIntelEntry {
    pub fn quiet_label(&self) -> String {
        if self.days_quiet == 0 {
            "today".into()
        } else if self.days_quiet == 1 {
            "yesterday".into()
        } else if self.days_quiet < 60 {
            format!("{} days", self.days_quiet)
        } else {
            format!("about {} months", self.days_quiet / 30)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppFootprintSummary {
    pub owner: String,
    pub bundle_id: Option<String>,
    pub installed: bool,
    pub total_bytes: u64,
    pub folder_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacProfileReport {
    pub total_indexed_bytes: u64,
    pub total_file_count: u64,
    pub observed_days: u64,
    pub by_archetype: HashMap<String, u64>,
    pub file_types: FolderFileTypes,
    pub top_folders: Vec<FolderIntelEntry>,
}

/// Persistent time-bucketed FSEvents & folder snapshot store matching `FolderIntelligenceDatabase`.
pub struct FolderIntelDb {
    conn: Connection,
}

impl FolderIntelDb {
    pub fn default_path() -> PathBuf {
        home_dir().join("Library/Application Support/nocruft/folder_intel.sqlite")
    }

    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = crate::fs_guard::open_sqlite_nofollow_verified(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            Some(0o600),
        )?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS folders (
                folder_id TEXT PRIMARY KEY,
                path TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                archetype TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                file_count INTEGER NOT NULL,
                newest_mtime INTEGER NOT NULL,
                observed_since INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS folder_events (
                day_bucket INTEGER NOT NULL,
                folder_path TEXT NOT NULL,
                writes INTEGER NOT NULL DEFAULT 0,
                deletes INTEGER NOT NULL DEFAULT 0,
                bytes_written INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (day_bucket, folder_path)
            );",
        )?;
        let now_day = (now_epoch_secs() / 86_400) as i64;
        let _ = conn.execute(
            "DELETE FROM folder_events WHERE day_bucket < ?1",
            params![now_day.saturating_sub(90)],
        );
        Ok(Self { conn })
    }

    pub fn record_event(&self, path: &Path, is_remove: bool, bytes: u64) -> Result<()> {
        let day = now_epoch_secs() / 86_400;
        let (w, d) = if is_remove {
            (0i64, 1i64)
        } else {
            (1i64, 0i64)
        };
        let norm = crate::fs_guard::norm_path_key_icase(path);
        self.conn.execute(
            "INSERT INTO folder_events (day_bucket, folder_path, writes, deletes, bytes_written)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(day_bucket, folder_path) DO UPDATE SET
               writes = writes + excluded.writes,
               deletes = deletes + excluded.deletes,
               bytes_written = bytes_written + excluded.bytes_written",
            params![
                day as i64,
                norm.to_string_lossy().as_ref(),
                w,
                d,
                bytes as i64
            ],
        )?;
        Ok(())
    }

    pub fn upsert_folder(&self, e: &FolderIntelEntry) -> Result<()> {
        let now = now_epoch_secs();
        self.conn.execute(
            "INSERT INTO folders (folder_id, path, name, archetype, size_bytes, file_count, newest_mtime, observed_since)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(folder_id) DO UPDATE SET
               size_bytes = excluded.size_bytes,
               file_count = excluded.file_count,
               archetype = excluded.archetype,
               newest_mtime = excluded.newest_mtime",
            params![
                e.folder_id,
                e.path.to_string_lossy().as_ref(),
                e.name,
                e.archetype.as_str(),
                e.size_bytes as i64,
                e.file_count as i64,
                e.newest_mtime_secs as i64,
                now as i64,
            ],
        )?;
        Ok(())
    }

    pub fn activity_summary(&self, prefix_path: &Path, days: u64) -> (u64, u64, u64, u64) {
        let today = now_epoch_secs() / 86_400;
        let min_day = today.saturating_sub(days);
        let exact = crate::fs_guard::norm_path_key_icase(prefix_path)
            .to_string_lossy()
            .into_owned();
        let escaped = exact
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let like = if exact.ends_with('/') {
            format!("{escaped}%")
        } else {
            format!("{escaped}/%")
        };
        let (w, d, bw) = self
            .conn
            .query_row(
                "SELECT COALESCE(SUM(writes), 0), COALESCE(SUM(deletes), 0), COALESCE(SUM(bytes_written), 0)
                 FROM folder_events
                 WHERE day_bucket >= ?1
                   AND (folder_path = ?2 OR folder_path LIKE ?3 ESCAPE '\\')",
                params![min_day as i64, exact, like],
                |r| {
                    Ok((
                        r.get::<_, i64>(0).unwrap_or(0).max(0) as u64,
                        r.get::<_, i64>(1).unwrap_or(0).max(0) as u64,
                        r.get::<_, i64>(2).unwrap_or(0).max(0) as u64,
                    ))
                },
            )
            .unwrap_or((0, 0, 0));

        let obs_days = self.observed_days();
        (w, d, bw, obs_days)
    }

    pub fn observed_days(&self) -> u64 {
        let min_obs = self
            .conn
            .query_row(
                "SELECT COALESCE(MIN(observed_since), 0) FROM folders",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as u64;
        if min_obs == 0 {
            1
        } else {
            ((now_epoch_secs().saturating_sub(min_obs)) / 86_400).max(1)
        }
    }
}

pub fn observed_days_for_home(home: &Path) -> u64 {
    let db_path = if home == crate::core::home_dir() {
        FolderIntelDb::default_path()
    } else {
        home.join("Library/Application Support/nocruft/folder_intel.sqlite")
    };
    if !db_path.exists() {
        return 1;
    }
    crate::fs_guard::open_sqlite_nofollow_verified(
        &db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        None,
    )
    .ok()
    .and_then(|conn| {
        conn.query_row(
            "SELECT COALESCE(MIN(observed_since), 0) FROM folders",
            [],
            |r| r.get::<_, i64>(0),
        )
        .ok()
    })
    .map(|min_obs| {
        let min_obs = min_obs.max(0) as u64;
        if min_obs == 0 {
            1
        } else {
            ((now_epoch_secs().saturating_sub(min_obs)) / 86_400).max(1)
        }
    })
    .unwrap_or(1)
}

const FSEVENT_FLAG_ITEM_REMOVED: u32 = 0x0000_0200;

extern "C" fn fsevent_callback(
    user_ctx: *mut libc::c_void,
    c_path: *const libc::c_char,
    flags: u32,
) {
    let events = unsafe { &*(user_ctx as *const std::sync::Mutex<Vec<(PathBuf, bool, u64)>>) };
    let Ok(path_str) = unsafe { CStr::from_ptr(c_path) }.to_str() else {
        return;
    };
    let p = PathBuf::from(path_str);
    let is_remove = (flags & FSEVENT_FLAG_ITEM_REMOVED) != 0;
    let sz = if is_remove {
        0
    } else {
        fs::symlink_metadata(&p).map(|m| m.len()).unwrap_or(0)
    };
    if let Ok(mut guard) = events.lock()
        && guard.len() < 100_000
    {
        guard.push((p, is_remove, sz));
    }
}

/// Captures CoreServices `FSEventStream` events simultaneously across all `roots` for `duration_secs`.
pub fn collect_fsevents_multi(
    roots: &[PathBuf],
    duration_secs: f64,
) -> Result<Vec<(PathBuf, bool, u64)>> {
    let mut c_roots = Vec::with_capacity(roots.len());
    for root in roots {
        let canon = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        let c_root = CString::new(canon.as_os_str().as_bytes())
            .map_err(|_| crate::core::NocruftError::InvalidInput("interior nul in path".into()))?;
        c_roots.push(c_root);
    }
    if c_roots.is_empty() {
        return Ok(Vec::new());
    }
    let ptrs: Vec<*const libc::c_char> = c_roots.iter().map(|c| c.as_ptr()).collect();
    let events: std::sync::Mutex<Vec<(PathBuf, bool, u64)>> = std::sync::Mutex::new(Vec::new());
    let ok = unsafe {
        nocruft_watch_fsevents_multi(
            ptrs.as_ptr(),
            ptrs.len(),
            duration_secs,
            fsevent_callback,
            (&events as *const std::sync::Mutex<Vec<(PathBuf, bool, u64)>>) as *mut libc::c_void,
        )
    };
    if !ok {
        return Err(crate::core::NocruftError::CommandFailed(
            "FSEventStreamStart failed".into(),
        ));
    }
    Ok(events.into_inner().unwrap_or_default())
}

/// Runs CoreServices `FSEventStream` live journaling into `FolderIntelDb` for `duration_secs`.
pub fn watch_fsevents(root: &Path, duration_secs: f64, db: &FolderIntelDb) -> Result<usize> {
    let captured = collect_fsevents_multi(&[root.to_path_buf()], duration_secs)?;
    db.conn.execute_batch("BEGIN")?;
    let mut saved = 0usize;
    for (p, is_remove, sz) in captured {
        if let Err(e) = db.record_event(&p, is_remove, sz) {
            let _ = db.conn.execute_batch("ROLLBACK");
            return Err(e);
        }
        saved += 1;
    }
    if let Err(e) = db.conn.execute_batch("COMMIT") {
        let _ = db.conn.execute_batch("ROLLBACK");
        return Err(e.into());
    }
    Ok(saved)
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Indexes major home & Library folders, enriches with persistent FSEvent buckets, and attributes ownership.
pub fn build_folder_index(ctx: &ScanContext) -> Vec<FolderIntelEntry> {
    let installed = scan_installed_apps(ctx);
    let mut candidate_dirs = Vec::new();

    for top in [
        "Desktop",
        "Documents",
        "Downloads",
        "Movies",
        "Music",
        "Pictures",
        "Developer",
        "Projects",
        "Code",
    ] {
        let p = ctx.home.join(top);
        let is_real_dir = fs::symlink_metadata(&p)
            .map(|m| m.is_dir() && !m.file_type().is_symlink())
            .unwrap_or(false);
        if is_real_dir && !ctx.is_skipped(&p, "folder_intel") {
            candidate_dirs.push(p);
        }
    }

    for lib_sub in [
        "Library/Application Support",
        "Library/Caches",
        "Library/Containers",
        "Library/Group Containers",
        "Library/Logs",
        "Library/Developer",
        "Library/CloudStorage",
        "Library/Mobile Documents",
    ] {
        let parent = ctx.home.join(lib_sub);
        if let Ok(rd) = fs::read_dir(&parent) {
            for ent in rd.flatten() {
                let p = ent.path();
                let is_real_dir = fs::symlink_metadata(&p)
                    .map(|m| m.is_dir() && !m.file_type().is_symlink())
                    .unwrap_or(false);
                if is_real_dir && !ctx.is_skipped(&p, "folder_intel") {
                    candidate_dirs.push(p);
                }
            }
        }
    }

    let db_path = if ctx.home == crate::core::home_dir() {
        FolderIntelDb::default_path()
    } else {
        ctx.home
            .join("Library/Application Support/nocruft/folder_intel.sqlite")
    };
    let db = FolderIntelDb::open(&db_path).ok();
    let db_in_tx = db
        .as_ref()
        .is_some_and(|d| d.conn.execute_batch("BEGIN IMMEDIATE").is_ok());
    let now_secs = now_epoch_secs();
    let mut entries = Vec::new();

    let total = candidate_dirs.len().max(1);
    for (idx, dir) in candidate_dirs.into_iter().enumerate() {
        if ctx.cancel.is_cancelled() {
            break;
        }
        let name = dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("folder")
            .to_string();
        let fraction = idx as f64 / total as f64;
        let item = format!("measuring {name}");
        ctx.report_progress("Folders", &item, fraction);
        let rep = measure_path_with_progress(
            &dir,
            &ctx.cancel,
            ctx.progress.as_ref(),
            "Folders",
            &item,
            fraction,
        );
        if rep.physical_bytes == 0 {
            continue;
        }
        let stats = scan_folder_stats(&dir, &ctx.cancel, now_secs);
        let newest = if stats.newest_mtime == 0 {
            fs::metadata(&dir)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(now_secs)
        } else {
            stats.newest_mtime
        };
        let oldest = if stats.oldest_mtime == 0 {
            newest
        } else {
            stats.oldest_mtime
        };
        let days_quiet = now_secs.saturating_sub(newest) / 86_400;

        let (db_w, db_d, db_bw, _) = db
            .as_ref()
            .map(|d| d.activity_summary(&dir, 7))
            .unwrap_or((0, 0, 0, 1));
        let writes_7d = db_w.max(stats.recent_writes_7d);
        let bytes_written_7d = db_bw.max(stats.recent_bytes_7d);

        let archetype = classify_archetype(&dir, rep.physical_bytes, days_quiet, writes_7d);
        let (owner_name, owner_bundle_id, owner_installed) = attribute_owner(&dir, &installed);
        let parent_name = dir
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .map(String::from);

        let entry = FolderIntelEntry {
            folder_id: deterministic_node_id("folder", "intel", &dir.to_string_lossy()),
            name: name.clone(),
            parent_name,
            path: dir,
            size_bytes: rep.physical_bytes,
            file_count: rep.file_count,
            subfolder_count: stats.subfolder_count,
            largest_file_bytes: stats.largest_file_bytes,
            archetype,
            owner_name,
            owner_bundle_id,
            owner_installed,
            days_quiet,
            newest_mtime_secs: newest,
            oldest_mtime_secs: oldest,
            writes_7d,
            deletes_7d: db_d,
            bytes_written_7d,
            file_types: stats.file_types,
            confidence: if days_quiet >= 60 || writes_7d >= 5 {
                "sure".into()
            } else {
                "fairly_sure".into()
            },
        };
        if let Some(ref d) = db {
            let _ = d.upsert_folder(&entry);
        }
        entries.push(entry);
        ctx.report_progress(
            "Folders",
            &format!("indexed {name}"),
            (idx + 1) as f64 / total as f64,
        );
    }
    if db_in_tx && let Some(ref d) = db {
        if ctx.cancel.is_cancelled() {
            let _ = d.conn.execute_batch("ROLLBACK");
        } else {
            let _ = d.conn.execute_batch("COMMIT");
        }
    }

    entries.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    entries
}

pub fn get_mac_profile(entries: &[FolderIntelEntry], observed_days: u64) -> MacProfileReport {
    let mut by_archetype: HashMap<String, u64> = HashMap::new();
    let mut total = 0u64;
    let mut total_files = 0u64;
    let mut ftypes = FolderFileTypes::default();
    for e in entries {
        total = total.saturating_add(e.size_bytes);
        total_files = total_files.saturating_add(e.file_count);
        ftypes.add_assign(&e.file_types);
        *by_archetype
            .entry(e.archetype.as_str().to_string())
            .or_insert(0) += e.size_bytes;
    }
    MacProfileReport {
        total_indexed_bytes: total,
        total_file_count: total_files,
        observed_days,
        by_archetype,
        file_types: ftypes,
        top_folders: entries.iter().take(15).cloned().collect(),
    }
}

pub fn find_dormant_space(entries: &[FolderIntelEntry], min_size_mb: u64) -> Vec<FolderIntelEntry> {
    let min_bytes = min_size_mb.saturating_mul(1_000_000);
    let mut out: Vec<_> = entries
        .iter()
        .filter(|e| {
            e.size_bytes >= min_bytes
                && (e.archetype == FolderArchetype::DormantStore || e.days_quiet >= 30)
        })
        .cloned()
        .collect();
    out.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    out
}

pub fn get_recent_changes(entries: &[FolderIntelEntry], days: u64) -> Vec<FolderIntelEntry> {
    let mut out: Vec<_> = entries
        .iter()
        .filter(|e| e.days_quiet <= days || (days >= 7 && e.writes_7d > 0))
        .cloned()
        .collect();
    out.sort_by_key(|a| std::cmp::Reverse((a.newest_mtime_secs, a.bytes_written_7d)));
    out
}

pub fn get_app_footprint(entries: &[FolderIntelEntry]) -> Vec<AppFootprintSummary> {
    let mut map: HashMap<String, AppFootprintSummary> = HashMap::new();
    for e in entries {
        let Some(owner) = &e.owner_name else { continue };
        let entry = map
            .entry(owner.clone())
            .or_insert_with(|| AppFootprintSummary {
                owner: owner.clone(),
                bundle_id: e.owner_bundle_id.clone(),
                installed: e.owner_installed.unwrap_or(false),
                total_bytes: 0,
                folder_ids: Vec::new(),
            });
        entry.total_bytes = entry.total_bytes.saturating_add(e.size_bytes);
        entry.folder_ids.push(e.folder_id.clone());
    }
    let mut list: Vec<_> = map.into_values().collect();
    list.sort_by_key(|a| std::cmp::Reverse(a.total_bytes));
    list
}

fn classify_archetype(
    dir: &Path,
    size_bytes: u64,
    days_quiet: u64,
    writes_7d: u64,
) -> FolderArchetype {
    let s = dir.to_string_lossy().to_ascii_lowercase();
    if s.contains("/library/caches") || s.contains("/library/logs") {
        return FolderArchetype::CleanupChurn;
    }
    if s.contains("/library/preferences")
        || s.contains("/library/application support")
        || s.contains("/library/containers")
        || s.contains("/library/group containers")
    {
        return if days_quiet >= 90 {
            FolderArchetype::DormantStore
        } else {
            FolderArchetype::ConfigStore
        };
    }
    if days_quiet <= 7 || writes_7d >= 10 {
        FolderArchetype::HotWorkspace
    } else if days_quiet >= 60 {
        FolderArchetype::DormantStore
    } else if size_bytes >= 1_000_000_000 {
        FolderArchetype::LargeStore
    } else {
        FolderArchetype::WarmRegular
    }
}

pub(crate) fn contains_bounded_token(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack.match_indices(needle).any(|(idx, _)| {
        let before = haystack[..idx].chars().next_back();
        let after = haystack[idx + needle.len()..].chars().next();
        !before.is_some_and(|c| c.is_alphanumeric()) && !after.is_some_and(|c| c.is_alphanumeric())
    })
}

fn attribute_owner(
    dir: &Path,
    installed: &[InstalledApp],
) -> (Option<String>, Option<String>, Option<bool>) {
    let fname = dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if fname.starts_with("com.apple.") || fname.starts_with("group.com.apple.") {
        return (Some("macOS".into()), Some(fname), Some(true));
    }
    for app in installed {
        let bid = app.bundle_id.to_ascii_lowercase();
        let name_lc = app.name.to_ascii_lowercase();
        if contains_bounded_token(&fname, &bid)
            || (name_lc.len() >= 4 && contains_bounded_token(&fname, &name_lc))
        {
            return (
                Some(app.name.clone()),
                Some(app.bundle_id.clone()),
                Some(true),
            );
        }
    }
    if fname.contains('.') && fname.split('.').count() >= 3 {
        return (Some(fname.clone()), Some(fname), Some(false));
    }
    (None, None, None)
}

#[derive(Default)]
struct TreeStats {
    newest_mtime: u64,
    oldest_mtime: u64,
    largest_file_bytes: u64,
    subfolder_count: u64,
    recent_writes_7d: u64,
    recent_bytes_7d: u64,
    file_types: FolderFileTypes,
}

fn scan_folder_stats(root: &Path, cancel: &CancellationToken, now_secs: u64) -> TreeStats {
    use std::os::unix::fs::MetadataExt as _;
    const SF_FIRMLINK: u32 = 0x0080_0000;
    let mut stats = TreeStats::default();
    let cutoff_7d = now_secs.saturating_sub(7 * 86_400);
    let root_dev = fs::symlink_metadata(root).ok().map(|m| m.dev());
    let mut it = walkdir::WalkDir::new(root).follow_links(false).into_iter();
    while let Some(Ok(ent)) = it.next() {
        if cancel.is_cancelled() {
            break;
        }
        let p = ent.path();
        if p == root {
            continue;
        }
        if ent.file_type().is_dir() {
            if let Ok(meta) = ent.metadata() {
                let cross_dev = root_dev.is_some_and(|d| meta.dev() != d);
                #[cfg(target_os = "macos")]
                let is_firmlink = {
                    use std::os::macos::fs::MetadataExt as _;
                    (meta.st_flags() & SF_FIRMLINK) != 0
                };
                #[cfg(not(target_os = "macos"))]
                let is_firmlink = false;
                if cross_dev || is_firmlink {
                    it.skip_current_dir();
                    continue;
                }
            }
            stats.subfolder_count += 1;
            continue;
        }
        if !ent.file_type().is_file() {
            continue;
        }
        let Ok(meta) = ent.metadata() else { continue };
        if root_dev.is_some_and(|d| meta.dev() != d) {
            continue;
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::macos::fs::MetadataExt as _;
            if (meta.st_flags() & crate::fs_guard::SF_DATALESS) != 0 {
                continue;
            }
        }
        let len = meta.len();
        if len > stats.largest_file_bytes {
            stats.largest_file_bytes = len;
        }
        if let Ok(m) = meta.modified()
            && let Ok(d) = m.duration_since(SystemTime::UNIX_EPOCH)
        {
            let secs = d.as_secs();
            if secs > stats.newest_mtime {
                stats.newest_mtime = secs;
            }
            if stats.oldest_mtime == 0 || secs < stats.oldest_mtime {
                stats.oldest_mtime = secs;
            }
            if secs >= cutoff_7d {
                stats.recent_writes_7d += 1;
                stats.recent_bytes_7d = stats.recent_bytes_7d.saturating_add(len);
            }
        }
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        stats.file_types.record_ext(&ext, len);
    }
    stats
}

/// Inspects local Cloud Storage sync directories (`CloudStorageScanning.framework`).
pub fn scan_local_cloud_roots(ctx: &ScanContext) -> Vec<(String, PathBuf, u64)> {
    let mut out = Vec::new();
    let candidates = [
        (
            "iCloud Drive",
            ctx.home
                .join("Library/Mobile Documents/com~apple~CloudDocs"),
        ),
        ("Dropbox", ctx.home.join("Dropbox")),
        (
            "Dropbox (CloudStorage)",
            ctx.home.join("Library/CloudStorage/Dropbox"),
        ),
        (
            "Google Drive",
            ctx.home.join("Library/CloudStorage/GoogleDrive"),
        ),
        ("OneDrive", ctx.home.join("Library/CloudStorage/OneDrive")),
    ];
    let is_real_dir = |p: &Path| {
        fs::symlink_metadata(p)
            .map(|m| m.is_dir() && !m.file_type().is_symlink())
            .unwrap_or(false)
    };
    for (name, path) in candidates {
        if is_real_dir(&path) {
            let sz = measure_path(&path, &ctx.cancel).physical_bytes;
            out.push((name.to_string(), path, sz));
        }
    }
    if let Ok(rd) = fs::read_dir(ctx.home.join("Library/CloudStorage")) {
        for ent in rd.flatten() {
            let p = ent.path();
            if is_real_dir(&p) && !out.iter().any(|(_, existing, _)| existing == &p) {
                let sz = measure_path(&p, &ctx.cancel).physical_bytes;
                out.push((ent.file_name().to_string_lossy().to_string(), p, sz));
            }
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
    fn activity_summary_escapes_like_wildcards() {
        let dir = tempdir().unwrap();
        let db = FolderIntelDb::open(&dir.path().join("intel.sqlite")).unwrap();
        db.record_event(Path::new("/tmp/nocruft_a_b"), false, 10)
            .unwrap();
        db.record_event(Path::new("/tmp/nocruft_aXb"), false, 20)
            .unwrap();
        db.record_event(Path::new("/tmp/nocruft_a_b2/file"), false, 30)
            .unwrap();
        let (writes, _, bytes, _) = db.activity_summary(Path::new("/tmp/nocruft_a_b"), 7);
        assert_eq!(writes, 1);
        assert_eq!(bytes, 10);
    }

    #[test]
    fn builds_folder_index_and_profiles() {
        let dir = tempdir().unwrap();
        let caches = dir.path().join("Library/Caches/com.example.tool");
        let docs = dir.path().join("Documents");
        fs::create_dir_all(&caches).unwrap();
        fs::create_dir_all(&docs).unwrap();
        fs::write(caches.join("blob.bin"), vec![1u8; 4096]).unwrap();
        fs::write(docs.join("note.txt"), vec![2u8; 4096]).unwrap();

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let idx = build_folder_index(&ctx);
        assert!(
            dir.path()
                .join("Library/Application Support/nocruft/folder_intel.sqlite")
                .exists()
        );
        assert!(idx.len() >= 2);
        let prof = get_mac_profile(&idx, observed_days_for_home(dir.path()));
        assert!(prof.total_indexed_bytes > 0);
        assert!(prof.by_archetype.contains_key("cleanup_churn"));
        assert!(prof.file_types.text > 0);
        let recent = get_recent_changes(&idx, 1);
        assert!(!recent.is_empty());

        // Verify live FSEvents watcher captures a real filesystem write inside tempdir.
        let watch_db = FolderIntelDb::open(&dir.path().join("fs.sqlite")).unwrap();
        let docs_for_thread = docs.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(150));
            let _ = fs::write(docs_for_thread.join("fsevent_touch.rs"), b"fn main() {}");
        });
        let evs = watch_fsevents(&docs, 0.8, &watch_db).unwrap();
        assert!(evs >= 1, "expected FSEvents to capture touch event");
        let (w, _, _, _) = watch_db.activity_summary(&docs, 1);
        assert!(w >= 1);
    }

    #[test]
    fn owner_matching_respects_token_boundaries() {
        use crate::apps::{AppSource, ArchSupport};
        let app = InstalledApp {
            name: "Slack".into(),
            bundle_id: "com.foo".into(),
            version: "1.0".into(),
            app_path: PathBuf::from("/Applications/Slack.app"),
            executable_name: Some("Slack".into()),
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
        assert!(
            attribute_owner(Path::new("/tmp/Slack2"), std::slice::from_ref(&app))
                .0
                .is_none()
        );
        assert!(
            attribute_owner(Path::new("/tmp/com.foobar"), std::slice::from_ref(&app))
                .0
                .is_none()
        );
        assert_eq!(
            attribute_owner(Path::new("/tmp/Slack"), std::slice::from_ref(&app))
                .0
                .as_deref(),
            Some("Slack")
        );
        assert_eq!(
            attribute_owner(Path::new("/tmp/com.foo.bar"), &[app])
                .0
                .as_deref(),
            Some("Slack")
        );
    }
}
