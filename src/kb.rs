use crate::core::{Result, absolute_lexical_path, home_dir, normalize_lexical};
use regex::{Regex, RegexBuilder};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Ignore rule matching `KnowledgeBaseUserIgnoreDatabase` (`UserIgnore` table).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IgnoreRule {
    pub id: i64,
    pub path: PathBuf,
    pub scope: String,
    pub rule_type: String,
    pub created_at: i64,
}

/// Security alert recorded by headless `nocruft-monitor` daemon and listed via `nocruft alerts`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityAlert {
    pub id: i64,
    pub created_at: i64,
    pub rule_id: String,
    pub path: PathBuf,
    pub severity: String,
    pub detail: String,
    pub acknowledged: bool,
}

/// CLI preferences matching `CLIPreferences` (`CLIPreferencesKeys`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CliPreferences {
    pub move_to_trash_default: bool,
    /// "Run without confirmation" (Config toggle): clean/purge skip the review step.
    pub run_without_confirmation: bool,
}

/// Persistent SQLite store for ignore rules and CLI preferences (`~/.config/nocruft/state.db`).
pub struct StateDb {
    conn: Connection,
}

impl StateDb {
    pub fn default_path() -> PathBuf {
        home_dir().join(".config/nocruft/state.db")
    }

    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = crate::fs_guard::open_sqlite_nofollow_verified(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            Some(0o600),
        )?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let old_mask = unsafe { libc::umask(0o077) };
        let _ = conn.execute_batch("PRAGMA journal_mode = WAL;");
        unsafe { libc::umask(old_mask) };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for suffix in ["-wal", "-shm"] {
                let mut side = path.as_os_str().to_os_string();
                side.push(suffix);
                let side_path = PathBuf::from(side);
                if let Ok(file) = crate::fs_guard::open_regular_nofollow(&side_path) {
                    let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
                }
            }
        }
        let db = Self { conn };
        db.init_schema()?;
        let cutoff = unix_now().saturating_sub(30 * 86_400);
        let _ = db
            .conn
            .execute("DELETE FROM ScanCache WHERE scanned_at < ?1", params![cutoff]);
        Ok(db)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let db = Self { conn };
        db.init_schema()?;
        Ok(db)
    }

    fn init_schema(&self) -> Result<()> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS UserIgnore (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                path TEXT NOT NULL UNIQUE,
                scope TEXT NOT NULL,
                rule_type TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS Preferences (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ScanCache (
                path TEXT PRIMARY KEY,
                mtime_ns INTEGER NOT NULL,
                size_bytes INTEGER NOT NULL,
                inode INTEGER NOT NULL,
                rules_version TEXT NOT NULL,
                status TEXT NOT NULL,
                scanned_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS Alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at INTEGER NOT NULL,
                rule_id TEXT NOT NULL,
                path TEXT NOT NULL,
                severity TEXT NOT NULL,
                detail TEXT NOT NULL,
                acknowledged INTEGER NOT NULL DEFAULT 0
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_unacked
                ON Alerts(rule_id, path) WHERE acknowledged = 0;",
        )?;
        Ok(())
    }

    pub fn add_ignore(&self, path: &Path, scope: &str, rule_type: &str) -> Result<IgnoreRule> {
        let norm = crate::fs_guard::normalize_macos_aliases(&absolute_lexical_path(path));
        let path_str = norm.to_string_lossy().to_string();
        let now = unix_now();
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(crate::core::NocruftError::Sqlite)?;
        tx.execute(
            "DELETE FROM UserIgnore WHERE LOWER(path) = LOWER(?1) AND path != ?1",
            params![path_str],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO UserIgnore (id, path, scope, rule_type, created_at)
             VALUES ((SELECT id FROM UserIgnore WHERE path = ?1), ?1, ?2, ?3, ?4)",
            params![path_str, scope, rule_type, now],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit().map_err(crate::core::NocruftError::Sqlite)?;
        Ok(IgnoreRule {
            id,
            path: norm,
            scope: scope.to_string(),
            rule_type: rule_type.to_string(),
            created_at: now,
        })
    }

    pub fn remove_ignore(&self, path: &Path) -> Result<bool> {
        let norm = crate::fs_guard::normalize_macos_aliases(&absolute_lexical_path(path));
        let count = self.conn.execute(
            "DELETE FROM UserIgnore WHERE LOWER(path) = LOWER(?1)",
            params![norm.to_string_lossy()],
        )?;
        Ok(count > 0)
    }

    pub fn list_ignores(&self) -> Result<Vec<IgnoreRule>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, path, scope, rule_type, created_at FROM UserIgnore ORDER BY id")?;
        let rows = stmt.query_map([], |row| {
            let path_s: String = row.get(1)?;
            Ok(IgnoreRule {
                id: row.get(0)?,
                path: PathBuf::from(path_s),
                scope: row.get(2)?,
                rule_type: row.get(3)?,
                created_at: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn load_matcher(&self) -> Result<IgnoreMatcher> {
        Ok(IgnoreMatcher::new(self.list_ignores()?))
    }

    pub fn load_preferences(&self) -> Result<CliPreferences> {
        let mut prefs = CliPreferences::default();
        let mut stmt = self.conn.prepare("SELECT key, value FROM Preferences")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (k, v) = row?;
            match k.as_str() {
                "move_to_trash_default" => prefs.move_to_trash_default = v == "true",
                "run_without_confirmation" => prefs.run_without_confirmation = v == "true",
                _ => {}
            }
        }
        Ok(prefs)
    }

    pub fn save_preferences(&self, prefs: &CliPreferences) -> Result<()> {
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        for (k, v) in [
            ("move_to_trash_default", prefs.move_to_trash_default),
            ("run_without_confirmation", prefs.run_without_confirmation),
        ] {
            if let Err(e) = self.conn.execute(
                "INSERT OR REPLACE INTO Preferences (key, value) VALUES (?1, ?2)",
                params![k, if v { "true" } else { "false" }],
            ) {
                let _ = self.conn.execute_batch("ROLLBACK;");
                return Err(e.into());
            }
        }
        self.conn.execute_batch("COMMIT;")?;
        Ok(())
    }

    pub fn is_clean_cached(
        &self,
        path: &Path,
        mtime_ns: i64,
        size_bytes: i64,
        inode: i64,
        rules_version: &str,
    ) -> Result<bool> {
        let key = crate::fs_guard::norm_path_key_icase(path)
            .to_string_lossy()
            .into_owned();
        let res = self.conn.query_row(
            "SELECT mtime_ns, size_bytes, inode, rules_version, status FROM ScanCache WHERE path = ?1",
            params![key],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            },
        );
        match res {
            Ok((m, s, i, rv, status)) => Ok(status == "clean"
                && m == mtime_ns
                && s == size_bytes
                && i == inode
                && rv == rules_version),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    pub fn record_scan_cache(
        &self,
        path: &Path,
        mtime_ns: i64,
        size_bytes: i64,
        inode: i64,
        rules_version: &str,
        status: &str,
    ) -> Result<()> {
        let key = crate::fs_guard::norm_path_key_icase(path)
            .to_string_lossy()
            .into_owned();
        let now = unix_now();
        self.conn.execute(
            "INSERT OR REPLACE INTO ScanCache
                (path, mtime_ns, size_bytes, inode, rules_version, status, scanned_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![key, mtime_ns, size_bytes, inode, rules_version, status, now],
        )?;
        Ok(())
    }

    #[cfg(test)]
    pub fn clear_scan_cache(&self) -> Result<usize> {
        Ok(self.conn.execute("DELETE FROM ScanCache", [])?)
    }

    pub fn record_alert(
        &self,
        rule_id: &str,
        path: &Path,
        severity: &str,
        detail: &str,
    ) -> Result<Option<SecurityAlert>> {
        let norm = crate::fs_guard::normalize_macos_aliases(&absolute_lexical_path(path))
            .to_string_lossy()
            .into_owned();
        let now = unix_now();
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO Alerts (created_at, rule_id, path, severity, detail, acknowledged)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            params![now, rule_id, norm, severity, detail],
        )?;
        if inserted == 0 {
            return Ok(None);
        }
        Ok(Some(SecurityAlert {
            id: self.conn.last_insert_rowid(),
            created_at: now,
            rule_id: rule_id.to_string(),
            path: PathBuf::from(norm),
            severity: severity.to_string(),
            detail: detail.to_string(),
            acknowledged: false,
        }))
    }

    pub fn list_alerts(&self, only_unacked: bool) -> Result<Vec<SecurityAlert>> {
        let sql = if only_unacked {
            "SELECT id, created_at, rule_id, path, severity, detail, acknowledged
             FROM Alerts WHERE acknowledged = 0 ORDER BY id DESC"
        } else {
            "SELECT id, created_at, rule_id, path, severity, detail, acknowledged
             FROM Alerts ORDER BY id DESC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], |r| {
            Ok(SecurityAlert {
                id: r.get(0)?,
                created_at: r.get(1)?,
                rule_id: r.get(2)?,
                path: PathBuf::from(r.get::<_, String>(3)?),
                severity: r.get(4)?,
                detail: r.get(5)?,
                acknowledged: r.get::<_, i64>(6)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn acknowledge_alerts(&self) -> Result<usize> {
        Ok(self.conn.execute(
            "UPDATE Alerts SET acknowledged = 1 WHERE acknowledged = 0",
            [],
        )?)
    }

    pub fn clear_alerts(&self) -> Result<usize> {
        Ok(self.conn.execute("DELETE FROM Alerts", [])?)
    }
}

/// Evaluates whether a path is ignored (`IgnorePathMatcher`). Everything inside an ignored directory is skipped.
#[derive(Debug, Clone, Default)]
pub struct IgnoreMatcher {
    rules: Vec<IgnoreRule>,
    norm_paths: Vec<PathBuf>,
}

impl IgnoreMatcher {
    pub fn new(rules: Vec<IgnoreRule>) -> Self {
        let norm_paths = rules
            .iter()
            .map(|r| crate::fs_guard::norm_path_key_icase(&r.path))
            .collect();
        Self { rules, norm_paths }
    }

    pub fn is_ignored(&self, path: &Path, scope: Option<&str>) -> bool {
        let norm = crate::fs_guard::norm_path_key_icase(path);
        self.rules
            .iter()
            .zip(self.norm_paths.iter())
            .any(|(rule, rule_norm)| {
                let scope_match =
                    rule.scope == "all" || scope.map(|s| s == rule.scope).unwrap_or(true);
                scope_match && norm.starts_with(rule_norm)
            })
    }

    /// True when any ignore rule matching `scope` sits at or underneath `path`.
    pub fn contains_ignored(&self, path: &Path, scope: Option<&str>) -> bool {
        let norm = crate::fs_guard::norm_path_key_icase(path);
        self.rules
            .iter()
            .zip(self.norm_paths.iter())
            .any(|(rule, rule_norm)| {
                let scope_match =
                    rule.scope == "all" || scope.map(|s| s == rule.scope).unwrap_or(true);
                scope_match && rule_norm.starts_with(&norm)
            })
    }

    pub fn rules(&self) -> &[IgnoreRule] {
        &self.rules
    }
}

pub const SCANNER_LOCALIZATION_SYSTEM: i64 = 2;
pub const SCANNER_BROKEN_PREFS: i64 = 3;
pub const SCANNER_PLUGINS_LEGACY: i64 = 4;
pub const SCANNER_LOCALIZATION_3P: i64 = 5;
pub const SCANNER_PREFS_LEGACY: i64 = 6;
pub const SCANNER_LOGIN_DAEMONS: i64 = 7;
pub const SCANNER_SYSTEM_CACHES: i64 = 9;
pub const SCANNER_USER_CACHES: i64 = 10;
pub const SCANNER_LAUNCH_ITEMS: i64 = 14;
pub const SCANNER_DICTIONARIES_QT: i64 = 15;
pub const SCANNER_APP_CONTAINERS: i64 = 18;
pub const SCANNER_ORGANIZE_VM_MEDIA: i64 = 24;
pub const SCANNER_SYSTEM_LOGS: i64 = 26;
pub const SCANNER_USER_LOGS: i64 = 27;
pub const SCANNER_UNIVERSAL_BINARIES: i64 = 30;
pub const SCANNER_IMAZING: i64 = 36;
pub const SCANNER_USER_LIBRARY_GUARD: i64 = 39;
pub const SCANNER_AUDIO_CODECS: i64 = 44;
pub const SCANNER_SELF_EXCLUDE: i64 = 65;
pub const SCANNER_UPDATER_SKIP: i64 = 74;
pub const SCANNER_HUNG_APPS: i64 = 75;
pub const SCANNER_UNINSTALLER_SKIP: i64 = 79;
pub const SCANNER_APFS_FIRMLINK: i64 = 80;
pub const SCANNER_FLAGGED_VENDOR: i64 = 84;
pub const SCANNER_GLOBAL: i64 = i64::MAX;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KbGroupType {
    pub id: i64,
    pub prefix: String,
    pub desc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KbScanItem {
    pub value: String,
    pub item_type: i64,
    pub scanner_id: i64,
    pub group_type: i64,
    pub is_regex: bool,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KbAppFile {
    pub value: String,
    pub file_type: i64,
    pub group_type: i64,
    pub is_regex: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KbAppEntry {
    pub name: String,
    pub bundle_id: String,
    pub app_type: i64,
    pub files: Vec<KbAppFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KbRuleDocument {
    pub version: String,
    pub group_types: Vec<KbGroupType>,
    pub scan_items: Vec<KbScanItem>,
    pub apps: Vec<KbAppEntry>,
}

#[derive(Debug, Clone)]
enum KbMatcher {
    Literal(String),
    Regex(Regex),
    NegLookahead { prefix: Regex, forbidden: Regex },
}

impl KbMatcher {
    fn compile(pattern: &str, is_regex: bool) -> Option<Self> {
        if !is_regex {
            return Some(Self::Literal(pattern.to_ascii_lowercase()));
        }
        if let Some((before, rest)) = pattern.split_once("(?!") {
            // Find the matching closing `)` accounting for nested groups inside the lookahead.
            let mut depth = 1usize;
            let mut close_idx = None;
            let mut escaped = false;
            for (idx, ch) in rest.char_indices() {
                if escaped {
                    escaped = false;
                    continue;
                }
                match ch {
                    '\\' => escaped = true,
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            close_idx = Some(idx);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(ci) = close_idx {
                let neg_inner = &rest[..ci];
                let after = &rest[ci + 1..];
                let full = format!("{before}{after}");
                let neg = if before.starts_with('^') {
                    format!("{before}(?:{neg_inner})")
                } else {
                    format!("^{before}(?:{neg_inner})")
                };
                let prefix = RegexBuilder::new(&full)
                    .case_insensitive(true)
                    .build()
                    .ok()?;
                let forbidden = RegexBuilder::new(&neg)
                    .case_insensitive(true)
                    .build()
                    .ok()?;
                return Some(Self::NegLookahead { prefix, forbidden });
            }
        }
        RegexBuilder::new(pattern)
            .case_insensitive(true)
            .build()
            .ok()
            .map(Self::Regex)
    }

    fn is_match(&self, text: &str) -> bool {
        match self {
            Self::Literal(lit) => text.eq_ignore_ascii_case(lit),
            Self::Regex(re) => re.is_match(text),
            Self::NegLookahead { prefix, forbidden } => {
                prefix.is_match(text) && !forbidden.is_match(text)
            }
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledScanItem {
    raw_value: String,
    item_type: i64,
    prefix: String,
    is_regex: bool,
    matcher: KbMatcher,
}

/// Bundled Knowledge Base loaded from open JSON.
/// Covers all 1,480 `ScanItems`, 24 `GroupType`s, 967 `ApplicationInfo` entries, and 1,849 `ApplicationFiles`.
pub struct KbCatalog {
    pub version: String,
    groups: HashMap<i64, String>,
    by_scanner: HashMap<i64, Vec<CompiledScanItem>>,
    apps: Vec<KbAppEntry>,
    by_bundle: HashMap<String, Vec<usize>>,
    by_name: HashMap<String, Vec<usize>>,
    failed_patterns: usize,
}

static KB_GLOBAL: OnceLock<KbCatalog> = OnceLock::new();

impl KbCatalog {
    pub fn global() -> &'static Self {
        KB_GLOBAL.get_or_init(|| {
            let env_path = std::env::var_os("NOCRUFT_KB_JSON").map(PathBuf::from);
            let user_path = crate::rule_sign::rules_dir().join("kb_rules.json");
            let override_path = env_path
                .or_else(|| user_path.is_file().then_some(user_path));
            let override_json = override_path.as_ref().and_then(|p| {
                crate::fs_guard::read_file_bytes_bounded_nofollow(p, 16 * 1024 * 1024)
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
            });
            Self::load_with_fallback(
                override_json.as_deref(),
                override_path.as_ref().map(|p| p.as_os_str()),
            )
            .expect("valid bundled cleanup rules in data/nocruft_rules.json.gz")
        })
    }

    fn load_with_fallback(
        override_json: Option<&str>,
        override_path: Option<&std::ffi::OsStr>,
    ) -> Result<Self> {
        if let Some(json) = override_json {
            match Self::from_json(json) {
                Ok(catalog) => return Ok(catalog),
                Err(err) => {
                    if let Some(path) = override_path {
                        eprintln!(
                            "warning: ignoring invalid NOCRUFT_KB_JSON {}: {err}",
                            Path::new(path).display()
                        );
                    }
                }
            }
        }
        let doc = crate::malware_db::bundled_cleanup()
            .cloned()
            .ok_or_else(|| {
                crate::core::NocruftError::InvalidInput(
                    "bundled rule pack is missing cleanup section".into(),
                )
            })?;
        Self::from_document(doc)
    }

    pub fn from_json(json_str: &str) -> Result<Self> {
        let doc: KbRuleDocument = serde_json::from_str(json_str)
            .map_err(|e| crate::core::NocruftError::InvalidInput(e.to_string()))?;
        Self::from_document(doc)
    }

    pub fn from_document(doc: KbRuleDocument) -> Result<Self> {
        let mut groups = HashMap::new();
        for g in doc.group_types {
            groups.insert(g.id, g.prefix);
        }
        let mut by_scanner: HashMap<i64, Vec<CompiledScanItem>> = HashMap::new();
        let mut failed_patterns = 0usize;
        for item in doc.scan_items {
            let prefix = groups.get(&item.group_type).cloned().unwrap_or_default();
            match KbMatcher::compile(&item.value, item.is_regex) {
                Some(matcher) => {
                    by_scanner
                        .entry(item.scanner_id)
                        .or_default()
                        .push(CompiledScanItem {
                            raw_value: item.value,
                            item_type: item.item_type,
                            prefix,
                            is_regex: item.is_regex,
                            matcher,
                        });
                }
                None => failed_patterns += 1,
            }
        }
        let mut by_bundle: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
        for (idx, app) in doc.apps.iter().enumerate() {
            if !app.bundle_id.is_empty() {
                by_bundle
                    .entry(app.bundle_id.to_ascii_lowercase())
                    .or_default()
                    .push(idx);
            }
            if !app.name.is_empty() {
                by_name
                    .entry(app.name.to_ascii_lowercase())
                    .or_default()
                    .push(idx);
            }
        }
        Ok(Self {
            version: doc.version,
            groups,
            by_scanner,
            apps: doc.apps,
            by_bundle,
            by_name,
            failed_patterns,
        })
    }

    pub fn stats(&self) -> (usize, usize, usize, usize, usize) {
        let scan_cnt: usize = self.by_scanner.values().map(Vec::len).sum();
        let app_files_cnt: usize = self.apps.iter().map(|a| a.files.len()).sum();
        (
            self.groups.len(),
            scan_cnt,
            self.apps.len(),
            app_files_cnt,
            self.failed_patterns,
        )
    }

    pub fn resolve_prefix(&self, group_type: i64, home: &Path, sys_lib: &Path) -> PathBuf {
        let prefix = self
            .groups
            .get(&group_type)
            .map(String::as_str)
            .unwrap_or("");
        expand_kb_path(prefix, home, sys_lib)
    }

    /// Checks whether a candidate path and/or bundle ID is protected/excluded for any of `scanner_ids`
    /// plus `SCANNER_GLOBAL`.
    pub fn is_excluded(
        &self,
        scanner_ids: &[i64],
        path: Option<&Path>,
        home: &Path,
        sys_lib: &Path,
        bundle_id: Option<&str>,
    ) -> bool {
        self.is_excluded_inner(scanner_ids, path, home, sys_lib, bundle_id, false)
    }

    /// Same as `is_excluded`, except `ItemType == 9` exact root-deletion guards
    /// (e.g. `~`, `~/Downloads`, `~/Documents`) do not block traversing inside them.
    pub fn is_excluded_for_traversal(
        &self,
        scanner_ids: &[i64],
        path: Option<&Path>,
        home: &Path,
        sys_lib: &Path,
        bundle_id: Option<&str>,
    ) -> bool {
        self.is_excluded_inner(scanner_ids, path, home, sys_lib, bundle_id, true)
    }

    fn is_excluded_inner(
        &self,
        scanner_ids: &[i64],
        path: Option<&Path>,
        home: &Path,
        sys_lib: &Path,
        bundle_id: Option<&str>,
        allow_root_traversal: bool,
    ) -> bool {
        let norm_home = if home.as_os_str().is_empty() {
            home.to_path_buf()
        } else {
            crate::fs_guard::normalize_macos_aliases(&absolute_lexical_path(home))
        };
        let norm_sys = if sys_lib.as_os_str().is_empty() {
            sys_lib.to_path_buf()
        } else {
            crate::fs_guard::normalize_macos_aliases(&absolute_lexical_path(sys_lib))
        };
        let norm_path =
            path.map(|p| crate::fs_guard::normalize_macos_aliases(&absolute_lexical_path(p)));
        let tilde_view = norm_path
            .as_deref()
            .map(|p| virtual_tilde_path(p, &norm_home, &norm_sys));
        let leaf = norm_path
            .as_deref()
            .and_then(|p| p.file_name())
            .map(|s| s.to_string_lossy().into_owned());
        let stem = norm_path
            .as_deref()
            .and_then(|p| p.file_stem())
            .map(|s| s.to_string_lossy().into_owned());

        for &sid in scanner_ids.iter().chain(std::iter::once(&SCANNER_GLOBAL)) {
            let Some(items) = self.by_scanner.get(&sid) else {
                continue;
            };
            for item in items {
                if allow_root_traversal && item.item_type == 9 {
                    continue;
                }
                if matches_scan_item(
                    item,
                    norm_path.as_deref(),
                    tilde_view.as_deref(),
                    leaf.as_deref(),
                    stem.as_deref(),
                    &norm_home,
                    &norm_sys,
                    bundle_id,
                ) {
                    return true;
                }
            }
        }
        false
    }

    /// Returns a flagged-vendor warning (`ScannerID = 84`, e.g. `ItemType = 13` vs `ItemType = 14` allowlist).
    pub fn flagged_vendor_warning(&self, bundle_id: &str, app_name: &str) -> Option<String> {
        let items = self.by_scanner.get(&SCANNER_FLAGGED_VENDOR)?;
        let allow = items.iter().any(|it| {
            it.item_type == 14 && (it.matcher.is_match(bundle_id) || it.matcher.is_match(app_name))
        });
        if allow {
            return None;
        }
        for it in items {
            if it.item_type == 13
                && (it.matcher.is_match(bundle_id) || it.matcher.is_match(app_name))
            {
                return Some(format!(
                    "Flagged vendor pattern matched (`{}`)",
                    it.raw_value
                ));
            }
        }
        None
    }

    pub fn is_hung_app_ignored(&self, bundle_id: &str) -> bool {
        let Some(items) = self.by_scanner.get(&SCANNER_HUNG_APPS) else {
            return false;
        };
        items.iter().any(|it| it.matcher.is_match(bundle_id))
    }

    /// Resolves explicit leftover files/folders/dotfiles from all 967 `ApplicationInfo` + 1,849 `ApplicationFiles`.
    pub fn app_leftovers_for(
        &self,
        app_name: &str,
        bundle_id: Option<&str>,
        home: &Path,
        sys_lib: &Path,
    ) -> Vec<PathBuf> {
        let mut matched_indices = Vec::new();
        if let Some(bid) = bundle_id
            && let Some(idxs) = self.by_bundle.get(&bid.to_ascii_lowercase())
        {
            matched_indices.extend_from_slice(idxs);
        }
        if !app_name.is_empty()
            && let Some(idxs) = self.by_name.get(&app_name.to_ascii_lowercase())
        {
            for &i in idxs {
                let entry_bid = self.apps[i].bundle_id.as_str();
                if let Some(bid) = bundle_id
                    && !entry_bid.is_empty()
                    && !entry_bid.eq_ignore_ascii_case(bid)
                {
                    continue;
                }
                if !matched_indices.contains(&i) {
                    matched_indices.push(i);
                }
            }
        }
        if matched_indices.is_empty() {
            return Vec::new();
        }

        let mut out = Vec::new();
        for idx in matched_indices {
            self.collect_app_entry_files(&self.apps[idx], home, sys_lib, true, &mut out);
        }
        out
    }

    /// Scans all 967 `ApplicationInfo` entries for leftovers belonging to apps NOT currently installed.
    pub fn orphaned_app_leftovers<F>(
        &self,
        is_installed: F,
        home: &Path,
        sys_lib: &Path,
    ) -> Vec<(String, PathBuf)>
    where
        F: Fn(&str, &str) -> bool,
    {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for app in &self.apps {
            if is_installed(&app.bundle_id, &app.name) {
                continue;
            }
            let mut paths = Vec::new();
            self.collect_app_entry_files(app, home, sys_lib, false, &mut paths);
            for p in paths {
                if seen.insert(p.clone()) {
                    out.push((app.name.clone(), p));
                }
            }
        }
        out
    }

    fn collect_app_entry_files(
        &self,
        app: &KbAppEntry,
        home: &Path,
        sys_lib: &Path,
        include_broad_file_type0: bool,
        out: &mut Vec<PathBuf>,
    ) {
        let is_live_host = home == home_dir();
        let receipt_dirs = if is_live_host {
            vec![PathBuf::from("/var/db/receipts"), sys_lib.join("Receipts")]
        } else {
            vec![sys_lib.join("Receipts")]
        };
        for af in &app.files {
            if !include_broad_file_type0 && af.file_type == 0 && af.group_type == 0 && af.is_regex {
                continue;
            }
            if !af.is_regex
                && Path::new(&af.value)
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                continue;
            }
            if af.group_type == 15 {
                if af.value.contains('/') || af.value.contains('\\') {
                    continue;
                }
                let mut names = vec![af.value.clone()];
                if !af.value.ends_with(".plist") && !af.value.ends_with(".bom") {
                    names = vec![format!("{}.plist", af.value), format!("{}.bom", af.value)];
                }
                for rdir in &receipt_dirs {
                    for name in &names {
                        let cand = rdir.join(name);
                        if fs::symlink_metadata(&cand).is_ok_and(|m| !m.file_type().is_symlink())
                            && !out.contains(&cand)
                        {
                            out.push(cand);
                        }
                    }
                }
                continue;
            }
            if af.group_type == 24 {
                if let Ok(re) = RegexBuilder::new(&af.value).case_insensitive(true).build() {
                    for rdir in &receipt_dirs {
                        let Ok(rd) = fs::read_dir(rdir) else { continue };
                        for ent in rd.flatten() {
                            let fname = ent.file_name().to_string_lossy().into_owned();
                            let stem = fname
                                .strip_suffix(".plist")
                                .or_else(|| fname.strip_suffix(".bom"))
                                .unwrap_or(&fname);
                            if re.is_match(stem) || re.is_match(&fname) {
                                if !ent.file_type().is_ok_and(|t| !t.is_symlink()) {
                                    continue;
                                }
                                let ep = ent.path();
                                if !out.contains(&ep) {
                                    out.push(ep);
                                }
                            }
                        }
                    }
                }
                continue;
            }
            if af.group_type == 23 {
                if is_live_host
                    && !af.is_regex
                    && !af.value.contains('/')
                    && !af.value.contains('\\')
                {
                    let cand = Path::new("/tmp").join(&af.value);
                    if fs::symlink_metadata(&cand).is_ok_and(|m| !m.file_type().is_symlink())
                        && !out.contains(&cand)
                    {
                        out.push(cand);
                    }
                }
                continue;
            }
            let prefix_dir = self.resolve_prefix(af.group_type, home, sys_lib);
            if !af.is_regex {
                let is_home_or_syslib =
                    af.value.starts_with("~/") || af.value.starts_with("/Library/");
                if !is_live_host && af.value.starts_with('/') && !is_home_or_syslib {
                    continue;
                }
                let cand = if is_home_or_syslib || af.value.starts_with('/') {
                    expand_kb_path(&af.value, home, sys_lib)
                } else if !prefix_dir.as_os_str().is_empty() {
                    prefix_dir.join(&af.value)
                } else {
                    continue;
                };
                // Guard prefixless /Users/.. paths when running isolated in tempdir
                if !is_live_host && !cand.starts_with(home) && !cand.starts_with(sys_lib) {
                    continue;
                }
                if fs::symlink_metadata(&cand).is_ok_and(|m| !m.file_type().is_symlink())
                    && !out.contains(&cand)
                {
                    out.push(cand);
                }
            } else if let Ok(re) = RegexBuilder::new(&af.value).case_insensitive(true).build() {
                let search_dirs: Vec<PathBuf> = if !prefix_dir.as_os_str().is_empty() {
                    vec![prefix_dir]
                } else {
                    vec![
                        home.join("Library/Application Support"),
                        home.join("Library/Caches"),
                        home.join("Library/Preferences"),
                        home.join("Library/Logs"),
                        sys_lib.join("Application Support"),
                        sys_lib.join("Preferences"),
                    ]
                };
                for dir in search_dirs {
                    if !is_live_host && !dir.starts_with(home) && !dir.starts_with(sys_lib) {
                        continue;
                    }
                    let Ok(rd) = fs::read_dir(&dir) else { continue };
                    for ent in rd.flatten() {
                        if !ent.file_type().is_ok_and(|t| !t.is_symlink()) {
                            continue;
                        }
                        let ep = ent.path();
                        let fname = ent.file_name().to_string_lossy().into_owned();
                        let vpath = virtual_tilde_path(&ep, home, sys_lib);
                        if (re.is_match(&fname) || re.is_match(&vpath)) && !out.contains(&ep) {
                            out.push(ep);
                        }
                    }
                }
            }
        }
    }
}

fn expand_kb_path(raw: &str, home: &Path, sys_lib: &Path) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else if raw == "~" {
        home.to_path_buf()
    } else if let Some(rest) = raw.strip_prefix("/Library/") {
        sys_lib.join(rest)
    } else if raw == "/Library" {
        sys_lib.to_path_buf()
    } else if raw.is_empty() {
        PathBuf::new()
    } else {
        PathBuf::from(raw)
    }
}

fn virtual_tilde_path(norm: &Path, home: &Path, sys_lib: &Path) -> String {
    let alias_norm = crate::fs_guard::normalize_macos_aliases(&absolute_lexical_path(norm));
    let norm_key = crate::fs_guard::norm_path_key_icase(&alias_norm);
    let home_key = crate::fs_guard::norm_path_key_icase(home);
    let sys_key = crate::fs_guard::norm_path_key_icase(sys_lib);
    let tail_from = |count: usize| -> PathBuf { alias_norm.components().skip(count).collect() };
    if norm_key.starts_with(&home_key) {
        let rel = tail_from(home_key.components().count());
        if rel.as_os_str().is_empty() {
            "~".to_string()
        } else {
            format!("~/{}", rel.to_string_lossy())
        }
    } else if norm_key.starts_with(&sys_key) {
        let rel = tail_from(sys_key.components().count());
        if rel.as_os_str().is_empty() {
            "/Library".to_string()
        } else {
            format!("/Library/{}", rel.to_string_lossy())
        }
    } else {
        norm.to_string_lossy().into_owned()
    }
}

#[allow(clippy::too_many_arguments)]
fn matches_scan_item(
    item: &CompiledScanItem,
    norm_path: Option<&Path>,
    tilde_view: Option<&str>,
    leaf: Option<&str>,
    stem: Option<&str>,
    home: &Path,
    sys_lib: &Path,
    bundle_id: Option<&str>,
) -> bool {
    // 1. BundleID-oriented entries (`ItemType == 2`) or explicit `bundle_id` argument
    //    (exclude leaf/root types 5/9 and path/extension patterns so file/VM rules never match bundle IDs).
    let is_path_or_ext = item.raw_value.starts_with('/')
        || item.raw_value.starts_with('~')
        || item.raw_value.contains('/')
        || item.raw_value.starts_with("^.*\\.")
        || item.raw_value.contains("\\.app")
        || matches!(item.raw_value.as_str(), "^TemporaryItems$" | "^Canon$");
    if let Some(bid) = bundle_id
        && item.prefix.is_empty()
        && !matches!(item.item_type, 5 | 9)
        && !is_path_or_ext
        && item.matcher.is_match(bid)
    {
        return true;
    }
    if item.item_type == 2 {
        return bundle_id.map(|b| item.matcher.is_match(b)).unwrap_or(false)
            || stem.map(|s| item.matcher.is_match(s)).unwrap_or(false);
    }

    let Some(np) = norm_path else {
        return false;
    };
    let np_str = np.to_string_lossy();

    // 2. Root-folder protection (`ItemType == 9`): protects exact directory itself, never files inside it.
    if item.item_type == 9 {
        let base = if item.prefix.is_empty() {
            expand_kb_path(&item.raw_value, home, sys_lib)
        } else {
            expand_kb_path(&item.prefix, home, sys_lib).join(&item.raw_value)
        };
        let norm_base = crate::fs_guard::norm_path_key_icase(&base);
        let np_key = crate::fs_guard::norm_path_key_icase(np);
        return np_key == norm_base
            || tilde_view
                .map(|t| {
                    t.trim_end_matches('/')
                        .eq_ignore_ascii_case(item.raw_value.trim_end_matches('/'))
                })
                .unwrap_or(false);
    }

    // 3. Leaf directory regexes (`ItemType == 5`)
    if item.item_type == 5 {
        return leaf.map(|l| item.matcher.is_match(l)).unwrap_or(false);
    }

    // 4. Prefix-scoped rules (`group_type != 0`, e.g. `~/Library/Preferences/`, `~/Library/Caches/`)
    if !item.prefix.is_empty() {
        let prefix_dir = normalize_lexical(&expand_kb_path(&item.prefix, home, sys_lib));
        let prefix_key = crate::fs_guard::norm_path_key_icase(&prefix_dir);
        let np_key = crate::fs_guard::norm_path_key_icase(np);
        if !item.is_regex {
            let target_key = crate::fs_guard::norm_path_key_icase(&prefix_dir.join(&item.raw_value));
            let is_scan_root_parent = !item.raw_value.contains('/')
                && matches!(
                    item.raw_value.to_ascii_lowercase().as_str(),
                    "library"
                        | "preferences"
                        | "caches"
                        | "logs"
                        | "launchagents"
                        | "launchdaemons"
                        | "application support"
                        | "containers"
                        | "group containers"
                );
            if is_scan_root_parent {
                return np_key == target_key;
            }
            if np_key == target_key || np_key.starts_with(&target_key) {
                return true;
            }
            if item.item_type == 6
                && let Ok(rel) = np_key.strip_prefix(&prefix_key)
                && rel.components().any(|c| {
                    c.as_os_str()
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&item.raw_value)
                })
            {
                return true;
            }
            return false;
        } else if let Ok(rel) = np
            .strip_prefix(&prefix_dir)
            .or_else(|_| np_key.strip_prefix(&prefix_key))
        {
            let rel_s = rel.to_string_lossy();
            if item.matcher.is_match(&rel_s) {
                return true;
            }
        }
        return false;
    }

    // 5. Global/prefixless path & pattern rules (`group_type == 0`)
    if !item.is_regex {
        if item.raw_value.starts_with('~') || item.raw_value.starts_with('/') {
            let target_key = crate::fs_guard::norm_path_key_icase(&expand_kb_path(
                &item.raw_value,
                home,
                sys_lib,
            ));
            let home_key = crate::fs_guard::norm_path_key_icase(home);
            let np_key = crate::fs_guard::norm_path_key_icase(np);
            // Do not let a strict ancestor of `home` (e.g. `/Users`, or `/tmp` in tempdir tests)
            // shadow items inside `home`.
            if home_key.starts_with(&target_key) && target_key != home_key && np_key != target_key {
                return false;
            }
            if matches!(
                item.raw_value.to_ascii_lowercase().trim_end_matches('/'),
                "/library"
                    | "/system"
                    | "/applications"
                    | "/applications/utilities"
                    | "/var"
                    | "/var/log"
                    | "/var/tmp"
                    | "/var/run"
                    | "/tmp"
                    | "/private"
                    | "/private/var"
                    | "/private/tmp"
                    | "/opt"
                    | "/usr/local"
                    | "/developer"
                    | "/home"
            ) {
                return np_key == target_key;
            }
            return np_key == target_key || np_key.starts_with(&target_key);
        }
        return leaf.map(|l| item.matcher.is_match(l)).unwrap_or(false)
            || stem.map(|s| item.matcher.is_match(s)).unwrap_or(false);
    }

    if item.matcher.is_match(&np_str) {
        return true;
    }
    if let Some(tv) = tilde_view
        && item.matcher.is_match(tv)
    {
        return true;
    }
    if let Some(l) = leaf
        && (!item.raw_value.starts_with('^')
            || (!item.raw_value.contains('/') && !item.raw_value.contains("\\/")))
        && item.matcher.is_match(l)
    {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignore_crud_and_prefix_matching() {
        let db = StateDb::open_in_memory().unwrap();
        db.add_ignore(Path::new("/tmp/myproj/node_modules"), "all", "user")
            .unwrap();
        let list = db.list_ignores().unwrap();
        assert_eq!(list.len(), 1);

        let matcher = db.load_matcher().unwrap();
        assert!(matcher.is_ignored(Path::new("/tmp/myproj/node_modules/pkg/index.js"), None));
        assert!(!matcher.is_ignored(Path::new("/tmp/myproj/src/main.rs"), None));

        assert!(
            db.remove_ignore(Path::new("/tmp/myproj/node_modules"))
                .unwrap()
        );
        assert!(db.list_ignores().unwrap().is_empty());
    }

    #[test]
    fn preferences_roundtrip() {
        let db = StateDb::open_in_memory().unwrap();
        let prefs = CliPreferences {
            move_to_trash_default: true,
            run_without_confirmation: true,
        };
        db.save_preferences(&prefs).unwrap();
        assert_eq!(db.load_preferences().unwrap(), prefs);
    }

    #[test]
    fn invalid_kb_override_falls_back_to_bundled() {
        let catalog = KbCatalog::load_with_fallback(Some("{not valid json"), None).unwrap();
        assert_eq!(catalog.version, "1.1.56.202612031616");
    }

    #[test]
    fn scan_cache_hit_and_invalidation() {
        let db = StateDb::open_in_memory().unwrap();
        let p = Path::new("/tmp/sample.bin");
        assert!(!db.is_clean_cached(p, 100, 512, 42, "v1").unwrap());

        db.record_scan_cache(p, 100, 512, 42, "v1", "clean")
            .unwrap();
        assert!(db.is_clean_cached(p, 100, 512, 42, "v1").unwrap());
        // Invalidated by mtime, size, inode, or rules_version change
        assert!(!db.is_clean_cached(p, 101, 512, 42, "v1").unwrap());
        assert!(!db.is_clean_cached(p, 100, 513, 42, "v1").unwrap());
        assert!(!db.is_clean_cached(p, 100, 512, 43, "v1").unwrap());
        assert!(!db.is_clean_cached(p, 100, 512, 42, "v2").unwrap());

        assert_eq!(db.clear_scan_cache().unwrap(), 1);
        assert!(!db.is_clean_cached(p, 100, 512, 42, "v1").unwrap());
    }

    #[test]
    fn alerts_dedup_ack_and_clear_roundtrip() {
        let db = StateDb::open_in_memory().unwrap();
        let p = Path::new("/tmp/dropper.sh");
        let a1 = db
            .record_alert("OSX.Dropper", p, "high", "matched script")
            .unwrap();
        assert!(a1.is_some());
        // Deduplicates unacknowledged duplicate alerts for the same rule+path
        assert!(
            db.record_alert("OSX.Dropper", p, "high", "matched script")
                .unwrap()
                .is_none()
        );
        assert_eq!(db.list_alerts(true).unwrap().len(), 1);

        assert_eq!(db.acknowledge_alerts().unwrap(), 1);
        assert!(db.list_alerts(true).unwrap().is_empty());
        assert_eq!(db.list_alerts(false).unwrap().len(), 1);

        assert_eq!(db.clear_alerts().unwrap(), 1);
        assert!(db.list_alerts(false).unwrap().is_empty());
    }

    #[test]
    fn kb_catalog_loads_all_rows_with_zero_failed_regexes() {
        let kb = KbCatalog::global();
        let (groups, scan_cnt, apps_cnt, app_files_cnt, failed) = kb.stats();
        assert_eq!(kb.version, "1.1.56.202612031616");
        assert_eq!(groups, 24);
        assert_eq!(scan_cnt, 1480);
        assert_eq!(apps_cnt, 967);
        assert_eq!(app_files_cnt, 1849);
        assert_eq!(failed, 0, "all KB regexes must compile cleanly");

        let home = Path::new("/tmp/kb_home");
        let sys_lib = Path::new("/tmp/kb_sys/Library");

        // Universal binary exclusion (ScannerID=30)
        assert!(kb.is_excluded(
            &[SCANNER_UNIVERSAL_BINARIES],
            None,
            home,
            sys_lib,
            Some("de.living-e.mamppro")
        ));
        assert!(!kb.is_excluded(
            &[SCANNER_UNIVERSAL_BINARIES],
            None,
            home,
            sys_lib,
            Some("com.example.NormalApp")
        ));

        // Caches exclusion (ScannerID=10 GeoServices + LaunchServices csstore)
        assert!(kb.is_excluded(
            &[SCANNER_USER_CACHES],
            Some(&home.join("Library/Caches/GeoServices")),
            home,
            sys_lib,
            None
        ));
        assert!(kb.is_excluded(
            &[SCANNER_SYSTEM_CACHES],
            Some(&sys_lib.join("Caches/com.apple.LaunchServices-501.csstore")),
            home,
            sys_lib,
            None
        ));

        // VM image extensions (ScannerID=24) & negative lookahead on /System/Library
        assert!(kb.is_excluded(
            &[SCANNER_ORGANIZE_VM_MEDIA],
            Some(&home.join("VMs/disk.vmdk")),
            home,
            sys_lib,
            None
        ));
        assert!(kb.is_excluded(
            &[],
            Some(Path::new("/System/Library/Fonts")),
            home,
            sys_lib,
            None
        ));
        assert!(!kb.is_excluded(
            &[],
            Some(Path::new(
                "/System/Library/Caches/com.apple.coresymbolicationd"
            )),
            home,
            sys_lib,
            None
        ));

        // ItemType=9 protects root ~/Downloads itself, NOT files inside it
        assert!(kb.is_excluded(&[], Some(&home.join("Downloads")), home, sys_lib, None));
        assert!(!kb.is_excluded(
            &[],
            Some(&home.join("Downloads/sample.zip")),
            home,
            sys_lib,
            None
        ));

        // ScannerID=84 vendor warning + Telegram allowlist + ScannerID=75 hung-app ignore
        assert!(
            kb.flagged_vendor_warning("com.kaspersky.mac", "Kaspersky")
                .is_some()
        );
        assert!(
            kb.flagged_vendor_warning("ru.keepcoder.Telegram", "Telegram")
                .is_none()
        );
        assert!(kb.is_hung_app_ignored("com.kolide.agent"));

        // ApplicationFiles explicit leftovers resolution in tempdir (`group_type=11` ~/Library/LaunchAgents)
        let tmp = tempfile::tempdir().unwrap();
        let pref = tmp
            .path()
            .join("Library/LaunchAgents/com.genieo.completer.download.plist");
        let sys_agent = tmp
            .path()
            .join("SysLib/LaunchAgents/com.genieo.engine.plist");
        fs::create_dir_all(pref.parent().unwrap()).unwrap();
        fs::create_dir_all(sys_agent.parent().unwrap()).unwrap();
        fs::write(&pref, b"plist").unwrap();
        fs::write(&sys_agent, b"plist").unwrap();
        let leftovers = kb.app_leftovers_for(
            "Genieo",
            Some("com.genieoinnovation.Genieo"),
            tmp.path(),
            &tmp.path().join("SysLib"),
        );
        assert!(
            leftovers.iter().any(|p| p == &pref) && leftovers.iter().any(|p| p == &sys_agent),
            "leftovers={leftovers:?}"
        );

        // Container nested system dir protection (`ScannerID=3, ItemType=6, GroupType=18`, e.g. Mail)
        assert!(kb.is_excluded(
            &[SCANNER_BROKEN_PREFS],
            Some(&home.join("Library/Containers/com.example.App/Data/Library/Mail")),
            home,
            sys_lib,
            None
        ));

        // Package & Package Regex receipt rules (`group_type=15` and `group_type=24`)
        let receipt_plist = tmp
            .path()
            .join("SysLib/Receipts/org.virtualbox.pkg.vboxkexts.plist");
        fs::create_dir_all(receipt_plist.parent().unwrap()).unwrap();
        fs::write(&receipt_plist, b"pkg").unwrap();
        let vb_leftovers = kb.app_leftovers_for(
            "Virtual Box",
            Some("org.virtualbox.app.VirtualBox"),
            tmp.path(),
            &tmp.path().join("SysLib"),
        );
        assert!(
            vb_leftovers.iter().any(|p| p == &receipt_plist),
            "vb_leftovers={vb_leftovers:?}"
        );

        // ItemType=6 top-level roots (`/Library`, `/var/log`) protect themselves, not unrelated child items
        assert!(kb.is_excluded(
            &[],
            Some(Path::new("/Library")),
            home,
            Path::new("/Library"),
            None
        ));
        assert!(!kb.is_excluded(
            &[SCANNER_SYSTEM_CACHES],
            Some(Path::new("/Library/Caches/com.custom.app")),
            home,
            Path::new("/Library"),
            None
        ));
        assert!(kb.is_excluded(
            &[SCANNER_SYSTEM_CACHES],
            Some(Path::new("/Library/Caches/com.apple.aneuserd")),
            home,
            Path::new("/Library"),
            None
        ));
        // `/var/*` KB exclusions must match canonicalized `/private/var/*` paths.
        assert!(kb.is_excluded(
            &[],
            Some(Path::new("/private/var/root/foo")),
            home,
            Path::new("/Library"),
            None
        ));
        assert!(kb.is_excluded(
            &[],
            Some(Path::new("/var/root/foo")),
            home,
            Path::new("/Library"),
            None
        ));
        // Leaf/path regexes must not match arbitrary bundle IDs.
        assert!(!kb.is_excluded(
            &[SCANNER_USER_CACHES],
            None,
            home,
            Path::new("/Library"),
            Some("Metadata")
        ));
        // Alias-normalized + case-insensitive ignore matching (`/tmp` <-> `/private/tmp`).
        let db = StateDb::open_in_memory().unwrap();
        db.add_ignore(Path::new("/tmp/nocruft-alias-test"), "all", "path")
            .unwrap();
        let m = db.load_matcher().unwrap();
        assert!(m.is_ignored(Path::new("/private/tmp/nocruft-alias-test/file"), Some("malware")));
        assert!(m.is_ignored(Path::new("/PRIVATE/TMP/NOCRUFT-ALIAS-TEST/FILE"), Some("malware")));
        db.remove_ignore(Path::new("/TMP/NOCRUFT-ALIAS-TEST")).unwrap();
        assert!(db.list_ignores().unwrap().is_empty());
    }

    #[test]
    fn collect_app_entry_files_rejects_dotdot_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret");
        std::fs::write(&secret, b"keep").unwrap();
        let lib = dir.path().join("Library/Caches");
        std::fs::create_dir_all(&lib).unwrap();
        let kb = KbCatalog::global();
        let entry = KbAppEntry {
            name: "Evil".into(),
            bundle_id: "com.evil.app".into(),
            app_type: 0,
            files: vec![
                KbAppFile {
                    value: "../../secret".into(),
                    file_type: 0,
                    group_type: 15,
                    is_regex: false,
                },
                KbAppFile {
                    value: "sub/item".into(),
                    file_type: 0,
                    group_type: 15,
                    is_regex: false,
                },
            ],
        };
        let mut out = Vec::new();
        kb.collect_app_entry_files(&entry, dir.path(), dir.path(), false, &mut out);
        assert!(out.is_empty(), "traversal path leaked: {out:?}");
    }

    #[test]
    fn contains_ignored_virtual_tilde_and_lookahead_alternation() {
        let matcher = IgnoreMatcher::new(vec![IgnoreRule {
            id: 1,
            path: PathBuf::from("/Users/alice/Downloads/old/keep"),
            scope: "all".into(),
            rule_type: "path".into(),
            created_at: 0,
        }]);
        assert!(matcher.contains_ignored(Path::new("/Users/alice/Downloads/old"), Some("folders")));
        assert!(!matcher.contains_ignored(Path::new("/Users/alice/Downloads/other"), Some("folders")));

        let vt = virtual_tilde_path(
            Path::new("/tmp/kb_home/Library/Caches/foo"),
            Path::new("/private/tmp/kb_home"),
            Path::new("/Library"),
        );
        assert_eq!(vt, "~/Library/Caches/foo");

        let compiled = KbMatcher::compile("^/System/Library/(?!Caches|Logs)", true).unwrap();
        assert!(!compiled.is_match("/System/Library/Caches/foo"));
        assert!(compiled.is_match("/System/Library/Extensions/catalogs"));
    }
}
