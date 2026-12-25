//! YARA execution for the shipped `MalwareRuleYara` tables.
//!
//! The database stores one complete YARA source per rule, grouped by category
//! (`macho`, `macho_dylib`, `shell`, `python`, `perl`, `apple_script`, `plist`,
//! `assets`). Categories also carry dependency sources (`import "macho"` and
//! private helper rules), so each category is compiled as its own YARA-X
//! namespace and scanned independently.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};

use crate::protection::YaraRule;

const YARA_DISK_CACHE_VERSION: u32 = 1;
const MAX_YARA_CACHE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct YaraDiskCache {
    version: u32,
    categories: Vec<(String, Vec<u8>)>,
    rule_to_malware: HashMap<String, HashMap<String, String>>,
    compiled_rules: usize,
    skipped_rules: usize,
}

pub(crate) fn cache_dir() -> PathBuf {
    crate::core::home_dir().join(".config/nocruft/cache")
}

/// Reads a user-owned, non-symlink, non-group/world-writable cache file up to `max_bytes`.
pub(crate) fn read_cache_file_safe(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    if crate::fs_guard::ensure_no_symlink_chain(path).is_err() {
        return None;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes {
        return None;
    }
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid || (meta.mode() & 0o022) != 0 {
        return None;
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    std::io::BufReader::new(file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    Some(buf)
}

/// Atomically writes a file using a unique temp filename (safe across threads),
/// symlink checks, `fsync`, and explicit directory/file modes.
pub(crate) fn write_file_atomic_mode(
    path: &Path,
    bytes: &[u8],
    dir_mode: u32,
    file_mode: u32,
) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent"))?;
    crate::fs_guard::ensure_no_symlink_chain(parent)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string()))?;
    if !parent.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(dir_mode)
            .create(parent)?;
    }
    crate::fs_guard::ensure_no_symlink_chain(path)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string()))?;
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".{}.tmp.{}.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("tmp"),
        std::process::id(),
        seq
    ));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(file_mode)
        .open(&tmp)?;
    let write_res = f.write_all(bytes).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Keeps only the `keep` newest cache files matching `prefix` and `suffix`.
pub(crate) fn prune_cache_prefix(dir: &Path, prefix: &str, suffix: &str, keep: usize) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<(std::time::SystemTime, PathBuf)> = rd
        .flatten()
        .filter_map(|ent| {
            let p = ent.path();
            let name = p.file_name()?.to_str()?;
            if !name.starts_with(prefix) || !name.ends_with(suffix) {
                return None;
            }
            let meta = ent.metadata().ok()?;
            if !meta.file_type().is_file() {
                return None;
            }
            Some((meta.modified().unwrap_or(std::time::UNIX_EPOCH), p))
        })
        .collect();
    if items.len() <= keep {
        return;
    }
    items.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (_, old_path) in items.into_iter().skip(keep) {
        let _ = std::fs::remove_file(old_path);
    }
}

/// Atomically writes a cache file (`0o600`) inside a user-only directory (`0o700`),
/// pruning older entries sharing the same prefix/suffix.
pub(crate) fn write_cache_file_atomic(path: &Path, bytes: &[u8]) {
    if write_file_atomic_mode(path, bytes, 0o700, 0o600).is_ok()
        && let Some(parent) = path.parent()
        && let Some(name) = path.file_name().and_then(|s| s.to_str())
    {
        if name.starts_with("yara-") && name.ends_with(".yarc") {
            prune_cache_prefix(parent, "yara-", ".yarc", 3);
        } else if name.starts_with("bundled-") && name.ends_with(".bin") {
            prune_cache_prefix(parent, "bundled-", ".bin", 2);
        } else if name.starts_with("pack-") && name.ends_with(".bin") {
            prune_cache_prefix(parent, "pack-", ".bin", 2);
        }
    }
}

pub struct YaraEngine {
    by_category: HashMap<String, yara_x::Rules>,
    rule_to_malware: HashMap<String, HashMap<String, String>>,
    pub compiled_rules: usize,
    pub skipped_rules: usize,
}

impl YaraEngine {
    /// Compiles all rules. Returns `None` when there is nothing to compile.
    /// Individual unsupported rules are skipped and counted.
    pub fn compile(rules: &[YaraRule], dependencies: &BTreeMap<String, String>) -> Option<Self> {
        if rules.is_empty() {
            return None;
        }

        let mut grouped: HashMap<&str, Vec<&YaraRule>> = HashMap::new();
        for rule in rules {
            grouped
                .entry(rule.category.as_str())
                .or_default()
                .push(rule);
        }

        let mut by_category = HashMap::new();
        let mut rule_to_malware: HashMap<String, HashMap<String, String>> = HashMap::new();
        let mut compiled = 0usize;
        let mut skipped = 0usize;

        for (category, category_rules) in grouped {
            let mut compiler = yara_x::Compiler::new();
            let _ = compiler.define_global("file_path", "");
            let _ = compiler.define_global("file_extension", "");
            compiler.new_namespace(category);

            if let Some(dependency) = dependencies
                .get(category)
                .filter(|source| !source.trim().is_empty())
                && let Err(err) = compiler.add_source(dependency.as_str())
            {
                eprintln!("YARA dependency {category}: {err}");
            }

            for rule in category_rules {
                let Some(name) = rule_name(&rule.source) else {
                    skipped += 1;
                    continue;
                };
                let source = patch_legacy_regexes(&rule.source);
                match compiler.add_source(source.as_ref()) {
                    Ok(_) => {
                        compiled += 1;
                        rule_to_malware
                            .entry(category.to_string())
                            .or_default()
                            .insert(name, rule.malware_id.clone());
                    }
                    Err(err) => {
                        skipped += 1;
                        eprintln!("YARA rule {} ({}): {err}", rule.rule_id, rule.category);
                    }
                }
            }

            let built = compiler.build();
            by_category.insert(category.to_string(), built);
        }

        Some(Self {
            by_category,
            rule_to_malware,
            compiled_rules: compiled,
            skipped_rules: skipped,
        })
    }

    /// Serializes compiled YARA-X namespaces to a `postcard` disk cache entry.
    fn to_disk_cache(&self) -> Option<Vec<u8>> {
        let mut categories = Vec::with_capacity(self.by_category.len());
        for (cat, rules) in &self.by_category {
            let bytes = rules.serialize().ok()?;
            categories.push((cat.clone(), bytes));
        }
        let payload = YaraDiskCache {
            version: YARA_DISK_CACHE_VERSION,
            categories,
            rule_to_malware: self.rule_to_malware.clone(),
            compiled_rules: self.compiled_rules,
            skipped_rules: self.skipped_rules,
        };
        postcard::to_allocvec(&payload).ok()
    }

    /// Restores compiled YARA-X namespaces from a previously written local cache entry.
    fn from_disk_cache(bytes: &[u8]) -> Option<Self> {
        let payload: YaraDiskCache = postcard::from_bytes(bytes).ok()?;
        if payload.version != YARA_DISK_CACHE_VERSION {
            return None;
        }
        let mut by_category = HashMap::with_capacity(payload.categories.len());
        for (cat, rule_bytes) in payload.categories {
            let rules = yara_x::Rules::deserialize(&rule_bytes).ok()?;
            by_category.insert(cat, rules);
        }
        Some(Self {
            by_category,
            rule_to_malware: payload.rule_to_malware,
            compiled_rules: payload.compiled_rules,
            skipped_rules: payload.skipped_rules,
        })
    }

    /// Scans one file in a YARA category without following symlinks or blocking on FIFOs.
    /// `logical_path` feeds the `file_path` global used by path rules; `content_path` is
    /// the file actually read (they differ for archive members extracted to a temp dir).
    #[cfg(test)]
    pub fn scan(
        &self,
        category: &str,
        content_path: &Path,
        logical_path: &Path,
        file_extension: &str,
    ) -> Vec<String> {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        const MAX_TEST_FILE_BYTES: u64 = 64 * 1024 * 1024;
        if !self.by_category.contains_key(category) {
            return Vec::new();
        }
        let Ok(file) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(content_path)
        else {
            return Vec::new();
        };
        let Ok(meta) = file.metadata() else {
            return Vec::new();
        };
        if !meta.file_type().is_file() || meta.len() > MAX_TEST_FILE_BYTES {
            return Vec::new();
        }
        let mut bytes = Vec::new();
        if std::io::BufReader::new(file)
            .take(MAX_TEST_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .is_err()
            || bytes.len() as u64 > MAX_TEST_FILE_BYTES
        {
            return Vec::new();
        }
        self.scan_bytes(category, &bytes, logical_path, file_extension)
    }

    /// Scans pre-read regular-file bytes in a YARA category.
    pub fn scan_bytes(
        &self,
        category: &str,
        bytes: &[u8],
        logical_path: &Path,
        file_extension: &str,
    ) -> Vec<String> {
        let Some(rules) = self.by_category.get(category) else {
            return Vec::new();
        };
        let mut scanner = yara_x::Scanner::new(rules);
        scanner.set_timeout(std::time::Duration::from_secs(10));
        let logical = logical_path.to_string_lossy();
        let _ = scanner.set_global("file_path", logical.as_ref());
        let _ = scanner.set_global("file_extension", file_extension);

        let results = match scanner.scan(bytes) {
            Ok(r) => r,
            Err(yara_x::errors::ScanError::Timeout) => {
                eprintln!("yara scan timed out on {}", logical_path.display());
                return Vec::new();
            }
            Err(_) => return Vec::new(),
        };

        let mut malware_ids = Vec::new();
        let category_map = self.rule_to_malware.get(category);
        for matched in results.matching_rules() {
            if let Some(malware_id) = category_map.and_then(|m| m.get(matched.identifier()))
                && !malware_ids.iter().any(|id| id == malware_id)
            {
                malware_ids.push(malware_id.clone());
            }
        }
        malware_ids
    }
}

/// Compiles a ruleset, reusing both the in-process memory cache and a
/// `blake3`-keyed `.yarc` disk cache under `~/.config/nocruft/cache/`.
pub fn compile_cached(
    source_version: Option<&str>,
    extended: bool,
    rules: &[YaraRule],
    dependencies: &BTreeMap<String, String>,
) -> Option<Arc<YaraEngine>> {
    let dir = (!cfg!(test)).then(cache_dir);
    compile_cached_with_dir(dir.as_deref(), source_version, extended, rules, dependencies)
}

/// Same as `compile_cached`, with an explicit optional disk-cache directory.
pub fn compile_cached_with_dir(
    disk_cache_dir: Option<&Path>,
    source_version: Option<&str>,
    extended: bool,
    rules: &[YaraRule],
    dependencies: &BTreeMap<String, String>,
) -> Option<Arc<YaraEngine>> {
    if rules.is_empty() {
        return None;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"nocruft.yarc.v1\0");
    let mut active_count = 0usize;
    for r in rules.iter().filter(|r| extended || !r.extended) {
        active_count += 1;
        for field in [&r.rule_id, &r.malware_id, &r.category, &r.source] {
            hasher.update((field.len() as u64).to_le_bytes().as_slice());
            hasher.update(field.as_bytes());
        }
        hasher.update(&[u8::from(r.extended)]);
    }
    if active_count == 0 {
        return None;
    }
    for (k, v) in dependencies {
        hasher.update((k.len() as u64).to_le_bytes().as_slice());
        hasher.update(k.as_bytes());
        hasher.update((v.len() as u64).to_le_bytes().as_slice());
        hasher.update(v.as_bytes());
    }
    let content_hash = hasher.finalize().to_hex();
    let key = match source_version {
        Some(version) => format!("{version}:{extended}:{active_count}:{content_hash}"),
        None => format!("custom:{extended}:{active_count}:{content_hash}"),
    };

    static CACHE: OnceLock<Mutex<HashMap<String, Arc<YaraEngine>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(engine) = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .cloned()
    {
        return Some(engine);
    }

    let yarc_path = disk_cache_dir.map(|d| d.join(format!("yara-{content_hash}.yarc")));
    let engine = if let Some(ref p) = yarc_path
        && let Some(raw) = read_cache_file_safe(p, MAX_YARA_CACHE_BYTES)
        && let Some(restored) = YaraEngine::from_disk_cache(&raw)
    {
        Arc::new(restored)
    } else {
        let active_rules: Vec<YaraRule> = rules
            .iter()
            .filter(|r| extended || !r.extended)
            .cloned()
            .collect();
        let compiled = Arc::new(YaraEngine::compile(&active_rules, dependencies)?);
        if let Some(ref p) = yarc_path
            && let Some(encoded) = compiled.to_disk_cache()
        {
            write_cache_file_atomic(p, &encoded);
        }
        compiled
    };

    {
        let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
        const MAX_CACHED_ENGINES: usize = 4;
        if cache.len() >= MAX_CACHED_ENGINES
            && !cache.contains_key(&key)
            && let Some(evict) = cache.keys().next().cloned()
        {
            cache.remove(&evict);
        }
        cache.insert(key, engine.clone());
    }
    Some(engine)
}

fn rule_name(source: &str) -> Option<String> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE
        .get_or_init(|| regex::Regex::new(r"(?m)^\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap());
    re.captures(source)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_string())
}

/// Three legacy rules in the 5.5.8 database use `{` where the newer YARA
/// parser requires `\{`. The shipped libyara accepts them; YARA-X does not.
fn patch_legacy_regexes(source: &str) -> Cow<'_, str> {
    if !source.contains("${TMPDIR}")
        && !source.contains("{'s'")
        && !source.contains("\\${[a-zA-Z]{1,10}}")
    {
        return Cow::Borrowed(source);
    }
    Cow::Owned(
        source
            .replace("\\${TMPDIR}", "\\$\\{TMPDIR\\}")
            .replace("{'s'", "\\{'s'")
            .replace("\\${[a-zA-Z]{1,10}}", "\\$\\{[a-zA-Z]{1,10}\\}")
            .replace("}\\${", "}\\$\\{"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_synthetic_rule_and_matches_logical_path() {
        let rule = YaraRule {
            rule_id: "test".into(),
            malware_id: "42".into(),
            category: "macho".into(),
            source: r#"rule TestRule {
                condition:
                    file_path matches /\/Library\/Application Support\/[A-Z]{20}\/[A-Z]{20}$/
            }"#
            .into(),
            extended: false,
        };
        let engine = YaraEngine::compile(&[rule], &BTreeMap::new()).expect("engine");
        assert_eq!(engine.compiled_rules, 1);

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sample");
        std::fs::write(&file, b"sample").unwrap();
        let logical = Path::new(
            "/Users/example/Library/Application Support/ABCDEFGHIJKLMNOPQRST/ABCDEFGHIJKLMNOPQRST",
        );
        assert_eq!(
            engine.scan("macho", &file, logical, ""),
            vec!["42".to_string()]
        );
        assert!(engine.scan("plist", &file, logical, "").is_empty());
    }

    #[test]
    fn bundled_adload_rule_matches_logical_path() {
        let ruleset = crate::malware_db::bundled_ruleset();
        let engine =
            YaraEngine::compile(&ruleset.yara_rules, &ruleset.yara_dependencies).expect("engine");
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ls");
        std::fs::copy("/bin/ls", &file).unwrap();
        let logical = Path::new(
            "/Users/example/Library/Application Support/ABCDEFGHIJKLMNOPQRST/ABCDEFGHIJKLMNOPQRST",
        );
        let ids = engine.scan("macho", &file, logical, "");
        assert!(ids.iter().any(|id| id == "122"), "ids={ids:?}");
    }

    #[test]
    fn compile_cached_reuses_custom_rules_and_invalidates_on_change() {
        let rule = |source: &str| YaraRule {
            rule_id: "t".into(),
            malware_id: "1".into(),
            category: "macho".into(),
            source: source.into(),
            extended: false,
        };
        let deps = BTreeMap::new();
        let a = compile_cached(None, false, &[rule("rule A { condition: false }")], &deps).unwrap();
        let b = compile_cached(None, false, &[rule("rule A { condition: false }")], &deps).unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        let c = compile_cached(None, false, &[rule("rule B { condition: false }")], &deps).unwrap();
        assert!(!Arc::ptr_eq(&a, &c));

        let v1 = compile_cached(
            Some("same-version"),
            false,
            &[rule("rule A { condition: false }")],
            &deps,
        )
        .unwrap();
        let v2 = compile_cached(
            Some("same-version"),
            false,
            &[rule("rule B { condition: false }")],
            &deps,
        )
        .unwrap();
        assert!(!Arc::ptr_eq(&v1, &v2));
    }

    #[test]
    fn same_rule_name_in_different_categories_keeps_distinct_malware_ids() {
        let rule = |category: &str, malware_id: &str| YaraRule {
            rule_id: format!("{category}-{malware_id}"),
            malware_id: malware_id.into(),
            category: category.into(),
            source: "rule SharedName { condition: true }".into(),
            extended: false,
        };
        let engine =
            YaraEngine::compile(&[rule("cat_a", "1"), rule("cat_b", "2")], &BTreeMap::new())
                .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sample");
        std::fs::write(&file, b"sample").unwrap();
        assert_eq!(
            engine.scan("cat_a", &file, &file, ""),
            vec!["1".to_string()]
        );
        assert_eq!(
            engine.scan("cat_b", &file, &file, ""),
            vec!["2".to_string()]
        );
    }

    #[test]
    fn disk_cache_roundtrips_yarc_and_recovers_from_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let deps = BTreeMap::new();
        let rules = vec![YaraRule {
            rule_id: "disk-1".into(),
            malware_id: "Test.Malware".into(),
            category: "macho".into(),
            source: r#"rule DiskHit { strings: $a = "nocruft_yarc_marker" condition: $a }"#.into(),
            extended: false,
        }];
        let first =
            compile_cached_with_dir(Some(dir.path()), Some("dc1"), false, &rules, &deps).unwrap();
        let hits: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .collect();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].extension().is_some_and(|e| e == "yarc"));

        // Distinct source_version bypasses the in-memory key while hitting the same .yarc file.
        let second =
            compile_cached_with_dir(Some(dir.path()), Some("dc2"), false, &rules, &deps).unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(
            second.scan_bytes("macho", b"nocruft_yarc_marker", Path::new("t"), ""),
            vec!["Test.Malware"]
        );

        // Corrupt the .yarc file and verify recovery recompiles cleanly.
        std::fs::write(&hits[0], b"corrupted").unwrap();
        let third =
            compile_cached_with_dir(Some(dir.path()), Some("dc3"), false, &rules, &deps).unwrap();
        assert_eq!(third.compiled_rules, 1);

        // Verify prune_cache_prefix keeps only the newest entries.
        for i in 0..5 {
            let p = dir.path().join(format!("yara-old{i}.yarc"));
            std::fs::write(&p, b"x").unwrap();
        }
        prune_cache_prefix(dir.path(), "yara-", ".yarc", 3);
        let remaining = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with("yara-") && n.ends_with(".yarc"))
            })
            .count();
        assert_eq!(remaining, 3);
    }
}
