//! Universal, author-free, composable rule pack format (`nocruft.rules` v1.0).
//!
//! Supports:
//! - Deterministic multi-pack merging ordered by `(priority ASC, load_order ASC)`
//! - Canonical rule keys `<pack.id>:<rule.id>` (higher precedence replaces)
//! - Non-destructive customization via `replaces`, `disables`, `overrides`, and
//!   `allowlist.remove_*`
//! - Recursive local `includes` with cycle detection, depth limit, symlink and
//!   path-traversal guards, and optional SHA-256 pinning (mandatory for unsigned
//!   local includes referenced by a signed pack)
//! - External `.yar`/`.yara` references via `match.source_file` or `includes`
//! - Optional `cleanup` (KB) rules alongside malware/YARA/behavior rules
//! - Platform filtering (`os`, `arch`) and canonical ECDSA P-256 signing/verification

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Component, Path, PathBuf};

use base64::Engine;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::kb::{KbAppEntry, KbGroupType, KbRuleDocument, KbScanItem};
use crate::protection::{
    BehaviorRule, MalwareInfo, MalwareRule, MalwareRuleset, ScanExclusionPath, ScanTargetPath,
    SectionHashRule, YaraRule,
};

pub const PACK_FORMAT: &str = "nocruft.rules";
pub const PACK_SCHEMA_VERSION: &str = "1.0.0";
pub const CANONICALIZATION_V1: &str = "json-keys-sorted-v1";
const MAX_INCLUDE_DEPTH: usize = 8;
const MAX_PACK_BYTES: u64 = 64 * 1024 * 1024;
const MAX_YARA_FILE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulePack {
    #[serde(rename = "$schema", default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    pub format: String,
    pub schema_version: String,
    pub pack: PackMeta,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub includes: Vec<IncludeEntry>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub families: BTreeMap<String, FamilyMeta>,
    #[serde(default)]
    pub allowlist: AllowlistBlock,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub yara_dependencies: BTreeMap<String, YaraDependencySpec>,
    #[serde(default)]
    pub scan: ScanBlock,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup: Option<CleanupBlock>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disables: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overrides: Vec<RuleOverride>,
    #[serde(default)]
    pub rules: Vec<PackRule>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<PackSignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackMeta {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default = "default_priority")]
    pub priority: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extends: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<PlatformSpec>,
}

fn default_priority() -> i32 {
    100
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlatformSpec {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub os: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arch: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_engine_version: Option<String>,
}

impl PlatformSpec {
    pub fn matches_current_host(&self) -> bool {
        self.matches_target(std::env::consts::OS, std::env::consts::ARCH)
    }

    pub fn matches_target(&self, os: &str, arch: &str) -> bool {
        let os_ok = self.os.is_empty()
            || self
                .os
                .iter()
                .any(|o| o == "*" || o.eq_ignore_ascii_case(os));
        let arch_ok = self.arch.is_empty()
            || self
                .arch
                .iter()
                .any(|a| a == "*" || a.eq_ignore_ascii_case(arch));
        os_ok && arch_ok
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncludeEntry {
    pub path: String,
    #[serde(default = "default_include_format")]
    pub format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_override: Option<RuleTier>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_include_format() -> String {
    PACK_FORMAT.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FamilyMeta {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AllowlistBlock {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub team_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_team_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_hashes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum YaraDependencySpec {
    Plain(String),
    Structured {
        #[serde(default = "default_dep_mode")]
        mode: String,
        source: String,
    },
}

fn default_dep_mode() -> String {
    "append".to_string()
}

impl YaraDependencySpec {
    fn as_mode_and_source(&self) -> (&str, &str) {
        match self {
            Self::Plain(src) => ("append", src.as_str()),
            Self::Structured { mode, source } => (mode.as_str(), source.as_str()),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanBlock {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<ScanTargetEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclusions: Vec<ScanExclusionEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanTargetEntry {
    pub id: String,
    pub path_pattern: String,
    #[serde(default = "default_risk_score")]
    pub risk_score: i64,
    #[serde(default)]
    pub scan_depth_limit: Option<i64>,
    #[serde(default)]
    pub enumeration_strategy: Option<i64>,
    #[serde(default)]
    pub is_root_required: bool,
    #[serde(default)]
    pub detection_method: Option<i64>,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<PlatformSpec>,
}

fn default_risk_score() -> i64 {
    50
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanExclusionEntry {
    pub target_id: String,
    pub pattern: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<PlatformSpec>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CleanupBlock {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_types: Vec<KbGroupType>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scan_items: Vec<KbScanItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apps: Vec<KbAppEntry>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTier {
    #[default]
    Base,
    Extended,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleOverride {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<RuleTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_tags: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackRule {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replaces: Vec<String>,
    #[serde(default)]
    pub tier: RuleTier,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_by: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<PlatformSpec>,
    #[serde(rename = "match")]
    pub matcher: RuleMatcher,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleMatcher {
    Hash {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha1: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        md5: Option<String>,
    },
    SectionHash {
        segment: String,
        section: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size: Option<u64>,
        hash: String,
    },
    PathPattern {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name_regex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        contents_regex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        regex_syntax: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        case_sensitive: Option<bool>,
    },
    LaunchAgent {
        name_regex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        contents_regex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        regex_syntax: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        case_sensitive: Option<bool>,
    },
    BytePattern {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file_extension: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file_type: Option<String>,
        pattern: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encoding: Option<String>,
    },
    ChromeExtension {
        extension_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        contents_regex: Option<String>,
    },
    SafariExtension {
        name_regex: String,
    },
    TeamId {
        team_id: String,
    },
    ConfigurationProfile {
        name_regex: String,
    },
    SafariHomepage {
        url_regex: String,
    },
    CrontabPattern {
        command_regex: String,
    },
    Yara {
        category: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_file: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_name: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        dependencies: Vec<String>,
    },
    Behavior {
        action: String,
        spec: serde_json::Value,
    },
    #[serde(other)]
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackSignature {
    pub alg: String,
    #[serde(default = "default_canonicalization")]
    pub canonicalization: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_at: Option<String>,
    pub value: String,
}

fn default_canonicalization() -> String {
    CANONICALIZATION_V1.to_string()
}

/// Result of compiling and merging a pack (and its resolved includes).
#[derive(Debug, Clone)]
pub struct CompiledPack {
    pub ruleset: MalwareRuleset,
    pub cleanup: Option<KbRuleDocument>,
    pub allowlist_paths: BTreeSet<String>,
    pub allowlist_hashes: BTreeSet<String>,
    pub pack_ids: Vec<String>,
    pub disabled_patterns: Vec<String>,
    pub remove_team_ids: BTreeSet<String>,
    pub active_rules: usize,
    pub disabled_rules: usize,
    pub platform_skipped: usize,
    pub warnings: Vec<String>,
}

#[derive(Deserialize)]
struct PackFormatHeader {
    #[serde(default)]
    format: String,
}

/// Fast header check whether JSON text declares `"format": "nocruft.rules"`
/// without allocating a full `serde_json::Value` DOM tree.
pub fn is_rule_pack_json(text: &str) -> bool {
    serde_json::from_str::<PackFormatHeader>(text)
        .is_ok_and(|hdr| hdr.format == PACK_FORMAT)
}

fn is_valid_namespace(id: &str) -> bool {
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

fn is_valid_rule_id(id: &str) -> bool {
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-'))
}

fn is_hex_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validates structural invariants beyond serde deserialization.
pub fn validate_pack(pack: &RulePack) -> Result<(), String> {
    if pack.format != PACK_FORMAT {
        return Err(format!(
            "unsupported pack format '{}', expected '{PACK_FORMAT}'",
            pack.format
        ));
    }
    let major = pack.schema_version.split('.').next().unwrap_or("");
    if major != "1" {
        return Err(format!(
            "unsupported schema_version '{}', expected major version 1.x.y",
            pack.schema_version
        ));
    }
    if !is_valid_namespace(&pack.pack.id) {
        return Err(format!(
            "invalid pack.id '{}' (expected ^[a-z0-9][a-z0-9._-]*$)",
            pack.pack.id
        ));
    }
    if pack.pack.version.trim().is_empty() {
        return Err("pack.version must not be empty".into());
    }
    for h in pack
        .allowlist
        .hashes
        .iter()
        .chain(pack.allowlist.remove_hashes.iter())
    {
        if !matches!(h.len(), 32 | 40 | 64) || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid allowlist hash '{h}'"));
        }
    }
    for inc in &pack.includes {
        if inc.path.trim().is_empty() {
            return Err("includes[].path must not be empty".into());
        }
        if let Some(ns) = &inc.namespace
            && !is_valid_namespace(ns)
        {
            return Err(format!("invalid includes[].namespace '{ns}'"));
        }
        if let Some(pin) = &inc.sha256
            && !is_hex_len(pin, 64)
        {
            return Err(format!("invalid includes[].sha256 pin '{pin}'"));
        }
        if !matches!(
            inc.format.as_str(),
            PACK_FORMAT | "yara" | "custom_yara" | "legacy.malware_ruleset" | "kb.json"
        ) {
            return Err(format!("unsupported include format '{}'", inc.format));
        }
    }
    let mut seen_ids = HashSet::new();
    for rule in &pack.rules {
        if !is_valid_rule_id(&rule.id) {
            return Err(format!(
                "invalid rule id '{}' (no colons; expected ^[A-Za-z0-9][A-Za-z0-9._/-]*$)",
                rule.id
            ));
        }
        if !seen_ids.insert(rule.id.as_str()) {
            return Err(format!(
                "duplicate rule id '{}' inside pack '{}'",
                rule.id, pack.pack.id
            ));
        }
        match &rule.matcher {
            RuleMatcher::Hash {
                sha256, sha1, md5, ..
            } => {
                if sha256.is_none() && sha1.is_none() && md5.is_none() {
                    return Err(format!(
                        "rule '{}' hash matcher requires at least one of sha256, sha1, or md5",
                        rule.id
                    ));
                }
                if let Some(h) = sha256
                    && !is_hex_len(h, 64)
                {
                    return Err(format!("rule '{}' invalid sha256 '{h}'", rule.id));
                }
                if let Some(h) = sha1
                    && !is_hex_len(h, 40)
                {
                    return Err(format!("rule '{}' invalid sha1 '{h}'", rule.id));
                }
                if let Some(h) = md5
                    && !is_hex_len(h, 32)
                {
                    return Err(format!("rule '{}' invalid md5 '{h}'", rule.id));
                }
            }
            RuleMatcher::SectionHash {
                segment,
                section,
                hash,
                ..
            } => {
                if segment.is_empty() || section.is_empty() || !is_hex_len(hash, 64) {
                    return Err(format!(
                        "rule '{}' section_hash requires non-empty segment, section, and 64-hex hash",
                        rule.id
                    ));
                }
            }
            RuleMatcher::PathPattern {
                path,
                name_regex,
                contents_regex,
                ..
            } => {
                let non_empty = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.is_empty());
                if !non_empty(path) && !non_empty(name_regex) && !non_empty(contents_regex) {
                    return Err(format!(
                        "rule '{}' path_pattern requires at least one of path, name_regex, or contents_regex",
                        rule.id
                    ));
                }
            }
            RuleMatcher::Yara {
                category,
                source,
                source_file,
                ..
            } => {
                if category.trim().is_empty() {
                    return Err(format!("rule '{}' yara category must not be empty", rule.id));
                }
                match (
                    source.as_deref().filter(|s| !s.is_empty()),
                    source_file.as_deref().filter(|s| !s.is_empty()),
                ) {
                    (Some(_), None) | (None, Some(_)) => {}
                    _ => {
                        return Err(format!(
                            "rule '{}' yara matcher requires exactly one of source or source_file",
                            rule.id
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Canonical SHA-256 digest of a `RulePack` with `signature` cleared and all
/// nested JSON object keys sorted.
pub fn pack_signing_digest(pack: &RulePack) -> Result<[u8; 32], String> {
    let mut unsigned = pack.clone();
    unsigned.signature = None;
    let mut val = serde_json::to_value(&unsigned).map_err(|e| e.to_string())?;
    crate::rule_sign::canonicalize_json_value(&mut val);
    let json = serde_json::to_vec(&val).map_err(|e| e.to_string())?;
    Ok(Sha256::digest(&json).into())
}

/// Signs a `RulePack` with an ECDSA P-256 signing key and returns `PackSignature`.
pub fn sign_pack(pack: &RulePack, signing_key: &SigningKey) -> Result<PackSignature, String> {
    let digest = pack_signing_digest(pack)?;
    let sig: Signature = signing_key
        .sign_prehash(&digest)
        .map_err(|e| format!("signing failed: {e}"))?;
    let payload_sha256: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let pub_der = signing_key
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .to_vec();
    let key_id: String = Sha256::digest(&pub_der)
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(PackSignature {
        alg: "ES256".into(),
        canonicalization: CANONICALIZATION_V1.into(),
        key_id: Some(key_id),
        payload_sha256: Some(payload_sha256),
        signed_at: None,
        value: base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
    })
}

/// Verifies `pack.signature` against `public_key_pem` (or active user/bundled key).
pub fn verify_pack(pack: &RulePack, public_key_pem: Option<&str>) -> Result<(), String> {
    let Some(sig) = pack.signature.as_ref() else {
        return Err("rule pack has no signature".into());
    };
    if sig.alg != "ES256" {
        return Err(format!(
            "unsupported signature algorithm '{}' (supported: ES256)",
            sig.alg
        ));
    }
    if sig.canonicalization != CANONICALIZATION_V1 {
        return Err(format!(
            "unsupported canonicalization '{}' (supported: {CANONICALIZATION_V1})",
            sig.canonicalization
        ));
    }
    let digest = pack_signing_digest(pack)?;
    if let Some(expected_hex) = sig.payload_sha256.as_deref() {
        let actual_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        if !expected_hex.eq_ignore_ascii_case(&actual_hex) {
            return Err("payload_sha256 mismatch".into());
        }
    }
    crate::rule_sign::verify_prehash_signature(&digest, &sig.value, public_key_pem)
}

fn resolve_safe_relative(base_dir: &Path, rel: &str) -> Result<PathBuf, String> {
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(format!("refusing absolute relative-include path '{rel}'"));
    }
    for comp in p.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("refusing path traversal in include '{rel}'"));
            }
        }
    }
    let joined = base_dir.join(p);
    crate::fs_guard::ensure_no_symlink_chain(&joined).map_err(|e| e.to_string())?;
    Ok(joined)
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn matches_glob(pattern: &str, candidate: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        candidate.starts_with(prefix)
    } else {
        candidate == pattern
    }
}

fn tags_pass(rule_tags: &[String], include_tags: &[String], exclude_tags: &[String]) -> bool {
    if !include_tags.is_empty() && !rule_tags.iter().any(|t| include_tags.contains(t)) {
        return false;
    }
    if exclude_tags.iter().any(|t| rule_tags.contains(t)) {
        return false;
    }
    true
}

struct LoadedPack {
    pack: RulePack,
    base_dir: Option<PathBuf>,
    priority: i32,
    load_order: usize,
    tier_override: Option<RuleTier>,
    include_tags: Vec<String>,
    exclude_tags: Vec<String>,
}

/// Parses and validates a single `RulePack` from JSON text (without resolving includes).
pub fn parse_pack_json(text: &str) -> Result<RulePack, String> {
    let pack: RulePack =
        serde_json::from_str(text).map_err(|e| format!("invalid rule pack JSON: {e}"))?;
    validate_pack(&pack)?;
    Ok(pack)
}

/// Loads a `RulePack` from JSON text (verifying signature unless `allow_unsigned`).
/// Rejects local file includes because no base directory is available.
pub fn load_pack_from_str(text: &str, allow_unsigned: bool) -> Result<CompiledPack, String> {
    let pack = parse_pack_json(text)?;
    if !allow_unsigned {
        verify_pack(&pack, None)?;
    }
    let mut warnings = Vec::new();
    for inc in &pack.includes {
        if inc.enabled {
            if inc.path.starts_with("https://") {
                warnings.push(format!("declarative HTTPS include not fetched: {}", inc.path));
            } else {
                return Err(format!(
                    "local include '{}' requires loading from a file path",
                    inc.path
                ));
            }
        }
    }
    compile_loaded_packs(
        vec![LoadedPack {
            priority: pack.pack.priority,
            pack,
            base_dir: None,
            load_order: 0,
            tier_override: None,
            include_tags: Vec::new(),
            exclude_tags: Vec::new(),
        }],
        warnings,
    )
}

/// Loads a `RulePack` from disk, recursively resolving local `includes` with
/// cycle detection, symlink/traversal checks, SHA-256 pins, and deterministic merge.
///
/// For self-contained packs (no local `includes` and no `source_file`), uses a
/// `blake3`-keyed `postcard` binary cache under `~/.config/nocruft/cache/`.
/// Signature verification always runs against the source pack before trusting
/// any cached entry.
pub fn load_pack_from_path(path: &Path, allow_unsigned: bool) -> Result<CompiledPack, String> {
    let dir = (!cfg!(test)).then(crate::yara_engine::cache_dir);
    load_pack_from_path_with_cache(path, allow_unsigned, dir.as_deref())
}

const PACK_CACHE_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct CachedBehaviorRule {
    unique_rule_id: String,
    rule_id: String,
    action: String,
    rule_json_str: String,
}

#[derive(Serialize, Deserialize)]
struct CachedCompiledPack {
    version: u32,
    ignored_team_ids: BTreeSet<String>,
    rules: Vec<MalwareRule>,
    extended_rules: Vec<MalwareRule>,
    yara_rules: Vec<YaraRule>,
    yara_dependencies: BTreeMap<String, String>,
    malware: BTreeMap<String, MalwareInfo>,
    source_version: Option<String>,
    update_date: Option<String>,
    section_hash_rules: Vec<SectionHashRule>,
    behavior_rules: Vec<CachedBehaviorRule>,
    scan_target_paths: Vec<ScanTargetPath>,
    scan_exclusion_paths: Vec<ScanExclusionPath>,
    cleanup: Option<KbRuleDocument>,
    allowlist_paths: BTreeSet<String>,
    allowlist_hashes: BTreeSet<String>,
    pack_ids: Vec<String>,
    #[serde(default)]
    disabled_patterns: Vec<String>,
    #[serde(default)]
    remove_team_ids: BTreeSet<String>,
    active_rules: usize,
    disabled_rules: usize,
    platform_skipped: usize,
    warnings: Vec<String>,
}

impl CachedCompiledPack {
    fn from_compiled(c: &CompiledPack) -> Option<Self> {
        let mut behavior_rules = Vec::with_capacity(c.ruleset.behavior_rules.len());
        for b in &c.ruleset.behavior_rules {
            behavior_rules.push(CachedBehaviorRule {
                unique_rule_id: b.unique_rule_id.clone(),
                rule_id: b.rule_id.clone(),
                action: b.action.clone(),
                rule_json_str: serde_json::to_string(&b.rule_json).ok()?,
            });
        }
        Some(Self {
            version: PACK_CACHE_VERSION,
            ignored_team_ids: c.ruleset.ignored_team_ids.clone(),
            rules: c.ruleset.rules.clone(),
            extended_rules: c.ruleset.extended_rules.clone(),
            yara_rules: c.ruleset.yara_rules.clone(),
            yara_dependencies: c.ruleset.yara_dependencies.clone(),
            malware: c.ruleset.malware.clone(),
            source_version: c.ruleset.source_version.clone(),
            update_date: c.ruleset.update_date.clone(),
            section_hash_rules: c.ruleset.section_hash_rules.clone(),
            behavior_rules,
            scan_target_paths: c.ruleset.scan_target_paths.clone(),
            scan_exclusion_paths: c.ruleset.scan_exclusion_paths.clone(),
            cleanup: c.cleanup.clone(),
            allowlist_paths: c.allowlist_paths.clone(),
            allowlist_hashes: c.allowlist_hashes.clone(),
            pack_ids: c.pack_ids.clone(),
            disabled_patterns: c.disabled_patterns.clone(),
            remove_team_ids: c.remove_team_ids.clone(),
            active_rules: c.active_rules,
            disabled_rules: c.disabled_rules,
            platform_skipped: c.platform_skipped,
            warnings: c.warnings.clone(),
        })
    }

    fn into_compiled(self) -> Option<CompiledPack> {
        if self.version != PACK_CACHE_VERSION {
            return None;
        }
        let mut behavior_rules = Vec::with_capacity(self.behavior_rules.len());
        for b in self.behavior_rules {
            let rule_json: serde_json::Value = serde_json::from_str(&b.rule_json_str).ok()?;
            behavior_rules.push(BehaviorRule {
                unique_rule_id: b.unique_rule_id,
                rule_id: b.rule_id,
                action: b.action,
                rule_json,
            });
        }
        Some(CompiledPack {
            ruleset: MalwareRuleset {
                ignored_team_ids: self.ignored_team_ids,
                rules: self.rules,
                extended_rules: self.extended_rules,
                yara_rules: self.yara_rules,
                yara_dependencies: self.yara_dependencies,
                malware: self.malware,
                source_version: self.source_version,
                update_date: self.update_date,
                section_hash_rules: self.section_hash_rules,
                behavior_rules,
                scan_target_paths: self.scan_target_paths,
                scan_exclusion_paths: self.scan_exclusion_paths,
                signature: None,
            },
            cleanup: self.cleanup,
            allowlist_paths: self.allowlist_paths,
            allowlist_hashes: self.allowlist_hashes,
            pack_ids: self.pack_ids,
            disabled_patterns: self.disabled_patterns,
            remove_team_ids: self.remove_team_ids,
            active_rules: self.active_rules,
            disabled_rules: self.disabled_rules,
            platform_skipped: self.platform_skipped,
            warnings: self.warnings,
        })
    }
}

/// Loads a gzipped bundled `nocruft.rules` pack with an optional `blake3`-keyed
/// `postcard` disk cache to skip decompression and JSON parsing on warm starts.
pub(crate) fn load_bundled_pack_gz(
    gz_bytes: &[u8],
    cache_dir: Option<&Path>,
) -> Result<CompiledPack, String> {
    use std::io::Read;
    let cache_path = cache_dir.map(|dir| {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"nocruft.bundled.bin.v1\0");
        hasher.update(std::env::consts::OS.as_bytes());
        hasher.update(b"\0");
        hasher.update(std::env::consts::ARCH.as_bytes());
        hasher.update(b"\0");
        hasher.update(gz_bytes);
        dir.join(format!("bundled-{}.bin", hasher.finalize().to_hex()))
    });
    if let Some(ref cp) = cache_path
        && let Some(raw) = crate::yara_engine::read_cache_file_safe(cp, MAX_PACK_BYTES)
        && let Ok(cached) = postcard::from_bytes::<CachedCompiledPack>(&raw)
        && let Some(compiled) = cached.into_compiled()
    {
        return Ok(compiled);
    }
    let mut decoder = flate2::read::GzDecoder::new(gz_bytes);
    let mut json = String::new();
    decoder
        .read_to_string(&mut json)
        .map_err(|e| format!("failed to decompress bundled pack: {e}"))?;
    let compiled = load_pack_from_str(&json, true)?;
    if let Some(ref cp) = cache_path
        && let Some(wrapped) = CachedCompiledPack::from_compiled(&compiled)
        && let Ok(encoded) = postcard::to_allocvec(&wrapped)
    {
        crate::yara_engine::write_cache_file_atomic(cp, &encoded);
    }
    Ok(compiled)
}

/// Loads a `RulePack` from disk with an explicit optional `postcard` disk cache dir.
///
/// Only self-contained packs (no `includes` and no external `source_file`) are
/// cached, avoiding expensive recursive re-parsing of composite include trees on
/// every warm CLI invocation.
pub fn load_pack_from_path_with_cache(
    path: &Path,
    allow_unsigned: bool,
    cache_dir: Option<&Path>,
) -> Result<CompiledPack, String> {
    let mut cache_path = None;
    if let Some(dir) = cache_dir
        && allow_unsigned
        && let Ok(bytes) = crate::fs_guard::read_file_bytes_bounded_nofollow(path, MAX_PACK_BYTES)
    {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"nocruft.pack.bin.v3\0");
        hasher.update(std::env::consts::OS.as_bytes());
        hasher.update(b"\0");
        hasher.update(std::env::consts::ARCH.as_bytes());
        hasher.update(&[u8::from(allow_unsigned)]);
        hasher.update(&bytes);
        let cp = dir.join(format!("pack-{}.bin", hasher.finalize().to_hex()));
        if let Some(raw_cache) = crate::yara_engine::read_cache_file_safe(&cp, MAX_PACK_BYTES)
            && let Ok(cached) = postcard::from_bytes::<CachedCompiledPack>(&raw_cache)
            && let Some(compiled) = cached.into_compiled()
        {
            return Ok(compiled);
        }
        cache_path = Some(cp);
    }

    let mut loaded = Vec::new();
    let mut warnings = Vec::new();
    let mut visiting = HashSet::new();
    let mut next_order = 0usize;
    load_pack_recursive(
        path,
        allow_unsigned,
        None,
        None,
        &[],
        &[],
        None,
        false,
        0,
        &mut visiting,
        &mut next_order,
        &mut loaded,
        &mut warnings,
    )?;
    let self_contained = loaded.len() == 1
        && loaded[0].pack.includes.is_empty()
        && !loaded[0].pack.rules.iter().any(|r| {
            matches!(
                &r.matcher,
                RuleMatcher::Yara {
                    source_file: Some(_),
                    ..
                }
            )
        });
    let compiled = compile_loaded_packs(loaded, warnings)?;
    if self_contained
        && let Some(ref cp) = cache_path
        && let Some(wrapped) = CachedCompiledPack::from_compiled(&compiled)
        && let Ok(encoded) = postcard::to_allocvec(&wrapped)
    {
        crate::yara_engine::write_cache_file_atomic(cp, &encoded);
    }
    Ok(compiled)
}

fn decode_pack_bytes(path: &Path, bytes: &[u8]) -> Result<String, String> {
    use std::io::Read;
    let is_gz = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("gz"));
    if is_gz {
        let dec = flate2::read::GzDecoder::new(bytes);
        let mut s = String::new();
        dec.take(MAX_PACK_BYTES + 1)
            .read_to_string(&mut s)
            .map_err(|e| format!("failed to decompress '{}': {e}", path.display()))?;
        if s.len() as u64 > MAX_PACK_BYTES {
            return Err(format!(
                "decompressed pack '{}' exceeds {MAX_PACK_BYTES} byte limit",
                path.display()
            ));
        }
        Ok(s)
    } else {
        String::from_utf8(bytes.to_vec())
            .map_err(|e| format!("invalid UTF-8 in '{}': {e}", path.display()))
    }
}

#[allow(clippy::too_many_arguments)]
fn load_pack_recursive(
    path: &Path,
    allow_unsigned: bool,
    priority_override: Option<i32>,
    tier_override: Option<RuleTier>,
    include_tags: &[String],
    exclude_tags: &[String],
    expected_sha256: Option<&str>,
    parent_signed: bool,
    depth: usize,
    visiting: &mut HashSet<PathBuf>,
    next_order: &mut usize,
    loaded: &mut Vec<LoadedPack>,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(format!(
            "include depth exceeded limit ({MAX_INCLUDE_DEPTH}) at '{}'",
            path.display()
        ));
    }
    let canon = std::fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !visiting.insert(canon.clone()) {
        return Err(format!("cyclic rule pack include detected at '{}'", path.display()));
    }
    let bytes = crate::fs_guard::read_file_bytes_bounded_nofollow(path, MAX_PACK_BYTES)
        .map_err(|e| e.to_string())?;
    if let Some(pin) = expected_sha256 {
        let actual = sha256_hex(&bytes);
        if !actual.eq_ignore_ascii_case(pin) {
            visiting.remove(&canon);
            return Err(format!(
                "sha256 mismatch for include '{}': expected {pin}, got {actual}",
                path.display()
            ));
        }
    }
    let text = decode_pack_bytes(path, &bytes)?;
    let pack = parse_pack_json(&text)?;
    let is_signed = if allow_unsigned {
        pack.signature.is_some()
    } else if parent_signed && expected_sha256.is_some() {
        // Parent's verified signature commits to this exact SHA-256 pin.
        true
    } else {
        verify_pack(&pack, None)?;
        true
    };
    let base_dir = path.parent().map(Path::to_path_buf);

    if !allow_unsigned {
        for r in &pack.rules {
            if matches!(
                &r.matcher,
                RuleMatcher::Yara {
                    source_file: Some(_),
                    ..
                }
            ) {
                visiting.remove(&canon);
                return Err(format!(
                    "signed pack '{}' rule '{}' uses unpinned source_file; use inline source or a sha256-pinned yara include",
                    pack.pack.id, r.id
                ));
            }
        }
    }

    for inc in &pack.includes {
        if !inc.enabled {
            continue;
        }
        if inc.path.starts_with("https://") {
            warnings.push(format!("declarative HTTPS include not fetched: {}", inc.path));
            continue;
        }
        if inc.path.starts_with("http://") {
            visiting.remove(&canon);
            return Err(format!("insecure HTTP include refused: {}", inc.path));
        }
        let Some(ref dir) = base_dir else {
            continue;
        };
        let child_path = resolve_safe_relative(dir, &inc.path)?;
        if !allow_unsigned && inc.sha256.is_none() && inc.format != PACK_FORMAT {
            visiting.remove(&canon);
            return Err(format!(
                "unsigned include '{}' in signed pack '{}' requires a sha256 pin",
                inc.path, pack.pack.id
            ));
        }
        match inc.format.as_str() {
            PACK_FORMAT => {
                load_pack_recursive(
                    &child_path,
                    allow_unsigned,
                    inc.priority,
                    inc.tier_override,
                    &inc.include_tags,
                    &inc.exclude_tags,
                    inc.sha256.as_deref(),
                    is_signed,
                    depth + 1,
                    visiting,
                    next_order,
                    loaded,
                    warnings,
                )?;
            }
            "yara" => {
                let raw =
                    crate::fs_guard::read_file_bytes_bounded_nofollow(&child_path, MAX_YARA_FILE_BYTES)
                        .map_err(|e| e.to_string())?;
                verify_optional_pin(&raw, inc.sha256.as_deref(), &child_path)?;
                let synth = synth_yara_pack(&pack.pack.id, pack.pack.priority, inc, raw)?;
                push_synth(synth, inc, *next_order, loaded);
                *next_order += 1;
            }
            other => {
                let raw =
                    crate::fs_guard::read_file_bytes_bounded_nofollow(&child_path, MAX_PACK_BYTES)
                        .map_err(|e| e.to_string())?;
                verify_optional_pin(&raw, inc.sha256.as_deref(), &child_path)?;
                let text = String::from_utf8(raw).map_err(|e| e.to_string())?;
                let synth = match other {
                    "custom_yara" => synth_custom_yara_pack(&pack.pack.id, pack.pack.priority, inc, &text)?,
                    "kb.json" => synth_kb_pack(&pack.pack.id, pack.pack.priority, inc, &text)?,
                    "legacy.malware_ruleset" => synth_legacy_ruleset_pack(
                        &pack.pack.id,
                        pack.pack.priority,
                        inc,
                        &text,
                        allow_unsigned,
                        warnings,
                    )?,
                    _ => continue,
                };
                push_synth(synth, inc, *next_order, loaded);
                *next_order += 1;
            }
        }
    }

    visiting.remove(&canon);
    loaded.push(LoadedPack {
        priority: priority_override.unwrap_or(pack.pack.priority),
        pack,
        base_dir,
        load_order: *next_order,
        tier_override,
        include_tags: include_tags.to_vec(),
        exclude_tags: exclude_tags.to_vec(),
    });
    *next_order += 1;
    Ok(())
}

fn verify_optional_pin(raw: &[u8], expected: Option<&str>, path: &Path) -> Result<(), String> {
    if let Some(pin) = expected {
        let actual = sha256_hex(raw);
        if !actual.eq_ignore_ascii_case(pin) {
            return Err(format!("sha256 mismatch for include '{}'", path.display()));
        }
    }
    Ok(())
}

fn push_synth(
    synth: RulePack,
    inc: &IncludeEntry,
    load_order: usize,
    loaded: &mut Vec<LoadedPack>,
) {
    loaded.push(LoadedPack {
        priority: synth.pack.priority,
        pack: synth,
        base_dir: None,
        load_order,
        tier_override: inc.tier_override,
        include_tags: inc.include_tags.clone(),
        exclude_tags: inc.exclude_tags.clone(),
    });
}

fn empty_synth_pack(id: String, version: String, priority: i32) -> RulePack {
    RulePack {
        schema: None,
        format: PACK_FORMAT.into(),
        schema_version: PACK_SCHEMA_VERSION.into(),
        pack: PackMeta {
            id,
            name: None,
            version,
            description: None,
            updated_at: None,
            license: None,
            tags: Vec::new(),
            priority,
            extends: Vec::new(),
            platform: None,
        },
        includes: Vec::new(),
        families: BTreeMap::new(),
        allowlist: AllowlistBlock::default(),
        yara_dependencies: BTreeMap::new(),
        scan: ScanBlock::default(),
        cleanup: None,
        disables: Vec::new(),
        overrides: Vec::new(),
        rules: Vec::new(),
        extensions: BTreeMap::new(),
        signature: None,
    }
}

fn yara_pack_rule(id: String, family_id: Option<String>, tier: RuleTier, category: String, source: String, tags: Vec<String>) -> PackRule {
    PackRule {
        id,
        family_id,
        replaces: Vec::new(),
        tier,
        enabled: true,
        status: None,
        severity: None,
        confidence: None,
        action: None,
        created_at: None,
        updated_at: None,
        expires_at: None,
        replaced_by: None,
        tags,
        platform: None,
        matcher: RuleMatcher::Yara {
            category,
            source: Some(source),
            source_file: None,
            rule_name: None,
            dependencies: Vec::new(),
        },
        extensions: BTreeMap::new(),
    }
}

fn synth_yara_pack(parent_id: &str, parent_priority: i32, inc: &IncludeEntry, raw: Vec<u8>) -> Result<RulePack, String> {
    let src = String::from_utf8(raw).map_err(|e| e.to_string())?;
    let ns = inc.namespace.clone().unwrap_or_else(|| format!("{parent_id}.yara"));
    let cat = inc.category.clone().unwrap_or_else(|| "macho".into());
    let short = &sha256_hex(src.as_bytes())[..12];
    let mut synth = empty_synth_pack(ns, "1.0.0".into(), inc.priority.unwrap_or(parent_priority));
    synth.rules.push(yara_pack_rule(
        format!("yara.{short}"),
        None,
        inc.tier_override.unwrap_or(RuleTier::Base),
        cat,
        src,
        inc.include_tags.clone(),
    ));
    Ok(synth)
}

fn synth_custom_yara_pack(parent_id: &str, parent_priority: i32, inc: &IncludeEntry, text: &str) -> Result<RulePack, String> {
    let entries: Vec<YaraRule> = serde_json::from_str(text)
        .map_err(|e| format!("invalid custom_yara '{}': {e}", inc.path))?;
    let ns = inc.namespace.clone().unwrap_or_else(|| format!("{parent_id}.custom_yara"));
    let mut synth = empty_synth_pack(ns, "1.0.0".into(), inc.priority.unwrap_or(parent_priority));
    for (i, y) in entries.into_iter().enumerate() {
        let id = if is_valid_rule_id(&y.rule_id) { y.rule_id } else { format!("yara.{i}") };
        let tier = if y.extended { RuleTier::Extended } else { RuleTier::Base };
        synth.rules.push(yara_pack_rule(id, Some(y.malware_id), tier, y.category, y.source, Vec::new()));
    }
    Ok(synth)
}

fn synth_kb_pack(parent_id: &str, parent_priority: i32, inc: &IncludeEntry, text: &str) -> Result<RulePack, String> {
    let doc: KbRuleDocument = serde_json::from_str(text)
        .map_err(|e| format!("invalid kb.json '{}': {e}", inc.path))?;
    let ns = inc.namespace.clone().unwrap_or_else(|| format!("{parent_id}.kb"));
    let mut synth = empty_synth_pack(ns, doc.version, inc.priority.unwrap_or(parent_priority));
    synth.cleanup = Some(CleanupBlock {
        group_types: doc.group_types,
        scan_items: doc.scan_items,
        apps: doc.apps,
    });
    Ok(synth)
}

fn synth_legacy_ruleset_pack(
    parent_id: &str,
    parent_priority: i32,
    inc: &IncludeEntry,
    text: &str,
    allow_unsigned: bool,
    warnings: &mut Vec<String>,
) -> Result<RulePack, String> {
    let rs = crate::rule_sign::load_signed_ruleset(text, allow_unsigned)?;
    warnings.push(format!(
        "legacy.malware_ruleset include '{}' loaded via compatibility bridge ({} base rules)",
        inc.path,
        rs.rules.len()
    ));
    let ns = inc.namespace.clone().unwrap_or_else(|| format!("{parent_id}.legacy"));
    let mut synth = empty_synth_pack(
        ns,
        rs.source_version.unwrap_or_else(|| "1.0.0".into()),
        inc.priority.unwrap_or(parent_priority),
    );
    synth.pack.updated_at = rs.update_date;
    for (i, (mr, tier)) in rs
        .rules
        .into_iter()
        .map(|r| (r, RuleTier::Base))
        .chain(rs.extended_rules.into_iter().map(|r| (r, RuleTier::Extended)))
        .enumerate()
    {
        if let Some((fid, matcher)) = malware_rule_to_matcher(mr) {
            synth.rules.push(PackRule {
                id: format!("rule.{i}"),
                family_id: Some(fid),
                replaces: Vec::new(),
                tier,
                enabled: true,
                status: None,
                severity: None,
                confidence: None,
                action: None,
                created_at: None,
                updated_at: None,
                expires_at: None,
                replaced_by: None,
                tags: Vec::new(),
                platform: None,
                matcher,
                extensions: BTreeMap::new(),
            });
        }
    }
    for (i, y) in rs.yara_rules.into_iter().enumerate() {
        let id = if is_valid_rule_id(&y.rule_id) { y.rule_id } else { format!("yara.{i}") };
        let tier = if y.extended { RuleTier::Extended } else { RuleTier::Base };
        synth.rules.push(yara_pack_rule(id, Some(y.malware_id), tier, y.category, y.source, Vec::new()));
    }
    synth.families = rs
        .malware
        .into_iter()
        .map(|(k, v)| {
            (
                k,
                FamilyMeta {
                    name: v.name,
                    category: (!v.kind.is_empty()).then_some(v.kind),
                    severity: None,
                    confidence: None,
                    tags: Vec::new(),
                    references: (!v.info_link.is_empty()).then_some(vec![v.info_link]).unwrap_or_default(),
                },
            )
        })
        .collect();
    synth.allowlist.team_ids = rs.ignored_team_ids.into_iter().collect();
    synth.yara_dependencies = rs
        .yara_dependencies
        .into_iter()
        .map(|(k, v)| (k, YaraDependencySpec::Plain(v)))
        .collect();
    Ok(synth)
}

fn malware_rule_to_matcher(mr: MalwareRule) -> Option<(String, RuleMatcher)> {
    match mr {
        MalwareRule::HashSize {
            malware_id,
            size,
            sha256,
        } => Some((
            malware_id,
            RuleMatcher::Hash {
                size: Some(size),
                sha256: Some(sha256),
                sha1: None,
                md5: None,
            },
        )),
        MalwareRule::PathPattern {
            malware_id,
            path,
            name_regex,
            contents_regex,
        } => Some((
            malware_id,
            RuleMatcher::PathPattern {
                path,
                name_regex: (!name_regex.is_empty()).then_some(name_regex),
                contents_regex,
                regex_syntax: None,
                case_sensitive: None,
            },
        )),
        MalwareRule::LaunchAgent {
            malware_id,
            name_regex,
            contents_regex,
        } => Some((
            malware_id,
            RuleMatcher::LaunchAgent {
                name_regex,
                contents_regex,
                regex_syntax: None,
                case_sensitive: None,
            },
        )),
        MalwareRule::BytePattern {
            malware_id,
            file_extension,
            file_type,
            hex_or_ascii_substring,
        } => Some((
            malware_id,
            RuleMatcher::BytePattern {
                file_extension,
                file_type,
                pattern: hex_or_ascii_substring,
                encoding: None,
            },
        )),
        MalwareRule::ChromeExtension {
            malware_id,
            extension_id,
            contents_regex,
        } => Some((
            malware_id,
            RuleMatcher::ChromeExtension {
                extension_id,
                contents_regex,
            },
        )),
        MalwareRule::SafariExtension {
            malware_id,
            name_regex,
        } => Some((malware_id, RuleMatcher::SafariExtension { name_regex })),
        MalwareRule::TeamIdentifier {
            malware_id,
            team_id,
        } => Some((malware_id, RuleMatcher::TeamId { team_id })),
        MalwareRule::ConfigurationProfile {
            malware_id,
            name_regex,
        } => Some((malware_id, RuleMatcher::ConfigurationProfile { name_regex })),
        MalwareRule::SafariHomepage {
            malware_id,
            url_regex,
        } => Some((malware_id, RuleMatcher::SafariHomepage { url_regex })),
        MalwareRule::CrontabPattern {
            malware_id,
            command_regex,
        } => Some((malware_id, RuleMatcher::CrontabPattern { command_regex })),
    }
}

fn compile_loaded_packs(
    mut loaded: Vec<LoadedPack>,
    mut warnings: Vec<String>,
) -> Result<CompiledPack, String> {
    loaded.sort_by_key(|lp| (lp.priority, lp.load_order));

    let mut ruleset = MalwareRuleset::default();
    let mut allowlist_paths = BTreeSet::new();
    let mut allowlist_hashes = BTreeSet::new();
    let mut targets: BTreeMap<String, ScanTargetPath> = BTreeMap::new();
    let mut exclusions: BTreeMap<(String, String), ScanExclusionPath> = BTreeMap::new();
    let mut merged_rules: BTreeMap<String, PackRule> = BTreeMap::new();
    let mut pack_ids = Vec::new();
    let mut disabled_patterns: Vec<String> = Vec::new();
    let mut remove_team_ids: BTreeSet<String> = BTreeSet::new();
    let mut cleanup_groups: BTreeMap<i64, KbGroupType> = BTreeMap::new();
    let mut cleanup_items: Vec<KbScanItem> = Vec::new();
    let mut cleanup_apps: BTreeMap<(String, String, i64), KbAppEntry> = BTreeMap::new();
    let mut cleanup_version: Option<String> = None;
    let mut has_cleanup = false;
    let mut platform_skipped = 0usize;

    for lp in loaded {
        let pack_id = lp.pack.pack.id.clone();
        pack_ids.push(pack_id.clone());
        let pack_platform_ok = lp
            .pack
            .pack
            .platform
            .as_ref()
            .is_none_or(PlatformSpec::matches_current_host);

        ruleset.source_version = Some(lp.pack.pack.version.clone());
        if let Some(d) = lp.pack.pack.updated_at.clone() {
            ruleset.update_date = Some(d);
        }

        // Families: shallow merge by ID (higher precedence wins).
        for (fid, meta) in lp.pack.families {
            ruleset.malware.insert(
                fid,
                MalwareInfo {
                    name: meta.name,
                    kind: meta.category.unwrap_or_default(),
                    info_link: meta.references.into_iter().next().unwrap_or_default(),
                },
            );
        }

        // Allowlists: union minus remove_*.
        for t in lp.pack.allowlist.team_ids {
            ruleset.ignored_team_ids.insert(t);
        }
        for t in lp.pack.allowlist.remove_team_ids {
            ruleset.ignored_team_ids.remove(&t);
            remove_team_ids.insert(t);
        }
        for p in lp.pack.allowlist.paths {
            allowlist_paths.insert(p);
        }
        for p in lp.pack.allowlist.remove_paths {
            allowlist_paths.remove(&p);
        }
        for h in lp.pack.allowlist.hashes {
            allowlist_hashes.insert(h.to_ascii_lowercase());
        }
        for h in lp.pack.allowlist.remove_hashes {
            allowlist_hashes.remove(&h.to_ascii_lowercase());
        }

        // YARA dependencies: append (deduped) or replace.
        for (cat, spec) in lp.pack.yara_dependencies {
            let (mode, src) = spec.as_mode_and_source();
            match mode {
                "replace" => {
                    ruleset.yara_dependencies.insert(cat, src.to_string());
                }
                _ => {
                    let entry = ruleset.yara_dependencies.entry(cat).or_default();
                    if entry.is_empty() {
                        entry.push_str(src);
                    } else if !entry.contains(src) {
                        entry.push('\n');
                        entry.push_str(src);
                    }
                }
            }
        }

        // Scan targets & exclusions.
        for t in lp.pack.scan.targets {
            if t.platform
                .as_ref()
                .is_some_and(|p| !p.matches_current_host())
            {
                continue;
            }
            targets.insert(
                t.id.clone(),
                ScanTargetPath {
                    path_id: t.id,
                    path_pattern: t.path_pattern,
                    risk_score: t.risk_score,
                    scan_depth_limit: t.scan_depth_limit,
                    enumeration_strategy: t.enumeration_strategy,
                    is_root_required: Some(i64::from(t.is_root_required)),
                    base_version: lp.pack.pack.version.clone(),
                    detection_method: t.detection_method,
                    description: t.description,
                },
            );
        }
        for e in lp.pack.scan.exclusions {
            if e.platform
                .as_ref()
                .is_some_and(|p| !p.matches_current_host())
            {
                continue;
            }
            exclusions.insert(
                (e.target_id.clone(), e.pattern.clone()),
                ScanExclusionPath {
                    scan_path_id: e.target_id,
                    exclusion_patterns: e.pattern,
                    exclusion_description: e.description,
                },
            );
        }

        // Optional cleanup (KB) section.
        if let Some(cleanup) = lp.pack.cleanup {
            has_cleanup = true;
            if let Some(v) = lp
                .pack
                .extensions
                .get("kb_version")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                cleanup_version = Some(v.to_string());
            }
            for g in cleanup.group_types {
                cleanup_groups.insert(g.id, g);
            }
            cleanup_items.extend(cleanup.scan_items);
            for a in cleanup.apps {
                cleanup_apps.insert((a.bundle_id.clone(), a.name.clone(), a.app_type), a);
            }
        }

        // Disables: suppress matching rules from lower-precedence packs.
        for pat in lp.pack.disables {
            for (cid, rule) in &mut merged_rules {
                if matches_glob(&pat, cid) {
                    rule.enabled = false;
                }
            }
            disabled_patterns.push(pat);
        }

        // Overrides: patch matching rules from lower-precedence packs.
        for ov in lp.pack.overrides {
            for (cid, rule) in &mut merged_rules {
                if !matches_glob(&ov.target, cid) {
                    continue;
                }
                if let Some(en) = ov.enabled {
                    rule.enabled = en;
                }
                if let Some(st) = &ov.status {
                    rule.status = Some(st.clone());
                }
                if let Some(tr) = ov.tier {
                    rule.tier = tr;
                }
                if let Some(sv) = &ov.severity {
                    rule.severity = Some(sv.clone());
                }
                if let Some(cf) = &ov.confidence {
                    rule.confidence = Some(cf.clone());
                }
                if let Some(ac) = &ov.action {
                    rule.action = Some(ac.clone());
                }
                for t in &ov.add_tags {
                    if !rule.tags.contains(t) {
                        rule.tags.push(t.clone());
                    }
                }
                if !ov.remove_tags.is_empty() {
                    rule.tags.retain(|t| !ov.remove_tags.contains(t));
                }
                for (k, v) in &ov.extensions {
                    rule.extensions.insert(k.clone(), v.clone());
                }
            }
        }

        // Rules: resolve relative `source_file`, apply include filters, `replaces`, and insert.
        for mut rule in lp.pack.rules {
            if !pack_platform_ok
                || rule
                    .platform
                    .as_ref()
                    .is_some_and(|p| !p.matches_current_host())
            {
                platform_skipped += 1;
                continue;
            }
            if !tags_pass(&rule.tags, &lp.include_tags, &lp.exclude_tags) {
                continue;
            }
            if let Some(tier) = lp.tier_override {
                rule.tier = tier;
            }
            if let RuleMatcher::Yara {
                source,
                source_file,
                ..
            } = &mut rule.matcher
                && source.is_none()
                && let Some(rel) = source_file.as_deref()
            {
                let Some(ref dir) = lp.base_dir else {
                    return Err(format!(
                        "rule '{pack_id}:{}' uses source_file '{rel}' without a base directory",
                        rule.id
                    ));
                };
                let full = resolve_safe_relative(dir, rel)?;
                let raw = crate::fs_guard::read_file_bytes_bounded_nofollow(&full, MAX_YARA_FILE_BYTES)
                    .map_err(|e| e.to_string())?;
                *source = Some(String::from_utf8(raw).map_err(|e| e.to_string())?);
            }
            let cid = format!("{pack_id}:{}", rule.id);
            if rule.enabled {
                for rep in &rule.replaces {
                    if let Some(old) = merged_rules.get_mut(rep) {
                        old.enabled = false;
                    }
                }
            }
            merged_rules.insert(cid, rule);
        }
    }

    let mut active_rules = 0usize;
    let mut disabled_rules = 0usize;
    for (cid, rule) in merged_rules {
        if !rule.enabled || rule.status.as_deref() == Some("disabled") {
            disabled_rules += 1;
            continue;
        }
        let fam = rule.family_id.unwrap_or_else(|| cid.clone());
        let is_ext = rule.tier == RuleTier::Extended;
        let target_vec = if is_ext {
            &mut ruleset.extended_rules
        } else {
            &mut ruleset.rules
        };
        match rule.matcher {
            RuleMatcher::Hash {
                size,
                sha256,
                sha1,
                md5,
            } => match (sha256, size) {
                (Some(h), Some(sz)) => {
                    target_vec.push(MalwareRule::HashSize {
                        malware_id: fam,
                        size: sz,
                        sha256: h.to_ascii_lowercase(),
                    });
                    active_rules += 1;
                }
                (Some(_), None) => {
                    warnings.push(format!(
                        "rule '{cid}' hash matcher omitted size; skipped by size-indexed scanner"
                    ));
                }
                (None, _) if sha1.is_some() || md5.is_some() => {
                    warnings.push(format!(
                        "rule '{cid}' uses sha1/md5 without sha256; skipped by current scanner"
                    ));
                }
                _ => {}
            },
            RuleMatcher::SectionHash {
                segment,
                section,
                size,
                hash,
            } => {
                ruleset.section_hash_rules.push(SectionHashRule {
                    rule_id: cid,
                    malware_id: fam,
                    segment,
                    section,
                    size: size.unwrap_or(0),
                    hash: hash.to_ascii_lowercase(),
                    extended: is_ext,
                });
                active_rules += 1;
            }
            RuleMatcher::PathPattern {
                path,
                name_regex,
                contents_regex,
                ..
            } => {
                target_vec.push(MalwareRule::PathPattern {
                    malware_id: fam,
                    path,
                    name_regex: name_regex.unwrap_or_default(),
                    contents_regex,
                });
                active_rules += 1;
            }
            RuleMatcher::LaunchAgent {
                name_regex,
                contents_regex,
                ..
            } => {
                target_vec.push(MalwareRule::LaunchAgent {
                    malware_id: fam,
                    name_regex,
                    contents_regex,
                });
                active_rules += 1;
            }
            RuleMatcher::BytePattern {
                file_extension,
                file_type,
                pattern,
                ..
            } => {
                target_vec.push(MalwareRule::BytePattern {
                    malware_id: fam,
                    file_extension,
                    file_type,
                    hex_or_ascii_substring: pattern,
                });
                active_rules += 1;
            }
            RuleMatcher::ChromeExtension {
                extension_id,
                contents_regex,
            } => {
                target_vec.push(MalwareRule::ChromeExtension {
                    malware_id: fam,
                    extension_id,
                    contents_regex,
                });
                active_rules += 1;
            }
            RuleMatcher::SafariExtension { name_regex } => {
                target_vec.push(MalwareRule::SafariExtension {
                    malware_id: fam,
                    name_regex,
                });
                active_rules += 1;
            }
            RuleMatcher::TeamId { team_id } => {
                target_vec.push(MalwareRule::TeamIdentifier {
                    malware_id: fam,
                    team_id,
                });
                active_rules += 1;
            }
            RuleMatcher::ConfigurationProfile { name_regex } => {
                target_vec.push(MalwareRule::ConfigurationProfile {
                    malware_id: fam,
                    name_regex,
                });
                active_rules += 1;
            }
            RuleMatcher::SafariHomepage { url_regex } => {
                target_vec.push(MalwareRule::SafariHomepage {
                    malware_id: fam,
                    url_regex,
                });
                active_rules += 1;
            }
            RuleMatcher::CrontabPattern { command_regex } => {
                target_vec.push(MalwareRule::CrontabPattern {
                    malware_id: fam,
                    command_regex,
                });
                active_rules += 1;
            }
            RuleMatcher::Yara {
                category, source, ..
            } => {
                if let Some(src) = source {
                    ruleset.yara_rules.push(YaraRule {
                        rule_id: cid,
                        malware_id: fam,
                        category,
                        source: src,
                        extended: is_ext,
                    });
                    active_rules += 1;
                }
            }
            RuleMatcher::Behavior { action, spec } => {
                ruleset.behavior_rules.push(BehaviorRule {
                    unique_rule_id: cid.clone(),
                    rule_id: cid,
                    action,
                    rule_json: spec,
                });
                active_rules += 1;
            }
            RuleMatcher::Custom => {
                warnings.push(format!(
                    "rule '{cid}' uses custom extension matcher (preserved in schema, skipped by scanner)"
                ));
            }
        }
    }

    ruleset.scan_target_paths = targets.into_values().collect();
    ruleset.scan_exclusion_paths = exclusions.into_values().collect();

    let cleanup = has_cleanup.then(|| KbRuleDocument {
        version: cleanup_version
            .or_else(|| ruleset.source_version.clone())
            .unwrap_or_else(|| "1.0.0".into()),
        group_types: cleanup_groups.into_values().collect(),
        scan_items: cleanup_items,
        apps: cleanup_apps.into_values().collect(),
    });

    Ok(CompiledPack {
        ruleset,
        cleanup,
        allowlist_paths,
        allowlist_hashes,
        pack_ids,
        disabled_patterns,
        remove_team_ids,
        active_rules,
        disabled_rules,
        platform_skipped,
        warnings,
    })
}

/// Applies a user/external compiled `RulePack` on top of an existing `MalwareRuleset`.
///
/// Note: `disables` applies to all rule kinds across composed `nocruft.rules` packs,
/// and against `yara_rules`, `behavior_rules`, and `section_hash_rules` on the legacy
/// `base` ruleset (individual `MalwareRule` variants do not carry a `rule_id`).
pub fn merge_into_ruleset(base: &mut MalwareRuleset, compiled: CompiledPack) {
    for pat in &compiled.disabled_patterns {
        base.yara_rules.retain(|y| !matches_glob(pat, &y.rule_id));
        base.behavior_rules
            .retain(|b| !matches_glob(pat, &b.rule_id));
        base.section_hash_rules
            .retain(|s| !matches_glob(pat, &s.rule_id));
    }
    for tid in &compiled.remove_team_ids {
        base.ignored_team_ids.remove(tid);
    }
    base.ignored_team_ids
        .extend(compiled.ruleset.ignored_team_ids);
    for (fid, info) in compiled.ruleset.malware {
        base.malware.insert(fid, info);
    }
    base.rules.extend(compiled.ruleset.rules);
    base.extended_rules.extend(compiled.ruleset.extended_rules);
    let mut seen_yara: HashSet<(String, String)> = base
        .yara_rules
        .iter()
        .map(|y| (y.category.clone(), y.rule_id.clone()))
        .collect();
    for y in compiled.ruleset.yara_rules {
        if seen_yara.insert((y.category.clone(), y.rule_id.clone())) {
            base.yara_rules.push(y);
        }
    }
    for (cat, dep) in compiled.ruleset.yara_dependencies {
        let entry = base.yara_dependencies.entry(cat).or_default();
        if entry.is_empty() {
            entry.push_str(&dep);
        } else if !entry.contains(&dep) {
            entry.push('\n');
            entry.push_str(&dep);
        }
    }
    base.section_hash_rules
        .extend(compiled.ruleset.section_hash_rules);
    base.behavior_rules.extend(compiled.ruleset.behavior_rules);
    base.scan_target_paths
        .extend(compiled.ruleset.scan_target_paths);
    base.scan_exclusion_paths
        .extend(compiled.ruleset.scan_exclusion_paths);
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::pkcs8::{EncodePublicKey, LineEnding};

    #[test]
    fn bundled_pack_gz_parses_and_validates() {
        let gz = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("data/nocruft_rules.json.gz"),
        )
        .expect("read bundled pack gz");
        let compiled = load_bundled_pack_gz(&gz, None).expect("bundled pack loads");
        assert_eq!(compiled.pack_ids, vec!["nocruft.bundled"]);
        assert!(compiled.cleanup.is_some());
        assert_eq!(compiled.ruleset.yara_rules.len(), 3_047);
        assert!(compiled.warnings.is_empty());
    }

    #[test]
    fn merges_includes_overrides_disables_replaces_and_allowlist_removals() {
        let dir = std::env::temp_dir().join(format!("nocruft_rp_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let base_json = serde_json::json!({
            "format": "nocruft.rules",
            "schema_version": "1.0.0",
            "pack": { "id": "base.feed", "version": "1.0.0", "priority": 50 },
            "allowlist": { "team_ids": ["KEEP_ME", "DROP_ME"] },
            "rules": [
                {
                    "id": "r1",
                    "tags": ["adware"],
                    "match": { "kind": "team_id", "team_id": "BADTEAM1" }
                },
                {
                    "id": "r2",
                    "tags": ["noisy"],
                    "match": { "kind": "team_id", "team_id": "BADTEAM2" }
                },
                {
                    "id": "r3",
                    "match": { "kind": "hash", "sha256": "a".repeat(64) }
                },
                {
                    "id": "r4",
                    "match": { "kind": "x_external_sensor", "threshold": 5 }
                }
            ]
        });
        let base_path = dir.join("base.json");
        std::fs::write(&base_path, serde_json::to_string_pretty(&base_json).unwrap()).unwrap();
        let yar_path = dir.join("extra.yar");
        std::fs::write(&yar_path, "rule test_ext { condition: false }").unwrap();

        let overlay_json = serde_json::json!({
            "format": "nocruft.rules",
            "schema_version": "1.0.0",
            "pack": { "id": "local.overlay", "version": "1.0.0", "priority": 200 },
            "includes": [
                { "path": "base.json", "format": "nocruft.rules" }
            ],
            "allowlist": {
                "team_ids": ["LOCAL_OK"],
                "remove_team_ids": ["DROP_ME"]
            },
            "disables": ["base.feed:r2"],
            "overrides": [
                { "target": "base.feed:r1", "tier": "extended" }
            ],
            "rules": [
                {
                    "id": "y1",
                    "match": { "kind": "yara", "category": "macho", "source_file": "extra.yar" }
                }
            ]
        });
        let overlay_path = dir.join("overlay.json");
        std::fs::write(
            &overlay_path,
            serde_json::to_string_pretty(&overlay_json).unwrap(),
        )
        .unwrap();

        let compiled = load_pack_from_path(&overlay_path, true).expect("merged pack loads");
        assert!(compiled.ruleset.ignored_team_ids.contains("KEEP_ME"));
        assert!(compiled.ruleset.ignored_team_ids.contains("LOCAL_OK"));
        assert!(!compiled.ruleset.ignored_team_ids.contains("DROP_ME"));
        assert_eq!(compiled.disabled_rules, 1);
        assert_eq!(compiled.ruleset.extended_rules.len(), 1);
        assert_eq!(compiled.ruleset.yara_rules.len(), 1);
        assert!(compiled.warnings.iter().any(|w| w.contains("omitted size")));
        assert!(compiled.warnings.iter().any(|w| w.contains("custom extension")));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sign_and_verify_pack_and_reject_tamper_or_traversal() {
        let sk = SigningKey::from_slice(&[9u8; 32]).unwrap();
        let pub_pem = sk
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let mut pack = parse_pack_json(
            r#"{
              "format": "nocruft.rules",
              "schema_version": "1.0.0",
              "pack": { "id": "sig.test", "version": "1.0.0" },
              "rules": []
            }"#,
        )
        .unwrap();
        assert!(verify_pack(&pack, Some(&pub_pem)).is_err());
        pack.signature = Some(sign_pack(&pack, &sk).unwrap());
        verify_pack(&pack, Some(&pub_pem)).unwrap();

        let mut tampered = pack.clone();
        tampered.pack.version = "2.0.0".into();
        assert!(verify_pack(&tampered, Some(&pub_pem)).is_err());

        assert!(resolve_safe_relative(Path::new("/tmp"), "../etc/passwd").is_err());
        assert!(validate_pack(&RulePack {
            schema: None,
            format: PACK_FORMAT.into(),
            schema_version: PACK_SCHEMA_VERSION.into(),
            pack: PackMeta {
                id: "bad:id".into(),
                name: None,
                version: "1.0.0".into(),
                description: None,
                updated_at: None,
                license: None,
                tags: Vec::new(),
                priority: 100,
                extends: Vec::new(),
                platform: None,
            },
            includes: Vec::new(),
            families: BTreeMap::new(),
            allowlist: AllowlistBlock::default(),
            yara_dependencies: BTreeMap::new(),
            scan: ScanBlock::default(),
            cleanup: None,
            disables: Vec::new(),
            overrides: Vec::new(),
            rules: Vec::new(),
            extensions: BTreeMap::new(),
            signature: None,
        })
        .is_err());
    }

    #[test]
    fn validates_empty_path_pattern_and_detects_include_cycles() {
        assert!(
            parse_pack_json(
                r#"{
                  "format": "nocruft.rules",
                  "schema_version": "1.0.0",
                  "pack": { "id": "bad.path", "version": "1.0.0" },
                  "rules": [{ "id": "p1", "match": { "kind": "path_pattern" } }]
                }"#
            )
            .is_err()
        );

        let dir = std::env::temp_dir().join(format!("nocruft_cycle_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a.json");
        let b = dir.join("b.json");
        std::fs::write(
            &a,
            r#"{"format":"nocruft.rules","schema_version":"1.0.0","pack":{"id":"a","version":"1.0.0"},"includes":[{"path":"b.json"}]}"#,
        )
        .unwrap();
        std::fs::write(
            &b,
            r#"{"format":"nocruft.rules","schema_version":"1.0.0","pack":{"id":"b","version":"1.0.0"},"includes":[{"path":"a.json"}]}"#,
        )
        .unwrap();
        assert!(
            load_pack_from_path(&a, true)
                .unwrap_err()
                .contains("cyclic")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn postcard_disk_cache_roundtrips_self_contained_pack() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let pack_path = dir.path().join("pack.json");
        std::fs::write(
            &pack_path,
            r#"{
              "format": "nocruft.rules",
              "schema_version": "1.0.0",
              "pack": { "id": "cache.test", "version": "1.0.0" },
              "allowlist": { "team_ids": ["TEAM_OK"] },
              "rules": [
                {
                  "id": "b1",
                  "match": { "kind": "behavior", "action": "alert", "spec": { "steps": [{ "op": "exec" }] } }
                }
              ]
            }"#,
        )
        .unwrap();

        let first = load_pack_from_path_with_cache(&pack_path, true, Some(&cache)).unwrap();
        assert_eq!(first.active_rules, 1);
        let bin_files: Vec<_> = std::fs::read_dir(&cache)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .collect();
        assert_eq!(bin_files.len(), 1);
        assert!(bin_files[0].extension().is_some_and(|e| e == "bin"));

        let second = load_pack_from_path_with_cache(&pack_path, true, Some(&cache)).unwrap();
        assert_eq!(second.active_rules, 1);
        assert_eq!(second.ruleset.behavior_rules.len(), 1);
        assert_eq!(
            second.ruleset.behavior_rules[0].rule_json,
            serde_json::json!({ "steps": [{ "op": "exec" }] })
        );
        assert!(second.ruleset.ignored_team_ids.contains("TEAM_OK"));
    }
}
