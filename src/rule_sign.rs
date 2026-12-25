//! Signed rule-pack verification for `--rules <json>`.
//!
//! A custom ruleset may carry a detached ECDSA P-256 (`secp256r1`) signature in
//! `signature` (base64). The signed bytes are the SHA-256 digest of the
//! canonical JSON serialization of the ruleset with `signature` cleared.
//!
//! Rule packs signed with the matching P-256 private key validate against
//! the bundled verification public key. Packs without a signature are accepted in explicit
//! `--allow-unsigned-rules` mode only; by default an unsigned custom pack is
//! rejected.

use base64::Engine;
use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

use crate::protection::MalwareRuleset;

/// Directory for user-managed rule overrides, custom YARA rules, and signing keys.
pub fn rules_dir() -> PathBuf {
    crate::core::home_dir().join(".config/nocruft/rules")
}

/// Resolves an active user/env public key PEM if configured (`NOCRUFT_RULES_PUBKEY`
/// or `~/.config/nocruft/rules/nocruft-rules.pub`).
pub fn active_pubkey_pem() -> Option<(String, String)> {
    if let Some(val) = std::env::var_os("NOCRUFT_RULES_PUBKEY") {
        let s = val.to_string_lossy();
        if s.contains("BEGIN PUBLIC KEY") {
            return Some(("env:NOCRUFT_RULES_PUBKEY".into(), s.into_owned()));
        }
        let p = PathBuf::from(s.as_ref());
        if let Ok(bytes) = crate::fs_guard::read_file_bytes_bounded_nofollow(&p, 64 * 1024)
            && let Ok(txt) = String::from_utf8(bytes)
        {
            return Some((p.display().to_string(), txt));
        }
    }
    let user_pub = rules_dir().join("nocruft-rules.pub");
    if let Ok(bytes) = crate::fs_guard::read_file_bytes_bounded_nofollow(&user_pub, 64 * 1024)
        && let Ok(txt) = String::from_utf8(bytes)
    {
        return Some((user_pub.display().to_string(), txt));
    }
    None
}

/// Generates a fresh ECDSA P-256 signing keypair (`nocruft-rules.key` with `0o600`
/// permissions and `nocruft-rules.pub`).
pub fn generate_keypair(out_dir: &Path) -> Result<(PathBuf, PathBuf), String> {
    use p256::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    crate::fs_guard::ensure_no_symlink_chain(out_dir).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let key_path = out_dir.join("nocruft-rules.key");
    let pub_path = out_dir.join("nocruft-rules.pub");
    let mut seed = [0u8; 32];
    let rc = unsafe { libc::getentropy(seed.as_mut_ptr() as *mut libc::c_void, seed.len()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let signing_key = p256::ecdsa::SigningKey::from_bytes(&seed.into())
        .map_err(|e| format!("keygen failed: {e}"))?;
    let priv_pem = signing_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| format!("encode private key failed: {e}"))?;
    let pub_pem = signing_key
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| format!("encode public key failed: {e}"))?;
    crate::fs_guard::ensure_no_symlink_chain(&key_path).map_err(|e| e.to_string())?;
    let mut kf = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key_path)
        .map_err(|e| format!("write {}: {e}", key_path.display()))?;
    kf.write_all(priv_pem.as_bytes())
        .and_then(|_| kf.sync_all())
        .map_err(|e| format!("write {}: {e}", key_path.display()))?;
    crate::fs_guard::ensure_no_symlink_chain(&pub_path).map_err(|e| e.to_string())?;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&pub_path)
        .and_then(|mut pf| pf.write_all(pub_pem.as_bytes()).and_then(|_| pf.sync_all()))
        .map_err(|e| format!("write {}: {e}", pub_path.display()))?;
    Ok((key_path, pub_path))
}

/// Bundled PEM-encoded SEC P-256 public key for signed rule packs.
pub const PROD_PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEL2cplzZnBwg3X6VwGJ1zh+XWuGSk\n\
31hJlUE+jMQJMtcdc+W8N2nKBGjvnb940q0z0yyhRmSt5MxYg2ZKfxPwkQ==\n\
-----END PUBLIC KEY-----\n";

fn pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .map_err(|e| format!("invalid PEM base64: {e}"))
}

pub(crate) fn canonicalize_json_value(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(String, serde_json::Value)> =
                std::mem::take(map).into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (k, mut val) in entries {
                canonicalize_json_value(&mut val);
                map.insert(k, val);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                canonicalize_json_value(item);
            }
        }
        _ => {}
    }
}

/// Canonical signing message: SHA-256 over the ruleset JSON with `signature`
/// cleared and all nested JSON object keys sorted (independent of `preserve_order`).
pub fn signing_digest(ruleset: &MalwareRuleset) -> Result<[u8; 32], String> {
    let mut unsigned = ruleset.clone();
    unsigned.signature = None;
    let mut val = serde_json::to_value(&unsigned).map_err(|e| e.to_string())?;
    canonicalize_json_value(&mut val);
    let json = serde_json::to_vec(&val).map_err(|e| e.to_string())?;
    let digest = Sha256::digest(&json);
    Ok(digest.into())
}

/// Verifies a prehashed SHA-256 digest against a base64 ECDSA P-256 signature.
pub(crate) fn verify_prehash_signature(
    digest: &[u8; 32],
    sig_b64: &str,
    public_key_pem: Option<&str>,
) -> Result<(), String> {
    let active_pem = active_pubkey_pem().map(|(_, p)| p);
    let pem = public_key_pem
        .or(active_pem.as_deref())
        .unwrap_or(PROD_PUBLIC_KEY_PEM);
    let key = VerifyingKey::from_public_key_pem(pem)
        .or_else(|_| {
            pem_to_der(pem).and_then(|der| {
                VerifyingKey::from_sec1_bytes(&der).map_err(|e| format!("invalid public key: {e}"))
            })
        })
        .map_err(|e| format!("invalid public key: {e}"))?;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.trim())
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(sig_b64.trim()))
        .map_err(|e| format!("invalid signature base64: {e}"))?;
    let signature = Signature::from_slice(&sig_bytes)
        .or_else(|_| Signature::from_der(&sig_bytes))
        .map_err(|e| format!("invalid ECDSA signature: {e}"))?;
    key.verify_prehash(digest, &signature)
        .map_err(|e| format!("signature verification failed: {e}"))
}

/// Verifies `ruleset.signature` against `public_key_pem` (defaults to the
/// bundled public key when `None`).
pub fn verify_ruleset(
    ruleset: &MalwareRuleset,
    public_key_pem: Option<&str>,
) -> Result<(), String> {
    let Some(sig_b64) = ruleset.signature.as_deref().filter(|s| !s.is_empty()) else {
        return Err("ruleset has no signature".into());
    };
    let digest = signing_digest(ruleset)?;
    verify_prehash_signature(&digest, sig_b64, public_key_pem)
}

/// Loads a custom ruleset from JSON text (supports both legacy `MalwareRuleset`
/// and universal `nocruft.rules` v1.x). Requires a valid signature unless
/// `allow_unsigned` is true.
pub fn load_signed_ruleset(
    json_text: &str,
    allow_unsigned: bool,
) -> Result<MalwareRuleset, String> {
    if crate::rule_pack::is_rule_pack_json(json_text) {
        return crate::rule_pack::load_pack_from_str(json_text, allow_unsigned)
            .map(|c| c.ruleset);
    }
    let ruleset: MalwareRuleset =
        serde_json::from_str(json_text).map_err(|e| format!("invalid rules JSON: {e}"))?;
    if allow_unsigned {
        return Ok(ruleset);
    }
    verify_ruleset(&ruleset, None)?;
    Ok(ruleset)
}

/// Loads a custom ruleset from a local path (supports `.json`, `.json.gz`,
/// legacy `MalwareRuleset`, and universal `nocruft.rules` v1.x packs).
pub fn load_signed_ruleset_from_path(
    path: &Path,
    allow_unsigned: bool,
) -> Result<MalwareRuleset, String> {
    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("gz"))
    {
        return crate::rule_pack::load_pack_from_path(path, allow_unsigned).map(|c| c.ruleset);
    }
    let bytes = crate::fs_guard::read_file_bytes_bounded_nofollow(path, 64 * 1024 * 1024)
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8(bytes)
        .map_err(|e| format!("invalid UTF-8 rules file: {e}"))?;
    if crate::rule_pack::is_rule_pack_json(&text) {
        return crate::rule_pack::load_pack_from_path(path, allow_unsigned).map(|c| c.ruleset);
    }
    load_signed_ruleset(&text, allow_unsigned)
}

/// Signs a ruleset with the given P-256 signing key. Returns the base64 signature.
pub fn sign_ruleset(
    ruleset: &MalwareRuleset,
    signing_key: &p256::ecdsa::SigningKey,
) -> Result<String, String> {
    let digest = signing_digest(ruleset)?;
    let sig: Signature = signing_key
        .sign_prehash(&digest)
        .map_err(|e| format!("signing failed: {e}"))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;

    #[test]
    fn roundtrip_sign_and_verify() {
        use p256::pkcs8::EncodePublicKey;
        // Verify PROD_PUBLIC_KEY_PEM itself parses cleanly.
        assert!(VerifyingKey::from_public_key_pem(PROD_PUBLIC_KEY_PEM).is_ok());

        let signing_key = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let pem = signing_key
            .verifying_key()
            .to_public_key_pem(p256::pkcs8::LineEnding::LF)
            .unwrap();
        let mut ruleset = MalwareRuleset {
            source_version: Some("test".into()),
            ..Default::default()
        };
        let sig = sign_ruleset(&ruleset, &signing_key).unwrap();
        ruleset.signature = Some(sig);

        // Exercise full verify_ruleset (PEM decode + base64 + prehash ECDSA).
        verify_ruleset(&ruleset, Some(&pem)).unwrap();

        // Tampering with the ruleset invalidates the signature.
        let mut tampered = ruleset.clone();
        tampered.source_version = Some("tampered".into());
        assert!(verify_ruleset(&tampered, Some(&pem)).is_err());

        // An unsigned pack is rejected unless allowed.
        let unsigned = MalwareRuleset::default();
        assert!(verify_ruleset(&unsigned, None).is_err());
    }

    #[test]
    fn digest_is_stable_with_non_empty_sets_and_maps() {
        let mut ruleset = MalwareRuleset::default();
        for team in ["TEAM_A", "TEAM_B", "TEAM_C", "TEAM_D", "TEAM_E"] {
            ruleset.ignored_team_ids.insert(team.into());
        }
        for i in 0..8 {
            ruleset
                .yara_dependencies
                .insert(format!("cat{i}"), format!("import \"mod{i}\""));
            ruleset.malware.insert(
                format!("m{i}"),
                crate::protection::MalwareInfo {
                    name: format!("Family{i}"),
                    kind: "pua".into(),
                    info_link: String::new(),
                },
            );
        }
        let first = signing_digest(&ruleset).unwrap();
        for _ in 0..5 {
            assert_eq!(signing_digest(&ruleset).unwrap(), first);
        }
    }

    #[test]
    fn signing_digest_ignores_nested_json_key_order() {
        let mut r1 = MalwareRuleset::default();
        let mut r2 = MalwareRuleset::default();
        r1.behavior_rules.push(crate::protection::BehaviorRule {
            unique_rule_id: "u1".into(),
            rule_id: "1".into(),
            action: "log".into(),
            rule_json: serde_json::json!({"a": 1, "b": 2}),
        });
        r2.behavior_rules.push(crate::protection::BehaviorRule {
            unique_rule_id: "u1".into(),
            rule_id: "1".into(),
            action: "log".into(),
            rule_json: serde_json::json!({"b": 2, "a": 1}),
        });
        assert_eq!(signing_digest(&r1).unwrap(), signing_digest(&r2).unwrap());
    }
}
