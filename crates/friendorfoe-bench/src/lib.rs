//! Benchmarks and evaluators for friendorfoe.
//!
//! Performance benchmarks live in `benches/` (`cargo bench -p friendorfoe-bench`).
//! The modules here back the behavioural benchmark: a session-trace format,
//! a replay of traces through the engine on their recorded timeline, the
//! scoring of the results, and the scripted baseline generators. See
//! `behavior-bench/README.md`.

pub mod damage;
pub mod replay;
pub mod report;
pub mod synth;
pub mod trace;

use friendorfoe::json::{parse_json, JsonValue};
use friendorfoe::policy::{canonical_json_string, PolicyConfig};
use friendorfoe::sha256::sha256_hex;
use friendorfoe::testing::TestCrypto;

/// The SHA-256 a policy file must declare: the digest of its canonical form
/// without the `sha256` and signature fields.
pub fn policy_digest(raw: &str) -> Result<String, String> {
    let root = parse_json(raw).map_err(|e| format!("invalid policy JSON: {e}"))?;
    let entries = root
        .as_object()
        .ok_or_else(|| "policy root must be a JSON object".to_string())?;
    let unsigned: Vec<(String, JsonValue)> = entries
        .iter()
        .filter(|(k, _)| k != "sha256" && k != "hmac_sig" && k != "ed25519_sig")
        .cloned()
        .collect();
    Ok(sha256_hex(
        canonical_json_string(&JsonValue::Object(unsigned)).as_bytes(),
    ))
}

/// Load a policy file, verifying the digest it declares.
pub fn load_policy(raw: &str) -> Result<PolicyConfig, String> {
    PolicyConfig::from_json_str_with_secret(raw, None, &TestCrypto).map_err(|e| e.to_string())
}
