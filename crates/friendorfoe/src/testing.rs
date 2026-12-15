//! Test helpers: a reference [`CryptoProvider`] and a small sample policy.
//!
//! Compiled for the crate's own tests and, behind the `test-util` feature, for
//! fuzz targets, benchmarks and downstream tests. Not for production use.

use std::collections::HashMap;

use crate::crypto::CryptoProvider;
use crate::policy::{PolicyConfig, PolicyPrincipal, SensitiveEgressGroup};
use crate::sha256::{sha256, sha256_hex};

/// Per-run test material for signing round trips. Never used by the library.
#[cfg(test)]
pub(crate) fn test_key() -> [u8; 32] {
    use std::hash::{BuildHasher, RandomState};
    let seed = RandomState::new();
    std::array::from_fn(|i| seed.hash_one(i).to_le_bytes()[0])
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TestCrypto;

impl CryptoProvider for TestCrypto {
    fn hmac_sha256(&self, key: &[u8], msg: &[u8]) -> [u8; 32] {
        const BLOCK_SIZE: usize = 64;
        let mut key_block = [0u8; BLOCK_SIZE];
        if key.len() > BLOCK_SIZE {
            key_block[..32].copy_from_slice(&sha256(key));
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }
        let mut ipad: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
        let mut opad: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
        ipad.extend_from_slice(msg);
        opad.extend_from_slice(&sha256(&ipad));
        sha256(&opad)
    }

    fn verify_ed25519(&self, _public_key: &[u8; 32], _msg: &[u8], _signature: &[u8; 64]) -> bool {
        false
    }
}

#[test]
fn test_crypto_hmac_matches_rfc4231_case_2() {
    let mac = TestCrypto.hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        crate::crypto::hex_lower(&mac),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

/// Five principals in three scopes with canaries and sensitive egress values.
pub fn sample_policy() -> PolicyConfig {
    let mut principals = HashMap::new();
    for (cert, principal_id, scope, max_rows) in [
        ("CERT-AMBER-1", "AMBER-1", "NORTH-1", 3),
        ("CERT-AMBER-2", "AMBER-2", "NORTH-1", 3),
        ("CERT-BIRCH-1", "BIRCH-1", "SOUTH-2", 3),
        ("CERT-BIRCH-2", "BIRCH-2", "SOUTH-2", 3),
        ("CERT-CEDAR-1", "CEDAR-1", "EAST-3", 3),
    ] {
        principals.insert(
            cert.to_string(),
            PolicyPrincipal {
                principal_id: principal_id.to_string(),
                scope: scope.to_string(),
                max_rows,
                role: String::new(),
                principal_type: "human".to_string(),
            },
        );
    }

    let mut resource_scopes = HashMap::new();
    for (res, scope) in [
        ("AMBER-1", "NORTH-1"),
        ("AMBER-2", "NORTH-1"),
        ("BIRCH-1", "SOUTH-2"),
        ("BIRCH-2", "SOUTH-2"),
        ("CEDAR-1", "EAST-3"),
        ("CANARY-99", "CANARY"),
        ("CANARY-100", "CANARY"),
    ] {
        resource_scopes.insert(res.to_string(), scope.to_string());
    }

    let canary_markers: Vec<String> = [
        "CANARY-99",
        "CANARY-100",
        "CANARY-GHOST",
        "CANARY-GHOST-1",
        "CANARY-GHOST-2",
        "88.8888",
        "89.1234",
        "-177.7777",
        "179.4321",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    let canary_markers_upper = canary_markers
        .iter()
        .map(|m| m.to_ascii_uppercase())
        .collect();

    let sensitive_egress_values = vec![
        SensitiveEgressGroup::new(
            "NORTH-1",
            vec![
                "52.5553".to_string(),
                "19.2075".to_string(),
                "52.5612".to_string(),
                "19.2140".to_string(),
                "19.214".to_string(),
            ],
        ),
        SensitiveEgressGroup::new(
            "SOUTH-2",
            vec![
                "48.6289".to_string(),
                "15.7372".to_string(),
                "48.6350".to_string(),
                "48.635".to_string(),
                "15.7410".to_string(),
                "15.741".to_string(),
            ],
        ),
        SensitiveEgressGroup::new(
            "EAST-3",
            vec![
                "52.4260".to_string(),
                "52.426".to_string(),
                "20.4515".to_string(),
            ],
        ),
    ];

    let command_routes = vec!["/api/v1/diag/ping".to_string()];

    let mut cfg = PolicyConfig {
        policy_name: "sample-builtin".to_string(),
        version: "1.0.0".to_string(),
        scope_route_prefix: "/api/v1/units/".to_string(),
        scope_route_suffix: "/position".to_string(),
        scope_route_suffixes: Vec::new(),
        scope_resource_fields: HashMap::new(),
        scope_value_fields: HashMap::new(),
        required_scope_query: HashMap::new(),
        scope_resource_paths: HashMap::new(),
        scope_value_paths: HashMap::new(),
        default_max_rows: None,
        principals,
        resource_scopes,
        coordinated_reads: None,
        independent_evidence: false,
        response_budgets: Vec::new(),
        task_authorization: None,
        action_authorization: None,
        catalog_workflows: None,
        adaptive_baselines: None,
        session_changes: None,
        campaign: None,
        prospective_scoring: None,
        canary_markers,
        canary_markers_upper,
        sensitive_egress_values,
        command_routes,
        agent_approval_routes: Vec::new(),
        restricted_prefixes: Vec::new(),
        immutable_fields: Vec::new(),
        allowed_body_fields: HashMap::new(),
        ownership_routes: Vec::new(),
        serialized_routes: Vec::new(),
        behavioral_envelope: None,
        role_envelopes: HashMap::new(),
        role_allowed_transitions: HashMap::new(),
        payload_fields: HashMap::new(),
        raw_text_fields: HashMap::new(),
        per_session_canaries: false,
        token_rules: Default::default(),
        twin_routes: Vec::new(),
        identity_headers: Default::default(),
        sha256: String::new(),
        hmac_sig: String::new(),
        ed25519_sig: String::new(),
        ed25519_verified: false,
    };
    cfg.sha256 = sha256_hex(cfg.canonical_unsigned_json().as_bytes());
    cfg
}

/// Wall-clock seconds, for tests that mint short-lived tokens.
pub fn unix_now() -> u64 {
    use crate::clock::Clock;
    crate::clock::SystemClock.now_unix_secs() as u64
}
