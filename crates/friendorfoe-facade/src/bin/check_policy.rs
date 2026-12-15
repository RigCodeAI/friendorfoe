//! Inspect the effective controls of a draft or sealed policy without logging
//! identities, routes, secrets or signatures. Never authenticates a publisher.
use friendorfoe::error::PolicyError;
use friendorfoe::json::parse_json;
use friendorfoe::policy::{PolicyConfig, TokenRules};
use friendorfoe_facade::{seal_policy, Error, StandardCrypto};
use std::io::Read;
use std::process::ExitCode;

const USAGE: &str = "usage: check_policy <policy.json|->";

// Older domain parsers can include policy values in their errors. Only
// surface structural diagnostics with schema-owned paths and suggestions.
fn diagnostic(error: PolicyError) -> String {
    match error {
        PolicyError::DigestMismatch { .. } => {
            "policy digest mismatch: reseal the reviewed source before deploying".into()
        }
        PolicyError::Invalid(message)
            if message.starts_with("policy.")
                || message.starts_with("policy:")
                || message.starts_with("policy missing ") =>
        {
            message
        }
        PolicyError::Invalid(message) => {
            for section in [
                "response budget",
                "catalog",
                "task",
                "adaptive",
                "session_changes",
                "campaign",
                "prospective",
                "coordinated_reads",
                "principal",
                "scope",
            ] {
                if message.contains(section) {
                    return format!("invalid {section} configuration: check required fields, ranges and dependencies");
                }
            }
            "invalid policy: check required fields and limits".into()
        }
        _ => "invalid policy bundle".into(),
    }
}

fn inspect(raw: &str) -> Result<(), String> {
    let source = parse_json(raw).map_err(|_| "invalid policy JSON")?;
    let sealed = source.get("sha256").is_some();
    let draft;
    let input = if sealed {
        raw
    } else {
        if source.get("hmac_sig").is_some() || source.get("ed25519_sig").is_some() {
            return Err("signed policy missing sha256".into());
        }
        draft = seal_policy(raw, None).map_err(|e| match e {
            Error::Policy(e) => diagnostic(e),
            _ => "invalid policy".into(),
        })?;
        &draft
    };
    let p = PolicyConfig::from_json_str_with_secret(input, None, &StandardCrypto)
        .map_err(diagnostic)?;
    println!(
        "Valid policy shape. {} Signatures not verified.",
        if sealed {
            "Digest matched."
        } else {
            "Unsealed draft."
        }
    );
    println!("Configured controls (host mode, keys and traffic are not checked)");
    println!(
        "  principals={} resource_scopes={} default_max_rows={}",
        p.principals.len(),
        p.resource_scopes.len(),
        p.default_max_rows.map_or("off".into(), |n| n.to_string())
    );
    println!(
        "  principal_row_caps={} restricted_prefixes={} allowed_body_fields={} immutable_fields={}",
        p.principals
            .values()
            .filter(|principal| principal.max_rows > 0)
            .count(),
        p.restricted_prefixes.len(),
        p.allowed_body_fields.len(),
        p.immutable_fields.len()
    );
    println!("  payload_routes={}", p.payload_fields.len());
    println!(
        "  scoped_field_maps={} ownership_routes={} serialized_routes={}",
        p.scope_resource_paths.len()
            + p.scope_value_paths.len()
            + p.scope_resource_fields.len()
            + p.scope_value_fields.len()
            + p.required_scope_query.len(),
        p.ownership_routes.len(),
        p.serialized_routes.len()
    );
    println!(
        "  response_budgets={} sensitive_egress_groups={} canary_markers={}",
        p.response_budgets.len(),
        p.sensitive_egress_values.len(),
        p.canary_markers().len()
    );
    let envelope = p.behavioral_envelope.as_ref().filter(|e| e.enabled);
    let active = || {
        envelope
            .into_iter()
            .chain(p.role_envelopes.values().filter(|e| e.enabled))
    };
    let approvals = active().any(|e| e.step_up_threshold > 0 || !e.approval_routes.is_empty());
    for (name, enabled) in [
        ("scope_route_prefix", !p.scope_route_prefix.is_empty()),
        (
            "role_allowed_transitions",
            !p.role_allowed_transitions.is_empty(),
        ),
        (
            "workflow_prerequisites",
            envelope.is_some_and(|e| {
                !e.workflow_prerequisites.is_empty() || !e.role_workflow_prerequisites.is_empty()
            }),
        ),
        ("behavioral_envelope", envelope.is_some()),
        (
            "role_envelopes",
            p.role_envelopes.values().any(|e| e.enabled),
        ),
        (
            "group_correlated_signals",
            active().any(|e| e.group_correlated_signals),
        ),
        (
            "long_horizon",
            active().any(|e| e.long_horizon.is_enabled()),
        ),
        ("step_up", approvals),
        ("per_session_canaries", p.per_session_canaries),
        ("coordinated_reads", p.coordinated_reads.is_some()),
        ("campaign", p.campaign.is_some()),
        ("action_authorization", p.action_authorization.is_some()),
        ("agent_approval_routes", !p.agent_approval_routes.is_empty()),
        ("task_authorization", p.task_authorization.is_some()),
        ("token_rules", p.token_rules != TokenRules::default()),
        ("catalog_workflows", p.catalog_workflows.is_some()),
        ("adaptive_baselines", p.adaptive_baselines.is_some()),
        ("session_changes", p.session_changes.is_some()),
        ("prospective_scoring", p.prospective_scoring.is_some()),
        ("independent_evidence", p.independent_evidence),
    ] {
        println!("  {name}={}", if enabled { "on" } else { "off" });
    }
    if p.prospective_scoring.is_some() && active().next().is_none() {
        println!("  WARNING: prospective_scoring requires an enabled behavioral or role envelope.");
    }
    if approvals {
        println!("  Step-up requires a host verification key and a trusted proof header.");
        if p.identity_headers.step_up_proof.is_empty() {
            println!("  WARNING: identity_headers.step_up_proof is empty. Callers cannot satisfy challenges.");
        }
    }
    if !p.agent_approval_routes.is_empty() {
        println!("  Agent writes on selected routes are denied without an independently approved action grant.");
    }
    if p.action_authorization.is_some() {
        println!("  Writes need a single-use action grant and an upstream If-Match check.");
    }
    if p.task_authorization.is_some() {
        println!("  Every request requires a task grant and a host-verified JWT.");
    }
    if p.per_session_canaries {
        println!("  Per-session canaries require a host key.");
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let mut args = std::env::args_os().skip(1);
    let file = args.next().filter(|_| args.next().is_none()).ok_or(USAGE)?;
    let raw = if file == "-" {
        let mut text = String::new();
        std::io::stdin().read_to_string(&mut text).map(|_| text)
    } else {
        std::fs::read_to_string(file)
    }
    .map_err(|e| format!("cannot read policy: {e}"))?;
    inspect(&raw)
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
