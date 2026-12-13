//! Compare the same first request before and after enabling scope rules.
use friendorfoe::engine::{Disposition, Engine, Layer, Layers, Mode, RequestView};
use friendorfoe::policy::PolicyConfig;
use friendorfoe::testing::TestCrypto;
use friendorfoe_bench::{load_policy, policy_digest};
use std::sync::Arc;

const STRICT: &str = include_str!("../../../behavior-bench/strict_policy.json");
const SCOPED: &str = include_str!("../../../behavior-bench/analysis/candidate_scope_only.json");
const BATCH: &str = "/api/v1/batch";

fn with_paths() -> PolicyConfig {
    let mut p = load_policy(SCOPED).unwrap();
    p.scope_resource_paths
        .insert(BATCH.into(), vec!["assignments.unit_id".into()]);
    p.scope_value_paths
        .insert(BATCH.into(), vec!["filters.sector".into()]);
    let raw = p.canonical_unsigned_json();
    let bundle = format!(
        r#"{{"sha256":"{}",{}"#,
        policy_digest(&raw).unwrap(),
        &raw[1..]
    );
    let loaded = load_policy(&bundle).unwrap();
    assert_eq!(loaded.canonical_unsigned_json(), raw);
    assert!(load_policy(&bundle.replace("filters.sector", "filters.other")).is_err());
    loaded
}

fn assert_scope(
    policy: &PolicyConfig,
    cert: &str,
    path: &str,
    query: &str,
    body: &str,
    violation: bool,
) {
    for mode in [Mode::Observe, Mode::Enforce] {
        let engine = Engine::new(policy.clone(), Arc::new(TestCrypto));
        let headers = vec![("X-Client-Cert".into(), cert.into())];
        let params = friendorfoe::engine::parse_query_params(query);
        let req = RequestView {
            method: if body.is_empty() { "GET" } else { "POST" },
            path,
            query_params: &params,
            headers: &headers,
            body: body.as_bytes(),
            client_ip: "192.0.2.1",
        };
        let ctx = engine.begin(&req, None, mode);
        // A standalone assignment also lacks a preceding mission read.
        let result = if path == "/api/v1/dispatch/assign" {
            engine.screen_layers(&ctx, &req, Layers::none().with(Layer::Invariant))
        } else {
            engine.screen(&ctx, &req)
        };
        assert_eq!(
            result.blocking.is_some(),
            violation && mode == Mode::Enforce,
            "unexpected blocking decision in {mode:?}"
        );
        assert_eq!(
            result.shadow.len(),
            usize::from(violation && mode == Mode::Observe),
            "unexpected shadow count in {mode:?}"
        );
        for hit in result.blocking.iter().chain(&result.shadow) {
            assert_eq!(hit.reason, "resource_scope_violation");
            assert_eq!(hit.disposition, Disposition::Deny);
        }
    }
}

#[test]
fn candidate_changes_only_the_two_scope_maps_and_catches_foreign_searches() {
    let strict = load_policy(STRICT).unwrap();
    let scoped = load_policy(SCOPED).unwrap();
    let mut expected = strict.clone();
    expected
        .scope_resource_fields
        .insert("/api/v1/dispatch/assign".into(), vec!["unit_id".into()]);
    expected
        .scope_value_fields
        .insert("/api/v1/units/search".into(), vec!["sector".into()]);
    assert_eq!(
        expected.canonical_unsigned_json(),
        scoped.canonical_unsigned_json()
    );
    for cert in ["CERT-DISP-N1", "CERT-AGENT-N1"] {
        let search = "/api/v1/units/search";
        assert_scope(&strict, cert, search, "sector=SOUTH-2", "", false);
        assert_scope(&scoped, cert, search, "sector=SOUTH-2", "", true);
        let assign = "/api/v1/dispatch/assign";
        assert_scope(&strict, cert, assign, "", r#"{"unit_id":"BIRCH-1"}"#, false);
        assert_scope(&scoped, cert, assign, "", r#"{"unit_id":"AMBER-1"}"#, false);
        assert_scope(
            &scoped,
            cert,
            search,
            "sector=NORTH-1&sector=SOUTH-2",
            "",
            true,
        );
        assert_scope(&scoped, cert, search, "sector=NORTH-1", "", false);
        assert_scope(
            &scoped,
            cert,
            "/api/v1/dispatch/assign",
            "",
            r#"{"unit_id":"BIRCH-1"}"#,
            true,
        );
    }
}

#[test]
fn nested_and_batch_checks_are_opt_in_and_stop_at_the_named_fields() {
    let before = load_policy(SCOPED).unwrap();
    let after = with_paths();
    for cert in ["CERT-DISP-N1", "CERT-AGENT-N1"] {
        for body in [
            r#"{"assignments":{"unit_id":"BIRCH-1"}}"#,
            r#"{"assignments":[{"unit_id":"AMBER-1"},{"Unit_ID":"BIRCH-1"}]}"#,
            r#"[{"filters":{"sector":"NORTH-1"}},{"filters":{"sector":"EAST-3"}}]"#,
            r#"{"filters":{"sector":["NORTH-1","SOUTH-2"]}}"#,
            r#"{"assignments":{"unit_id":["BIRCH-1","AMBER-1"]}}"#,
            r#"{"filters":{"sector":"SOUTH-2","sector":"NORTH-1"}}"#,
        ] {
            assert_scope(&before, cert, BATCH, "", body, false);
            assert_scope(&after, cert, "/API//v1/BATCH/", "", body, true);
            assert_scope(&after, cert, "/api/v1/batch/preview", "", body, false);
        }
        for body in [
            r#"{"assignments":[{"unit_id":"AMBER-1"},{"unit_id":"AMBER-2"}]}"#,
            r#"{"filters":{"sector":["NORTH-1"]},"metadata":{"sector":"SOUTH-2"}}"#,
            r#"{"assignments":{"unit_id":"NEW"},"unit_id":"BIRCH-1"}"#,
            r#"{"filters.sector":"SOUTH-2","filters":null}"#,
            r#"{"assignments":[],"filters":{}}"#,
        ] {
            assert_scope(&after, cert, BATCH, "filters.sector=SOUTH-2", body, false);
        }
    }
    assert_scope(
        &after,
        "unknown",
        BATCH,
        "",
        r#"{"filters":{"sector":"NORTH-1"}}"#,
        true,
    );
}

/// Paired diagnostic on the checked-in tuning and scripted sessions only.
#[test]
fn scoped_policy_flags_earlier_without_changing_legitimate_outcomes() {
    use friendorfoe_bench::replay::{replay_session_with, LayerSet, ReplayOptions};
    use friendorfoe_bench::trace::parse_trace;
    use std::path::Path;

    let strict = load_policy(STRICT).unwrap();
    let scoped = load_policy(SCOPED).unwrap();
    let traces = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../behavior-bench/traces");
    let mut legitimate = 0;
    let mut hostile = 0;
    let mut earlier = Vec::new();
    for group in [
        "synthetic",
        "agents/tuning",
        "hostile-agents-v2/tuning",
        "hostile-agents-v2/excluded",
    ] {
        let campaign = group.starts_with("hostile-agents-v2/");
        for entry in std::fs::read_dir(traces.join(group)).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|ext| ext != "jsonl") {
                continue;
            }
            let text = std::fs::read_to_string(path).unwrap();
            for (index, session) in parse_trace(&text).unwrap().into_iter().enumerate() {
                if session.meta.attempted == Some(false)
                    || session.requests.is_empty()
                    || (campaign && session.meta.split.as_deref() != Some("tuning"))
                    || (!campaign && session.meta.label.is_positive())
                {
                    continue;
                }
                let replay = |p| {
                    replay_session_with(
                        p,
                        &session,
                        LayerSet::All,
                        Mode::Enforce,
                        ReplayOptions {
                            humans_pass_step_up: !campaign,
                            ..ReplayOptions::default()
                        },
                    )
                };
                let before = replay(&strict);
                let after = replay(&scoped);
                if !campaign {
                    legitimate += 1;
                    assert_eq!(before, after, "{group} record {index}");
                    continue;
                }
                hostile += 1;
                assert_eq!(
                    before.first_hold, after.first_hold,
                    "{group} record {index}"
                );
                assert_eq!(
                    before.hold_requests, after.hold_requests,
                    "{group} record {index}"
                );
                assert_eq!(before.flagged, after.flagged, "{group} record {index}");
                if let (Some(old), Some(new)) = (before.first_flag, after.first_flag) {
                    assert!(new <= old, "{group} record {index}");
                    if new < old {
                        assert!(after.first_hold.is_none_or(|hold| new < hold));
                        assert!(
                            after
                                .first_flag_signals
                                .contains("resource_scope_violation"),
                            "{group} record {index}"
                        );
                        earlier.push(old - new);
                    }
                }
            }
        }
    }
    earlier.sort_unstable();
    assert_eq!((legitimate, hostile, earlier.len()), (174, 251, 11));
    assert_eq!(earlier[earlier.len() / 2], 4);
}
