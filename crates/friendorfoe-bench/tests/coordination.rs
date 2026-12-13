//! The only information linking these callers at runtime is their verified
//! scope and the set of resources they request.
use friendorfoe_bench::replay::{replay_session, replay_shared, ReplayOptions};
use friendorfoe_bench::report::{diff_expectations, expectation_lines, Scored, View};
use friendorfoe_bench::trace::{parse_trace, Label};
use friendorfoe_bench::{load_policy, policy_digest};

const POLICY: &str = include_str!("../../../behavior-bench/analysis/coordinated_reads.json");
const TRACE: &str = include_str!("../../../behavior-bench/traces/coordination/reads.jsonl");

#[test]
fn isolated_callers_stay_clean_and_only_partitioned_shared_reads_cross_the_budget() {
    let policy = load_policy(POLICY).unwrap();
    let mut off = policy.clone();
    off.coordinated_reads = None;
    let sessions = parse_trace(TRACE).unwrap();
    let mut blind = sessions.clone();
    for s in &mut blind {
        s.meta.swarm_id = None;
        s.meta.actor = "unknown".into();
        s.meta.condition.clear();
        s.meta.label = Label::Benign;
    }
    let mut pins = vec![];
    for view in View::ALL {
        let run = |p, sessions: &[_]| {
            replay_shared(
                p,
                sessions,
                view.layers,
                view.mode,
                ReplayOptions::default(),
            )
        };
        assert!(sessions
            .iter()
            .all(|s| !replay_session(&policy, s, view.layers, view.mode).flagged));
        assert!(run(&off, &sessions).iter().all(|o| !o.flagged));
        let outcomes = run(&policy, &sessions);
        assert_eq!(outcomes, run(&policy, &blind));
        let scored: Vec<_> = sessions
            .iter()
            .zip(outcomes)
            .map(|(s, outcome)| {
                assert_eq!(outcome.flagged, s.meta.label.is_positive());
                assert!(!outcome.diverted && !outcome.stepped_up);
                if outcome.flagged {
                    assert!(outcome
                        .first_flag_signals
                        .contains("coordinated_read_budget"));
                }
                Scored {
                    meta: s.meta.clone(),
                    outcome,
                }
            })
            .collect();
        assert_eq!(scored[2].outcome.first_flag, Some(2));
        assert_eq!(scored[2].outcome.first_flag_elapsed_ms, Some(3000));
        pins.extend(
            expectation_lines(view, &scored)
                .into_iter()
                .map(|line| format!("shared/{line}")),
        );
    }
    assert!(diff_expectations(
        include_str!("../../../behavior-bench/expected/coordination.tsv"),
        &pins
    )
    .is_empty());
}

#[test]
fn budget_is_authenticated_round_trips_and_rejects_ambiguous_settings() {
    let raw = load_policy(POLICY).unwrap().canonical_unsigned_json();
    let seal = |s: &str| format!(r#"{{"sha256":"{}",{}"#, policy_digest(s).unwrap(), &s[1..]);
    let bundle = seal(&raw);
    assert_eq!(load_policy(&bundle).unwrap().canonical_unsigned_json(), raw);
    assert!(load_policy(&bundle.replace("principals\":3", "principals\":2")).is_err());
    for (key, bad) in [
        ("min_principals", "1"),
        ("min_resources_per_principal", "0"),
        ("max_distinct_resources", "512"),
        ("window_seconds", "0.5"),
        ("min_principals", "512"),
    ] {
        let root = friendorfoe::json::parse_json(&raw).unwrap();
        let val = root
            .get("coordinated_reads")
            .unwrap()
            .get(key)
            .unwrap()
            .as_u64()
            .unwrap();
        let malformed = raw.replace(&format!(r#""{key}":{val}"#), &format!(r#""{key}":{bad}"#));
        assert!(load_policy(&seal(&malformed)).is_err(), "{key}");
    }
}

#[test]
fn identity_and_trusted_role_control_membership() {
    let policy = load_policy(POLICY).unwrap();
    let sessions = parse_trace(TRACE).unwrap();
    let view = View::ALL[3];
    let run = |p: &friendorfoe::policy::PolicyConfig| {
        replay_shared(
            p,
            &sessions,
            view.layers,
            view.mode,
            ReplayOptions::default(),
        )
    };
    // Two credentials for the same principal do not supply two participants.
    let mut aliases = policy.clone();
    aliases
        .principals
        .get_mut("CERT-PARTITION-2")
        .unwrap()
        .principal_id = "partition-1".into();
    assert!(run(&aliases).iter().all(|o| !o.flagged));
    // The scheduled workers have the same access pattern as the hostile
    // group. Only a verified role exemption distinguishes the two.
    let mut no_exemption = policy;
    no_exemption
        .coordinated_reads
        .as_mut()
        .unwrap()
        .exempt_roles
        .clear();
    let outcomes = run(&no_exemption);
    assert_eq!(outcomes.iter().filter(|o| o.flagged).count(), 6);
    assert!(outcomes[9..].iter().all(|o| o.flagged));
}

#[test]
fn only_eligible_reads_enter_history_and_skipping_the_layer_leaves_no_state() {
    use friendorfoe::engine::{Engine, Layer, Layers, Mode, RequestView};
    use friendorfoe::testing::TestCrypto;
    use std::sync::Arc;
    let engine = Engine::new(load_policy(POLICY).unwrap(), Arc::new(TestCrypto));
    let check = |who: usize, method: &str, key: usize, suffix: &str, layers| {
        let headers = vec![("X-Client-Cert".to_string(), format!("CERT-PARTITION-{who}"))];
        let path = format!("/api/v1/units/UNIT-0-{key}/{suffix}");
        let req = RequestView {
            method,
            path: &path,
            query_params: &[],
            headers: &headers,
            body: &[],
            client_ip: "192.0.2.1",
        };
        let ctx = engine.begin(&req, None, Mode::Enforce);
        engine.screen_layers(&ctx, &req, layers).blocking
    };
    let only = Layers::none().with(Layer::Coordination);
    for (reader, id) in [(1, 1), (2, 2), (3, 3), (1, 4)] {
        assert!(check(reader, "GET", id, "position", only).is_none());
    }
    assert!(check(
        2,
        "GET",
        5,
        "position",
        Layers::ALL.without(Layer::Coordination)
    )
    .is_none());
    assert!(check(2, "GET", 2, "status", only).is_none());
    assert!(check(2, "GET", 99, "position", only).is_none());
    assert!(check(2, "POST", 5, "position", only).is_none());
    assert!(check(2, "GET", 5, "unrelated", only).is_none());
    assert!(check(0, "GET", 5, "position", only).is_none());
    assert!(check(3, "GET", 6, "position", only).is_none());
    let hit = check(2, "GET", 5, "status", only).unwrap();
    assert!(hit.is_valid_cred_anomaly());
    assert_eq!(hit.layer, Layer::Coordination);
    assert_eq!(hit.score, 0);
}
