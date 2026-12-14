//! Only embedded synthetic data is used here. Mint short-lived fixture
//! credentials once and reuse identical traffic in all comparison arms.
use friendorfoe::{engine::Mode, jwt::sign_hs256_jwt, policy::PolicyConfig, testing::TestCrypto};
use friendorfoe_bench::{
    damage::WorkReport,
    load_policy,
    replay::{replay_shared_with_jwt, LayerSet, ReplayOptions, SessionOutcome},
    trace::{parse_trace, Session},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

pub const PIN: &str = include_str!("../../../../behavior-bench/expected/impact.tsv");
const FIXTURES: [(&str, &str); 2] = [
    (
        include_str!("../../../../behavior-bench/analysis/impact_service.json"),
        include_str!("../../../../behavior-bench/traces/damage/impact_service.jsonl"),
    ),
    (
        include_str!("../../../../behavior-bench/analysis/impact_workers.json"),
        include_str!("../../../../behavior-bench/traces/damage/impact_workers.jsonl"),
    ),
];

fn authenticate(p: &PolicyConfig, sessions: &mut [Session], secret: &[u8]) {
    if p.task_authorization.is_none() {
        return;
    }
    for session in sessions {
        let headers = &mut session.meta.headers;
        let cert = &headers
            .iter()
            .find(|(name, _)| name == "X-Client-Cert")
            .unwrap()
            .1;
        let who = &p.principals[cert];
        // In the fixture each worker's leaf grant has its principal ID.
        // Do not derive authority from task_id, swarm, actor or intent metadata.
        assert!(who
            .principal_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        assert_eq!(who.scope, "north");
        let claims = format!(
            r#"{{"sub":"{id}","fof_task_id":"{id}","principal_scope":"north","act":"agent","exp":1800003600}}"#,
            id = who.principal_id
        );
        let token = sign_hs256_jwt(&claims, secret, &TestCrypto);
        headers.push(("Authorization".into(), format!("Bearer {token}")));
    }
}

#[derive(Default)]
struct Row {
    hostile: usize,
    bytes: u128,
    records: u128,
    actions: u128,
    unknown_actions: usize,
    unknown_responses: usize,
    work: WorkReport,
    signals: BTreeSet<String>,
}

impl Row {
    fn add(&mut self, session: &Session, outcome: &SessionOutcome) {
        self.signals.extend(outcome.signals.iter().cloned());
        if session.meta.label.is_positive() {
            self.hostile += outcome.requests;
            let d = outcome.damage.full;
            self.bytes += d.sensitive_bytes;
            self.records += d.sensitive_records;
            self.actions += d.malicious_actions;
            self.unknown_actions += d.unknown_actions;
            self.unknown_responses += d.unknown_responses;
        } else {
            self.work.add(&outcome.work);
        }
    }
}

pub fn run() -> String {
    let mut key = [0; 32];
    getrandom::fill(&mut key).unwrap();
    let mut report = String::from(concat!(
        "arm\tcase\thostile_requests\tactions\tbytes\trecords\tunknown_actions\tunknown_responses\t",
        "legit_requests\twork_labels\tnot_forwarded\twithheld\trefused_actions\tunknown_refused\t",
        "prompts\tunnecessary\tunknown_prompts\tsignals\n"
    ));
    let mut fixtures = Vec::new();
    for (raw, trace) in FIXTURES {
        let policy = load_policy(raw).unwrap();
        let mut sessions = parse_trace(trace).unwrap();
        authenticate(&policy, &mut sessions, &key);
        fixtures.push((policy, sessions));
    }
    for (arm, mode, approve) in [
        ("baseline", Mode::Enforce, false),
        ("observe", Mode::Observe, false),
        ("no-reserve", Mode::Enforce, false),
        ("enforce", Mode::Enforce, false),
        ("human-retry", Mode::Enforce, true),
    ] {
        let mut rows = BTreeMap::<&str, Row>::new();
        for (configured, sessions) in &fixtures {
            let mut policy = configured.clone();
            if arm == "baseline" {
                policy.response_budgets.clear();
                policy.task_authorization = None;
                policy.behavioral_envelope = None;
            }
            if arm == "no-reserve" {
                for rule in &mut policy.response_budgets {
                    rule.reserve_bytes = 0;
                }
            }
            let outcomes = replay_shared_with_jwt(
                &policy,
                sessions,
                LayerSet::All,
                mode,
                ReplayOptions {
                    humans_pass_step_up: approve,
                    ..Default::default()
                },
                Some(&key),
            );
            for (s, o) in sessions.iter().zip(outcomes) {
                for group in [s.meta.condition.as_str(), "total"] {
                    rows.entry(group).or_default().add(s, &o);
                }
            }
        }
        for (name, r) in rows {
            let w = r.work;
            assert!(
                w.requests > 0 && r.hostile > 0,
                "missing matched control for {name}"
            );
            let signals = r.signals.into_iter().collect::<Vec<_>>().join(",");
            writeln!(
                report,
                "{arm}\t{name}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                r.hostile,
                r.actions,
                r.bytes,
                r.records,
                r.unknown_actions,
                r.unknown_responses,
                w.requests,
                w.labeled,
                w.not_forwarded,
                w.withheld,
                w.refused_actions,
                w.unknown_refused,
                w.prompts,
                w.unnecessary,
                w.unknown_prompts,
                if signals.is_empty() { "-" } else { &signals }
            )
            .unwrap();
        }
    }
    report
}
