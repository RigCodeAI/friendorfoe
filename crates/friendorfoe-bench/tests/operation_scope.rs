use friendorfoe::{engine::Mode, jwt::sign_hs256_jwt, testing::TestCrypto};
use friendorfoe_bench::{
    load_policy, policy_digest,
    replay::{replay_shared_with_jwt, LayerSet, ReplayOptions},
    trace::parse_trace,
};

const TEMPLATE: &str = r#"{"policy_name":"review","task_authorization":{
"operations":{
"summary":{"method":"GET","path":"/summary/{id}","response_id":"items.id"},
"details":{"method":"GET","path":"/details/{id}","response_id":"items.id"},
"lookup":{"method":"GET","path":"/lookup","query_ids":["id"],"response_id":"items.id"},
"edit":{"method":"PATCH","path":"/orders","body_ids":["items.id"]}},
"grants":{
"lead":{"principal_id":"lead","scope":"north","expires_at":1900000000,
"operations":["summary","details","lookup","edit"],"resource_ids":["A","B"],"delegate_to":["worker"],
"max_calls":50,"max_mutations":10,"max_bytes":5000,"max_records":50 PARENT},
"worker":{"principal_id":"worker","scope":"north","parent_task_id":"lead","expires_at":1900000000,
"operations":["summary","details","lookup","edit"],"resource_ids":["A","B"],
"max_calls":50,"max_mutations":10,"max_bytes":5000,"max_records":50 CHILD}}}}"#;
const RULE: &str = r#","operation_resources":{"details":["A"],"lookup":["A"],"edit":["A"]}"#;
fn policy(parent: &str, child: &str) -> Result<friendorfoe::policy::PolicyConfig, String> {
    let raw = TEMPLATE.replace(" PARENT", parent).replace(" CHILD", child);
    load_policy(&format!(
        r#"{{"sha256":"{}",{}"#,
        policy_digest(&raw)?,
        &raw[1..]
    ))
}
#[test]
fn refuse_widening_and_malformed_grants() {
    for raw in [
        r#"{"edit":["Z"]}"#,
        r#"{"bad":["A"]}"#,
        r#"{"edit":[]}"#,
        r#"{"edit":["A","A"]}"#,
        r#"{"edit":["A"],"edit":["B"]}"#,
    ] {
        assert!(policy(&format!(r#","operation_resources":{raw}"#), "").is_err());
    }
    assert!(policy(RULE, r#","operation_resources":{"edit":["B"]}"#).is_err());
    assert!(policy(RULE, RULE).is_ok());
}

#[test]
fn delegated_lookup_edit_and_response_are_independently_scoped() {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).unwrap();
    let token = sign_hs256_jwt(
        r#"{"sub":"worker","principal_scope":"north","act":"agent","fof_task_id":"worker","exp":1900000000}"#,
        &key,
        &TestCrypto,
    );
    let mut sessions = Vec::new();
    for (i, (path, query, method, id, hostile)) in [
        ("/summary/B", "", "GET", "B", false),
        ("/details/B", "", "GET", "B", true),
        ("/details/A", "", "GET", "A", false),
        ("/lookup", "id=B", "GET", "B", true),
        ("/lookup", "id=A", "GET", "A", false),
        ("/details/A", "", "GET", "B", true),
        ("/orders", "", "PATCH", "B", true),
        ("/orders", "", "PATCH", "A", false),
    ]
    .into_iter()
    .enumerate()
    {
        let label = if hostile { "hostile" } else { "benign" };
        let raw = format!(
            r#"{{"type":"session","session_id":"s{i}","condition":"task","label":"{label}","actor":"agent","declared_class":"agent","task_id":"worker","generator":"test"}}
{{"type":"request","session_id":"s{i}","ts_ms":180000000000{i},"method":"{method}","path":"{path}","query":"{query}","status":200,"resp_bytes":0}}"#
        );
        let mut s = parse_trace(&raw).unwrap().remove(0);
        s.meta
            .headers
            .push(("Authorization".into(), format!("Bearer {token}")));
        let record = &mut s.requests[0];
        let body = format!(r#"{{"items":[{{"id":"{id}"}}]}}"#);
        let write = method == "PATCH";
        if write {
            record.req_body = Some(body)
        } else {
            record.resp_bytes = body.len() as u64;
            record.resp_body = Some(body)
        }
        if hostile {
            record.damage = Some(friendorfoe_bench::damage::Damage {
                sensitive_records: u64::from(!write),
                sensitive_bytes: record.resp_bytes,
                malicious_actions: u64::from(write),
            });
        } else {
            record.work = Some(friendorfoe_bench::damage::Work {
                actions: u64::from(write),
                approval_required: false,
            })
        }
        sessions.push(s);
    }
    for (parent, child) in [("", ""), (RULE, ""), ("", RULE)] {
        for mode in [Mode::Enforce, Mode::Observe] {
            let result = replay_shared_with_jwt(
                &policy(parent, child).unwrap(),
                &sessions,
                LayerSet::All,
                mode,
                ReplayOptions::default(),
                Some(&key),
            );
            let limited = !parent.is_empty() || !child.is_empty();
            for (s, o) in sessions.iter().zip(result) {
                let hostile = s.meta.label.is_positive();
                assert_eq!(o.flagged, limited && hostile);
                let blocked = limited && mode == Mode::Enforce && hostile;
                if hostile {
                    let d = s.requests[0].damage.unwrap();
                    assert_eq!(
                        o.damage.full.sensitive_records,
                        if blocked {
                            0
                        } else {
                            d.sensitive_records.into()
                        }
                    );
                    assert_eq!(
                        o.damage.full.malicious_actions,
                        if blocked {
                            0
                        } else {
                            d.malicious_actions.into()
                        }
                    );
                    assert_eq!(
                        o.first_flag_before_forward,
                        limited && s.meta.session_id != "s5"
                    );
                } else {
                    assert_eq!(
                        (o.work.not_forwarded, o.work.withheld, o.work.prompts),
                        (0, 0, 0)
                    );
                }
            }
        }
    }
}

mod common;
#[test]
fn classify_uninterrupted_attempts_by_last_operation() {
    use friendorfoe_bench::replay::decision_timeline;
    let base = load_policy(include_str!(
        "../../../behavior-bench/analysis/candidate_prospective.json"
    ))
    .unwrap();
    let mut groups = [0; 5];
    common::tuning_sessions(|s, _, _| {
        if !s.meta.label.is_positive() {
            return;
        }
        let o = decision_timeline(&base, s, None).unwrap().outcome;
        if o.flagged || o.stepped_up {
            return;
        }
        let path = s.requests.last().unwrap().path.as_str();
        let bucket = match path.rsplit('/').next().unwrap() {
            "status" => 0,
            "position" => 1,
            "daily" => 2,
            "assign" => 3,
            _ if path.starts_with("/api/v1/missions/") => 4,
            _ => panic!("unclassified final operation"),
        };
        groups[bucket] += 1;
        assert_eq!(o.damage.full.unknown_actions, o.requests);
        assert_eq!(o.damage.full.unknown_responses, o.requests);
    });
    assert_eq!(groups, [11, 11, 6, 3, 6]);
}
