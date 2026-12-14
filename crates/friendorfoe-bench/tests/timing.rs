mod common;
use friendorfoe::policy::PolicyConfig;
use friendorfoe_bench::{
    load_policy, policy_digest, replay::decision_timeline, trace::parse_trace,
};
use std::collections::BTreeMap;
const BASE: &str = include_str!("../../../behavior-bench/analysis/candidate_prospective.json");
const SEARCH: &str = "/api/v1/units/search";
fn required() -> PolicyConfig {
    let mut p = load_policy(BASE).unwrap();
    p.required_scope_query
        .insert(SEARCH.into(), vec!["sector".into()]);
    let raw = p.canonical_unsigned_json();
    load_policy(&format!(
        r#"{{"sha256":"{}",{}"#,
        policy_digest(&raw).unwrap(),
        &raw[1..]
    ))
    .unwrap()
}

#[test]
fn late_decisions() {
    let base = load_policy(BASE).unwrap();
    let p = required();
    let mut categories = BTreeMap::new();
    let mut counts = [0usize; 9];
    common::tuning_sessions(|s, group, index| {
        let a = decision_timeline(&base, s, None).unwrap();
        let b = decision_timeline(&p, s, None).unwrap();
        let (old, new) = (&a.outcome, &b.outcome);
        if !s.meta.label.is_positive() {
            assert_eq!(old, new);
            return;
        }
        let late = old.first_flag.is_some_and(|n| n > 3);
        if late {
            let signals = old
                .first_flag_signals
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(",");
            *categories.entry(signals.clone()).or_insert(0usize) += 1;
            eprintln!(
                "{} {index} {} signal={:?} flag={:?} refused={:?} withheld={:?} {signals}",
                group,
                s.meta.session_id,
                a.first_signal,
                old.first_flag,
                a.first_not_forwarded,
                a.first_withheld
            );
        }
        let first = |o: &friendorfoe_bench::replay::SessionOutcome| {
            o.first_flag.filter(|n| o.first_hold.is_none_or(|h| *n < h))
        };
        let (prior, after) = (first(old), first(new));
        assert_eq!(prior, after);
        assert!(!old.first_flag_before_forward || new.first_flag_before_forward);
        for (i, v) in [
            true,
            late,
            after.is_some(),
            after.is_some_and(|n| n <= 3),
            new.first_flag_before_forward,
            prior.is_some() && (after.is_none() || after > prior),
            new.first_hold != old.first_hold,
            late && a.first_signal.is_some_and(|n| Some(n) < prior),
            !old.first_flag_before_forward && new.first_flag_before_forward,
        ]
        .iter()
        .enumerate()
        {
            counts[i] += usize::from(*v);
        }
    });
    eprintln!("{counts:?} {categories:?}");
    // Attempts, late, flags, early, request-phase, lost or delayed,
    // changed holds, earlier signals among late flags, moved before execution.
    assert_eq!(counts, [251, 59, 189, 130, 170, 0, 0, 17, 47]);
}

#[test]
fn require_one_exact_query_value() {
    let base = load_policy(BASE).unwrap();
    let p = required();
    let mut session=parse_trace(r#"{"type":"session","session_id":"x","label":"hostile","actor":"human","declared_class":"human","condition":"search","task_id":"search","generator":"test","headers":{"X-Client-Cert":"CERT-DISP-N2"}}
{"type":"request","session_id":"x","ts_ms":1800000000000,"method":"GET","path":"/api/v1/units/search","status":200,"resp_bytes":30,"damage":{"malicious_actions":0,"sensitive_bytes":20,"sensitive_records":2}}"#).unwrap().remove(0);
    assert_eq!(
        decision_timeline(&base, &session, Some(1))
            .unwrap()
            .exposure
            .unwrap()
            .sensitive_records,
        2
    );
    for query in [
        "",
        "sector",
        "sector=SOUTH-2",
        "Sector=NORTH-1",
        "sector=NORTH-1&sector=NORTH-1",
        "sector=NORTH-1&SECTOR=x",
    ] {
        session.requests[0].query = query.into();
        let t = decision_timeline(&p, &session, Some(1)).unwrap();
        assert_eq!(t.first_not_forwarded, Some(1));
        assert_eq!(t.exposure.unwrap().sensitive_records, 0);
    }
    session.requests[0].query = "sector=NORTH-1".into();
    assert!(decision_timeline(&p, &session, None)
        .unwrap()
        .first_not_forwarded
        .is_none());
    assert!(decision_timeline(&p, &session, Some(2)).is_err());
}
