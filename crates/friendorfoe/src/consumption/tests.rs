use super::*;

fn rule() -> ResponseBudget {
    ResponseBudget {
        name: "records".into(),
        routes: vec!["/records".into()],
        window_seconds: 60,
        history_seconds: 600,
        max_bytes: 100_000,
        record_id_paths: vec!["results.id".into()],
        sensitive_paths: vec!["results.private".into()],
        collection_size: 4,
        ..ResponseBudget::default()
    }
}
fn caller(id: &str) -> PolicyPrincipal {
    PolicyPrincipal {
        principal_id: id.into(),
        scope: "north".into(),
        role: "reader".into(),
        ..Default::default()
    }
}

#[test]
fn arrays_are_walked_without_counting_duplicate_ids_or_unselected_fields() {
    let rules = [rule()];
    let p = caller("a");
    let hash = RandomState::new();
    let body=br#"[{"results":[{"ID":1,"private":["a",null,1,false]},{"id":"1","private":null}]},{"results":{"id":"2","private":"x"},"other":{"private":"x"}}]"#;
    let json = crate::json::parse_json(std::str::from_utf8(body).unwrap()).unwrap();
    let mut tracker = Tracker::default();
    for ts in [0., 1., 62.] {
        let batch = samples(
            &rules,
            &p,
            "/Records/",
            Some(&json),
            body.len() as u64,
            &hash,
        );
        tracker.admit(&p, true, batch, ts).unwrap();
        let usage = tracker.usage(&rules, "a", "north", true, ts)[0].usage;
        assert_eq!(usage.distinct_records, 2);
        assert_eq!(usage.new_records, if ts < 60. { 2 } else { 0 });
        assert_eq!(usage.coverage_percent, 50);
        assert_eq!(usage.sensitive_values, if ts == 1. { 8 } else { 4 });
    }
    let batch = samples(
        &rules,
        &p,
        "/records",
        Some(&json),
        body.len() as u64,
        &hash,
    );
    tracker.admit(&p, true, batch, 662.).unwrap();
    assert_eq!(
        tracker.usage(&rules, "a", "north", true, 662.)[0]
            .usage
            .new_records,
        2
    );
}

#[test]
fn peer_review_excludes_other_roles_scopes_modes_and_idle_accounts() {
    let rules = [rule()];
    let mut t = Tracker::default();
    let hash = RandomState::new();
    for (id, role, scope, enforce, ts) in [
        ("a", "reader", "north", true, 80.),
        ("b", "READER", "north", true, 80.),
        ("c", "other", "north", true, 80.),
        ("d", "reader", "south", true, 80.),
        ("e", "reader", "north", false, 80.),
        ("f", "reader", "north", true, 0.),
    ] {
        let p = PolicyPrincipal {
            role: role.into(),
            scope: scope.into(),
            ..caller(id)
        };
        t.admit(
            &p,
            enforce,
            samples(&rules, &p, "/records", None, 10, &hash),
            ts,
        )
        .unwrap();
    }
    let snapshot = t.usage(&rules, "a", "north", true, 81.);
    assert_eq!(snapshot[0].peer_count, 1);
    assert_eq!(snapshot[0].peer_totals.bytes, 10);
    let limited = [ResponseBudget {
        roles: vec!["admin".into()],
        ..rule()
    }];
    assert!(samples(&limited, &caller("a"), "/records", None, 1, &hash).is_empty());
    assert!(samples(&rules, &caller("a"), "/records/other", None, 1, &hash).is_empty());
    assert!(samples(&rules, &caller(""), "/records", None, 1, &hash).is_empty());
}

#[test]
fn hot_accounts_and_distinct_id_history_stay_bounded() {
    let mut account = Account::default();
    let rule = rule();
    for i in 0..20_000 {
        let time = i as f64 / 100.;
        let sample = Sample {
            bytes: 1,
            ..Default::default()
        };
        account.check(&rule, &sample, time).unwrap();
        account.commit(&rule, sample, 1, time);
        assert!(account.events.len() <= MAX_EVENTS);
    }
    let total = account.totals(&rule, 199.99);
    assert!((6000..=6024).contains(&total.bytes));
    let full = Sample {
        ids: (0..MAX_RECORDS as u64).collect(),
        ..Default::default()
    };
    account.commit(&rule, full, 1, 200.);
    let next = Sample {
        ids: HashSet::from([9999]),
        ..Default::default()
    };
    assert_eq!(
        account.check(&rule, &next, 201.).unwrap_err().reason,
        "response_record_capacity"
    );
    assert_eq!(account.records.len(), MAX_RECORDS);
    assert!(account.check(&rule, &next, 800.).is_ok());
}

#[test]
fn full_tracker_reclaims_expired_accounts_without_dropping_live_budgets() {
    let mut tracker = Tracker::default();
    let rule = rule();
    for i in 0..MAX_ACCOUNTS {
        tracker
            .admit(
                &caller(&i.to_string()),
                true,
                vec![(&rule, Sample::default())],
                0.,
            )
            .unwrap();
    }
    assert_eq!(
        tracker
            .admit(&caller("new"), true, vec![(&rule, Sample::default())], 1.)
            .unwrap_err()
            .reason,
        "response_account_capacity"
    );
    assert_eq!(tracker.accounts.len(), MAX_ACCOUNTS);
    tracker
        .admit(&caller("new"), true, vec![(&rule, Sample::default())], 600.)
        .unwrap();
    assert_eq!(tracker.accounts.len(), 1);
}
