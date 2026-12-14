use super::*;

fn step_up_envelope() -> BehavioralEnvelope {
    BehavioralEnvelope {
        enabled: true,
        step_up_threshold: 30,
        step_up_ttl_seconds: 300,
        ..BehavioralEnvelope::default()
    }
}

#[test]
fn a_step_up_is_due_between_the_threshold_and_a_shunt() {
    let env = step_up_envelope();
    let mut scorer = BehavioralScorer::new();
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1000.0)),
        None
    );
    scorer.record_signal("s", "probe", 29, true, Some(1000.0));
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1000.0)),
        None
    );
    scorer.record_signal("s", "probe", 1, true, Some(1000.0));
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1000.0)),
        Some(30)
    );
    // The score leaves the window and the step-up with it.
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1031.0)),
        None
    );
    // A shunted session is diverted, not challenged.
    scorer.record_signal("s", "probe", 60, true, Some(1040.0));
    assert!(scorer.is_shunted("s", Some(1040.0)));
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1040.0)),
        None
    );

    let mut off = step_up_envelope();
    off.step_up_threshold = 0;
    let mut disabled = step_up_envelope();
    disabled.enabled = false;
    let mut scorer = BehavioralScorer::new();
    scorer.record_signal("s", "probe", 40, true, Some(1000.0));
    assert_eq!(
        scorer.step_up_due("s", &off, true, false, Some(1000.0)),
        None
    );
    assert_eq!(
        scorer.step_up_due("s", &disabled, true, false, Some(1000.0)),
        None
    );
}

#[test]
fn observing_judges_a_step_up_on_the_shadow_ledger() {
    let env = step_up_envelope();
    let mut scorer = BehavioralScorer::new();
    scorer.record_shadow_signal("s", "probe", 40, true, Some(1000.0));
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1000.0)),
        None
    );
    assert_eq!(
        scorer.step_up_due("s", &env, false, false, Some(1000.0)),
        Some(40)
    );
    assert_eq!(scorer.get_score("s", Some(1000.0)), 0);
    // A session enforcing would have shunted would be diverted instead.
    scorer.record_shadow_signal("s", "probe", 40, true, Some(1001.0));
    assert!(scorer.would_shunt("s", Some(1001.0)));
    assert_eq!(
        scorer.step_up_due("s", &env, false, false, Some(1001.0)),
        None
    );
}

fn proof(iat: u64, challenge: Option<&str>) -> StepUpProof {
    StepUpProof {
        sub: "p".to_string(),
        iat,
        exp: iat + 60,
        acr: None,
        challenge: challenge.map(str::to_string),
        action: None,
    }
}

/// Resolve a due write for session `s` on the real ledger.
fn resolve(
    scorer: &mut BehavioralScorer,
    now: f64,
    action: Option<&str>,
    proof: Option<&StepUpProof>,
) -> StepUpResolution {
    scorer.resolve_step_up(StepUpAttempt {
        session_hash: "s",
        envelope: &step_up_envelope(),
        enforce: true,
        now,
        action,
        proof,
        issue: true,
    })
}

fn challenge_of(resolution: StepUpResolution) -> String {
    match resolution {
        StepUpResolution::Held {
            challenge: Some(id),
        } => id,
        other => panic!("expected a challenge, got {other:?}"),
    }
}

const HELD: StepUpResolution = StepUpResolution::Held { challenge: None };

#[test]
fn a_presence_proof_covers_the_ttl_and_leaves_the_score_alone() {
    let env = step_up_envelope();
    let mut scorer = BehavioralScorer::new();
    scorer.record_signal("s", "probe", 40, true, Some(1000.0));
    assert_eq!(resolve(&mut scorer, 1000.0, None, None), HELD);
    assert_eq!(
        resolve(&mut scorer, 1000.0, None, Some(&proof(1000, None))),
        StepUpResolution::Passed
    );
    assert_eq!(scorer.get_score("s", Some(1000.0)), 40);
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1000.0)),
        None
    );
    assert_eq!(
        scorer.step_up_due("other", &env, true, false, Some(1000.0)),
        None
    );
    // The shadow ledger saw no proof.
    assert_eq!(
        scorer.step_up_due("s", &env, false, false, Some(1000.0)),
        Some(40)
    );

    // Still suspicious just inside the TTL: covered. At the TTL: asked again.
    scorer.record_signal("s", "probe", 40, true, Some(1299.0));
    assert!(scorer.has_user_presence("s", 300, Some(1299.0)));
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1299.0)),
        None
    );
    assert!(!scorer.has_user_presence("s", 300, Some(1300.0)));
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1300.0)),
        Some(40)
    );
    // A TTL beyond the cap is read as the cap.
    assert!(!scorer.has_user_presence(
        "s",
        u64::MAX,
        Some(1000.0 + MAX_STEP_UP_TTL_SECONDS as f64)
    ));
}

#[test]
fn the_grace_window_never_covers_a_high_impact_write() {
    let env = step_up_envelope();
    let mut scorer = BehavioralScorer::new();
    scorer.record_signal("s", "probe", 40, true, Some(1000.0));
    resolve(&mut scorer, 1000.0, None, Some(&proof(1000, None)));
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1001.0)),
        None
    );
    assert_eq!(
        scorer.step_up_due("s", &env, true, true, Some(1001.0)),
        Some(40)
    );
}

#[test]
fn the_grace_window_runs_from_the_proof_iat_so_a_replay_adds_nothing() {
    let mut scorer = BehavioralScorer::new();
    let shown = proof(1000, None);
    resolve(&mut scorer, 1010.0, None, Some(&shown));
    resolve(&mut scorer, 1050.0, None, Some(&shown));
    assert!(scorer.has_user_presence("s", 300, Some(1299.0)));
    assert!(!scorer.has_user_presence("s", 300, Some(1300.0)));
    // A proof dated ahead of the clock counts from now, not from later.
    let mut scorer = BehavioralScorer::new();
    resolve(&mut scorer, 1000.0, None, Some(&proof(1030, None)));
    assert!(!scorer.has_user_presence("s", 300, Some(1300.0)));
}

#[test]
fn a_challenge_is_answered_once_by_a_proof_that_names_it() {
    let mut scorer = BehavioralScorer::new();
    let id = challenge_of(resolve(&mut scorer, 1000.0, Some("act-a"), None));
    assert_eq!(id.len(), 64);
    // Asking again for the same action returns the same challenge.
    assert_eq!(
        challenge_of(resolve(&mut scorer, 1005.0, Some("act-a"), None)),
        id
    );
    // A proof that names nothing, or another challenge, does not answer it.
    for wrong in [proof(1005, None), proof(1005, Some("someone-else"))] {
        assert_eq!(
            challenge_of(resolve(&mut scorer, 1005.0, Some("act-a"), Some(&wrong))),
            id
        );
    }
    // Nor does this challenge answer for another action.
    let bound = proof(1005, Some(&id));
    let other = challenge_of(resolve(&mut scorer, 1006.0, Some("act-b"), Some(&bound)));
    assert_ne!(other, id);

    assert_eq!(
        resolve(&mut scorer, 1007.0, Some("act-a"), Some(&bound)),
        StepUpResolution::Passed
    );
    // Shown again it finds nothing to answer: a new challenge.
    let again = challenge_of(resolve(&mut scorer, 1008.0, Some("act-a"), Some(&bound)));
    assert_ne!(again, id);
    // And once spent it does not open the low-impact window either.
    assert_eq!(resolve(&mut scorer, 1008.0, None, Some(&bound)), HELD);
    // Its first use did: the person was there.
    assert!(scorer.has_user_presence("s", 300, Some(1008.0)));
}

#[test]
fn a_challenge_expires_and_none_is_issued_to_a_caller_that_cannot_be_prompted() {
    let mut scorer = BehavioralScorer::new();
    let id = challenge_of(resolve(&mut scorer, 1000.0, Some("act-a"), None));
    // 120 seconds of proof lifetime plus 30 of slack.
    let late = proof(1149, Some(&id));
    assert_ne!(
        challenge_of(resolve(&mut scorer, 1150.0, Some("act-a"), Some(&late))),
        id,
        "the old challenge is gone, so a new one is issued"
    );

    let mut scorer = BehavioralScorer::new();
    let unprompted = scorer.resolve_step_up(StepUpAttempt {
        session_hash: "s",
        envelope: &step_up_envelope(),
        enforce: true,
        now: 1000.0,
        action: Some("act-a"),
        proof: None,
        issue: false,
    });
    assert_eq!(unprompted, HELD);
    assert!(scorer.step_up.sessions.is_empty(), "and nothing is kept");
    assert_eq!(resolve(&mut scorer, 1000.0, None, None), HELD);
    assert!(scorer.step_up.sessions.is_empty());
}

#[test]
fn the_shadow_ledger_keeps_its_own_proofs_and_challenges() {
    let env = step_up_envelope();
    let mut scorer = BehavioralScorer::new();
    let observed = |scorer: &mut BehavioralScorer, action, proof| {
        scorer.resolve_step_up(StepUpAttempt {
            session_hash: "s",
            envelope: &env,
            enforce: false,
            now: 1000.0,
            action,
            proof,
            issue: true,
        })
    };
    let id = challenge_of(observed(&mut scorer, Some("act-a"), None));
    let bound = proof(1000, Some(&id));
    // The real ledger never issued a challenge for it, so there the
    // proof answers nothing: the write is held.
    assert!(matches!(
        resolve(&mut scorer, 1000.0, Some("act-a"), Some(&bound)),
        StepUpResolution::Held { challenge: Some(_) }
    ));
    assert_eq!(
        observed(&mut scorer, Some("act-a"), Some(&bound)),
        StepUpResolution::Passed
    );
    assert!(!scorer.has_user_presence("s", 300, Some(1000.0)));
    assert!(scorer.shadow_step_up.has_presence("s", 300, 1000.0));
}

#[test]
fn pending_challenges_are_bounded_per_session() {
    let mut scorer = BehavioralScorer::new();
    let first = challenge_of(resolve(&mut scorer, 1000.0, Some("act-0"), None));
    for i in 1..=(MAX_PENDING_STEP_UP_CHALLENGES * 3) {
        let action = format!("act-{i}");
        challenge_of(resolve(&mut scorer, 1000.0, Some(&action), None));
    }
    let state = &scorer.step_up.sessions["s"];
    assert_eq!(state.pending.len(), MAX_PENDING_STEP_UP_CHALLENGES);
    // The oldest went first, so its proof no longer answers.
    assert_ne!(
        challenge_of(resolve(
            &mut scorer,
            1000.0,
            Some("act-0"),
            Some(&proof(1000, Some(&first)))
        )),
        first
    );
    // Answered challenges are remembered under the same cap.
    for i in 0..(MAX_PENDING_STEP_UP_CHALLENGES * 3) {
        let action = format!("again-{i}");
        let id = challenge_of(resolve(&mut scorer, 1000.0, Some(&action), None));
        let bound = proof(1000, Some(&id));
        assert_eq!(
            resolve(&mut scorer, 1000.0, Some(&action), Some(&bound)),
            StepUpResolution::Passed
        );
    }
    let state = &scorer.step_up.sessions["s"];
    assert!(state.consumed.len() <= MAX_PENDING_STEP_UP_CHALLENGES);
    assert!(state.pending.len() <= MAX_PENDING_STEP_UP_CHALLENGES);
}

#[test]
fn step_up_records_stay_bounded_and_are_pruned() {
    let envelope = step_up_envelope();
    let ask = |scorer: &mut BehavioralScorer, session: &str, now: f64| {
        scorer.resolve_step_up(StepUpAttempt {
            session_hash: session,
            envelope: &envelope,
            enforce: true,
            now,
            action: Some("act"),
            proof: None,
            issue: true,
        })
    };
    let mut scorer = BehavioralScorer::new();
    for i in 0..(MAX_TRACKED_SESSIONS + 10) {
        let _ = ask(&mut scorer, &format!("spray-{i}"), 1000.0 + i as f64);
    }
    assert!(scorer.step_up.sessions.len() <= MAX_TRACKED_SESSIONS);
    // The newest records are the ones kept.
    let newest = format!("spray-{}", MAX_TRACKED_SESSIONS + 9);
    assert!(scorer.step_up.sessions.contains_key(&newest));

    // Records older than any TTL go when the map next fills.
    let mut scorer = BehavioralScorer::new();
    for i in 0..MAX_TRACKED_SESSIONS {
        let _ = ask(&mut scorer, &format!("old-{i}"), 1000.0);
    }
    let _ = ask(
        &mut scorer,
        "fresh",
        2000.0 + MAX_STEP_UP_TTL_SECONDS as f64,
    );
    assert_eq!(scorer.step_up.sessions.len(), 1);
}
