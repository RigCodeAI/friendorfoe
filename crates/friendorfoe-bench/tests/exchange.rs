use friendorfoe::engine::{Engine, Layer, Mode, RequestView};
use friendorfoe::exchange::{ExchangeConfig, ExchangeError};
use friendorfoe::testing::TestCrypto;
use friendorfoe_bench::{load_policy, replay::ReplayClock};
use std::sync::Arc;

const POLICY: &str = include_str!("../../../behavior-bench/analysis/independent_evidence.json");
fn config(sender: u64, key: [u8; 32]) -> ExchangeConfig {
    ExchangeConfig {
        sender,
        key,
        generation: 12,
    }
}
fn key() -> [u8; 32] {
    let mut k = [0; 32];
    getrandom::fill(&mut k).unwrap();
    k
}
fn replica(config: ExchangeConfig, clock: &Arc<ReplayClock>) -> Engine {
    let mut engine = Engine::with_clock(
        load_policy(POLICY).unwrap(),
        Arc::new(TestCrypto),
        clock.clone(),
    );
    engine.enable_exchange(config).unwrap();
    engine
}
fn req<'a>(headers: &'a [(String, String)], path: &'a str) -> RequestView<'a> {
    RequestView {
        method: "GET",
        path,
        query_params: &[],
        headers,
        body: b"",
        client_ip: "192.0.2.1",
    }
}
fn frames(e: &Engine) -> Vec<Vec<u8>> {
    let batch = e.drain_exchange().unwrap();
    assert_eq!(batch.dropped, 0);
    batch.frames
}

#[test]
fn authenticated_fresh_ordered_frames_only_and_no_raw_request_fields() {
    use ExchangeError::*;
    let clock = Arc::new(ReplayClock::default());
    clock.set_ms(45000);
    let secret = key();
    let a = replica(config(1, secret), &clock);
    let b = replica(config(2, secret), &clock);
    let headers = [("X-Client-Cert".into(), "CERT-COMBINED-1".into())];
    for path in ["/units/U-0-1/status", "/units/U-0-2/status"] {
        let r = req(&headers, path);
        let ctx = a.begin(&r, None, Mode::Enforce);
        assert!(a.screen(&ctx, &r).blocking.is_none());
    }
    let events = frames(&a);
    assert_eq!(events.len(), 2);
    let frame = &events[1];
    for text in [
        "CERT-COMBINED-1",
        "combined-1",
        "area-0",
        "U-0-2",
        "/status",
    ] {
        assert!(!frame.windows(text.len()).any(|w| w == text.as_bytes()));
    }
    let apply = |e: &Engine, f: &[u8]| e.apply_exchange(f, Mode::Enforce);
    assert_eq!(apply(&a, frame), Err(Loopback));
    assert_eq!(
        apply(&replica(config(3, key()), &clock), frame),
        Err(Authentication)
    );
    let mut wrong = config(3, secret);
    wrong.generation += 1;
    assert_eq!(apply(&replica(wrong, &clock), frame), Err(WrongGeneration));
    let mut p = load_policy(POLICY).unwrap();
    p.independent_evidence = false;
    let mut different = Engine::with_clock(p, Arc::new(TestCrypto), clock.clone());
    different.enable_exchange(config(3, secret)).unwrap();
    assert_eq!(apply(&different, frame), Err(Authentication));
    assert_eq!(b.apply_exchange(frame, Mode::Observe), Err(WrongMode));
    for i in 0..frame.len() {
        assert_eq!(apply(&b, &frame[..i]), Err(InvalidFrame));
        let mut broken = frame.clone();
        broken[i] ^= 1;
        assert!(apply(&b, &broken).is_err());
    }
    clock.set_ms(44999);
    assert_eq!(apply(&b, frame), Err(Future));
    clock.set_ms(75001);
    assert_eq!(apply(&b, frame), Err(Expired));
    clock.set_ms(45001);
    let receipt = apply(&b, frame).unwrap();
    assert_eq!(
        (receipt.sender, receipt.sequence, receipt.missed),
        (1, 2, 1)
    );
    assert_eq!(apply(&b, frame), Err(Replay));
    assert_eq!(apply(&b, &events[0]), Err(Replay));
    assert!(frames(&b).is_empty());
    b.replace_policy(load_policy(POLICY).unwrap());
    assert_eq!(apply(&b, frame), Err(Disabled));
    assert_eq!(b.drain_exchange().unwrap_err(), Disabled);
}

#[test]
fn distributed_scores_preserve_category_time_and_shadow_isolation() {
    for mode in [Mode::Enforce, Mode::Observe] {
        let clock = Arc::new(ReplayClock::default());
        let secret = key();
        let a = replica(config(1, secret), &clock);
        let b = replica(config(2, secret), &clock);
        let headers = [("X-Client-Cert".into(), "CERT-COMBINED-1".into())];
        let outside = req(&headers, "/units/U-1-0/status");
        let ctx = a.begin(&outside, None, mode);
        let id = ctx.session_hash.as_str();
        let _ = a.screen(&ctx, &outside);
        let first = frames(&a);
        assert_eq!(first.len(), 1);
        clock.set_ms(10000);
        let ctx2 = b.begin(&outside, None, mode);
        let _ = b.screen(&ctx2, &outside);
        b.apply_exchange(&first[0], mode).unwrap();
        assert_eq!(b.session_evidence(id, mode).total(), 40);
        assert_eq!(b.session_evidence(id, mode).authorization, 40);
        assert_eq!(frames(&b).len(), 1);
        for i in 0..4 {
            let path = format!("/jobs/{i}");
            let r = req(&headers, &path);
            let c = a.begin(&r, None, mode);
            let _ = a.screen(&c, &r);
            let _ = a.evaluate_response(&c, &r, 200, b"");
        }
        for frame in frames(&a) {
            b.apply_exchange(&frame, mode).unwrap();
        }
        let evidence = b.session_evidence(id, mode);
        assert_eq!((evidence.collection, evidence.total()), (40, 80));
        let check = req(&headers, "/health");
        let verdict = b.screen(&b.begin(&check, None, mode), &check);
        assert_eq!(
            verdict
                .blocking
                .iter()
                .chain(&verdict.shadow)
                .next()
                .unwrap()
                .layer,
            Layer::StickyShunt
        );
        if mode == Mode::Observe {
            assert!(verdict.blocking.is_none());
            assert_eq!(b.session_evidence(id, Mode::Enforce).total(), 0);
            assert!(!b.scorer().is_shunted(id, None));
        }
        clock.set_ms(40001);
        assert_eq!(b.session_evidence(id, mode).total(), 0);
        assert!(frames(&b).is_empty());
    }
}

#[test]
fn delivery_cannot_renew_a_diversion_or_merge_a_duplicate_twice() {
    let clock = Arc::new(ReplayClock::default());
    let secret = key();
    let a = replica(config(1, secret), &clock);
    let b = replica(config(2, secret), &clock);
    let id = "a".repeat(64);
    a.scorer().shunt_ttl = 10.;
    a.scorer().force_shunt(&id, None);
    let frame = frames(&a).pop().unwrap();
    clock.set_ms(9000);
    b.apply_exchange(&frame, Mode::Enforce).unwrap();
    assert!(b.scorer().is_shunted(&id, None));
    clock.set_ms(10000);
    assert!(!b.scorer().is_shunted(&id, None));
    a.scorer().record_signal(&id, "custom", 35, false, None);
    let frame = frames(&a).pop().unwrap();
    std::thread::scope(|s| {
        let workers: Vec<_> = (0..8)
            .map(|_| s.spawn(|| b.apply_exchange(&frame, Mode::Enforce)))
            .collect();
        assert_eq!(
            workers
                .into_iter()
                .map(|w| w.join().unwrap())
                .filter(Result::is_ok)
                .count(),
            1
        );
    });
    assert_eq!(b.session_evidence(&id, Mode::Enforce).total(), 35);
    clock.set_ms(40001);
    assert_eq!(b.session_evidence(&id, Mode::Enforce).total(), 0);
    clock.set_ms(70001);
    assert_eq!(
        b.apply_exchange(&frame, Mode::Enforce),
        Err(ExchangeError::Expired)
    );
}

#[test]
fn overflow_is_reported_and_modes_have_separate_sequences() {
    let clock = Arc::new(ReplayClock::default());
    let secret = key();
    let a = replica(config(1, secret), &clock);
    let b = replica(config(2, secret), &clock);
    let id = "b".repeat(64);
    for _ in 0..4097 {
        a.scorer().force_shadow_shunt(&id, None);
    }
    a.scorer().force_shunt(&id, None);
    let batch = a.drain_exchange().unwrap();
    assert_eq!((batch.frames.len(), batch.dropped), (4096, 2));
    assert_eq!(
        b.apply_exchange(&batch.frames[0], Mode::Observe)
            .unwrap()
            .missed,
        2
    );
    assert_eq!(
        b.apply_exchange(batch.frames.last().unwrap(), Mode::Enforce)
            .unwrap()
            .missed,
        0
    );
    assert!(frames(&a).is_empty());
}

#[test]
fn partial_scores_at_two_origins_divert_only_after_exchange() {
    let clock = Arc::new(ReplayClock::default());
    let secret = key();
    let a = replica(config(1, secret), &clock);
    let b = replica(config(2, secret), &clock);
    let id = "3".repeat(64);
    a.scorer().record_signal(&id, "one", 35, false, None);
    clock.set_ms(12000);
    b.scorer().record_signal(&id, "two", 30, false, None);
    assert!(!a.scorer().is_shunted(&id, None));
    assert!(!b.scorer().is_shunted(&id, None));
    b.apply_exchange(&frames(&a)[0], Mode::Enforce).unwrap();
    assert_eq!(b.session_evidence(&id, Mode::Enforce).total(), 65);
    assert!(b.scorer().is_shunted(&id, None));
    clock.set_ms(30001);
    assert_eq!(b.session_evidence(&id, Mode::Enforce).total(), 30);
    clock.set_ms(42001);
    assert_eq!(b.session_evidence(&id, Mode::Enforce).total(), 0);
}

#[test]
fn invalid_configuration_and_sender_capacity_fail_explicitly() {
    let clock = Arc::new(ReplayClock::default());
    let secret = key();
    let mut node = Engine::with_clock(
        load_policy(POLICY).unwrap(),
        Arc::new(TestCrypto),
        clock.clone(),
    );
    for conf in [
        config(0, secret),
        config(1, [0; 32]),
        ExchangeConfig {
            sender: 1,
            generation: 0,
            key: secret,
        },
    ] {
        assert_eq!(
            node.enable_exchange(conf),
            Err(ExchangeError::InvalidConfig)
        );
    }
    node.enable_exchange(config(1, secret)).unwrap();
    assert_eq!(
        node.enable_exchange(config(2, secret)),
        Err(ExchangeError::InvalidConfig)
    );
    let id = "9".repeat(64);
    for sender in 2..=258 {
        let other = replica(config(sender, secret), &clock);
        other.scorer().force_shunt(&id, None);
        let result = node.apply_exchange(&frames(&other)[0], Mode::Enforce);
        if sender == 258 {
            assert_eq!(result, Err(ExchangeError::SenderCapacity));
        } else {
            assert!(result.is_ok());
        }
    }
}

#[test]
fn late_frames_do_not_create_a_reversed_workflow() {
    let clock = Arc::new(ReplayClock::default());
    let secret = key();
    let make = |sender| {
        let mut e = Engine::with_clock(
            load_policy(include_str!(
                "../../../behavior-bench/analysis/campaign.json"
            ))
            .unwrap(),
            Arc::new(TestCrypto),
            clock.clone(),
        );
        e.enable_exchange(config(sender, secret)).unwrap();
        e
    };
    let a = make(1);
    let b = make(2);
    let read = |e: &Engine, id, n, suffix: &str| {
        let headers = [("X-Client-Cert".into(), format!("CERT-FAST-{id}"))];
        let path = format!("/api/v1/units/UNIT-0-{n}/{suffix}");
        let request = req(&headers, &path);
        e.screen(&e.begin(&request, None, Mode::Enforce), &request)
            .blocking
    };
    assert!(read(&a, 1, 1, "position").is_none());
    clock.set_ms(1000);
    assert!(read(&b, 1, 1, "status").is_none());
    b.apply_exchange(&frames(&a)[0], Mode::Enforce).unwrap();
    for id in 1..=3 {
        for n in 1..=2 {
            if (id, n) != (1, 1) {
                for suffix in ["status", "position"] {
                    assert!(read(&b, id, n, suffix).is_none());
                }
            }
        }
    }
    assert_eq!(read(&b, 1, 1, "position").unwrap().layer, Layer::Campaign);
}
