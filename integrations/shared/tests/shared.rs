use friendorfoe_facade::{
    seal_policy,
    shared::{Plan, Refusal, Rejection, SharedDetector, Store},
    Detector, Options, Request, StandardCrypto,
};
use friendorfoe_shared::SqliteStore;
use std::{
    path::PathBuf,
    sync::{Arc, Barrier},
};

const BUDGET: &str = r#"{"policy_name":"jobs","principals":{"A":{"principal_id":"alice","scope":"north"}},
"response_budgets":[{"name":"jobs","routes":["/jobs"],"window_seconds":60,"max_bytes":100,"reserve_bytes":50}]}"#;
struct Fixture {
    path: PathBuf,
    raw: String,
    digest: String,
}
impl Fixture {
    fn new(raw: &str) -> Self {
        let raw = seal_policy(raw, None).unwrap();
        let digest = Detector::from_policy_json(&raw, Options::default())
            .unwrap()
            .policy_sha256();
        let path = std::env::temp_dir().join(format!("fof-{:x}.db", getrandom::u64().unwrap()));
        SqliteStore::initialize(&path, &digest).unwrap();
        Self { raw, path, digest }
    }
    fn store(&self) -> Arc<SqliteStore> {
        Arc::new(SqliteStore::open(&self.path, &self.digest, 60).unwrap())
    }
    fn worker(&self) -> SharedDetector {
        SharedDetector::new(&self.raw, Options::default(), self.store()).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
fn req() -> Request {
    let mut r = Request::new("GET", "/jobs");
    r.headers.push(("X-Client-Cert".into(), "A".into()));
    r
}

#[test]
fn competing_connections_and_restart() {
    let f = Fixture::new(BUDGET);
    let start = Barrier::new(12);
    let permits = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..12)
            .map(|n| {
                scope.spawn({
                    let start = &start;
                    let f = &f;
                    move || {
                        let worker = f.worker();
                        start.wait();
                        worker.admit(&n.to_string(), req())
                    }
                })
            })
            .collect();
        threads
            .into_iter()
            .filter_map(|t| match t.join().unwrap() {
                Ok(p) => Some(p),
                Err(Rejection::Shared(Refusal::Capacity)) => None,
                Err(e) => panic!("{e:?}"),
            })
            .collect::<Vec<_>>()
    });
    assert_eq!(permits.len(), 2);
    let mut permits = permits.into_iter();
    assert!(matches!(
        permits.next().unwrap().finish(200, &[0; 51]),
        Err(Rejection::Shared(Refusal::Capacity))
    ));
    let _ = permits.next().unwrap().finish(200, &[0; 40]).unwrap();
    let _ = f
        .worker()
        .admit("success", req())
        .unwrap()
        .finish(200, &[0; 60])
        .unwrap();
    assert!(matches!(
        f.worker().admit("retry", req()),
        Err(Rejection::Shared(Refusal::Capacity))
    ));
}

#[test]
fn worker_exit_preserves_lease_until_expiry() {
    const CHILD: &str = "FOF_TEST_WORKER_EXIT_DB";
    if let Some(path) = std::env::var_os(CHILD) {
        let raw = seal_policy(BUDGET, None).unwrap();
        let digest = Detector::from_policy_json(&raw, Options::default())
            .unwrap()
            .policy_sha256();
        let store = SqliteStore::open(&PathBuf::from(path), &digest, 60).unwrap();
        let worker = SharedDetector::new(&raw, Options::default(), Arc::new(store)).unwrap();
        let _pending = worker.admit("lost", req()).unwrap();
        // Exit without running Admission::drop, just like a lost worker.
        std::process::exit(42);
    }

    let f = Fixture::new(BUDGET);
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "worker_exit_preserves_lease_until_expiry"])
        .env(CHILD, &f.path)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(42));
    let _ = f
        .worker()
        .admit("live", req())
        .unwrap()
        .finish(200, &[0; 50])
        .unwrap();
    assert!(matches!(
        f.worker().admit("blocked", req()),
        Err(Rejection::Shared(Refusal::Capacity))
    ));

    // Advance just the dead worker's lease without waiting on wall time.
    let db = rusqlite::Connection::open(&f.path).unwrap();
    assert_eq!(
        db.execute("UPDATE deliveries SET until=0 WHERE id='lost'", [])
            .unwrap(),
        1
    );
    let _ = f
        .worker()
        .admit("next", req())
        .unwrap()
        .finish(200, &[0; 50])
        .unwrap();
    assert!(matches!(
        f.worker().admit("lost", req()),
        Err(Rejection::Shared(Refusal::Duplicate))
    ));
    assert!(matches!(
        f.worker().admit("excess", req()),
        Err(Rejection::Shared(Refusal::Capacity))
    ));
}

#[test]
fn cancellation_rotation_expiry_and_outage() {
    let f = Fixture::new(BUDGET);
    let old = f.worker();
    old.admit("a", req()).unwrap().cancel().unwrap();
    assert!(matches!(
        old.admit("a", req()),
        Err(Rejection::Shared(Refusal::Duplicate))
    ));
    let expired = old.admit("late", req()).unwrap();
    rusqlite::Connection::open(&f.path)
        .unwrap()
        .execute("UPDATE deliveries SET until=0 WHERE id='late'", [])
        .unwrap();
    assert!(matches!(
        expired.finish(200, b"x"),
        Err(Rejection::Shared(Refusal::Expired))
    ));
    let pending = f.worker().admit("b", req()).unwrap();
    let store = f.store();
    store.rotate("revoked").unwrap();
    assert!(matches!(
        old.admit("c", req()),
        Err(Rejection::Shared(Refusal::Stale))
    ));
    assert!(matches!(
        pending.finish(200, b"x"),
        Err(Rejection::Shared(Refusal::Stale))
    ));
    SqliteStore::open(&f.path, "revoked", 60)
        .unwrap()
        .rotate(&f.digest)
        .unwrap();
    assert_eq!(
        store.reserve(&f.digest, "old", &Plan::default()),
        Err(Refusal::Stale)
    );
    let new = f.worker();
    let admitted = new.admit("d", req()).unwrap();
    std::fs::remove_file(&f.path).unwrap();
    assert!(matches!(
        admitted.finish(200, b"x"),
        Err(Rejection::Shared(Refusal::Unavailable))
    ));
    assert!(matches!(
        new.admit("e", req()),
        Err(Rejection::Shared(Refusal::Unavailable))
    ));
    assert!(!f.path.exists());
}

#[test]
fn spent_grant_survives_cancel_and_restart() {
    let f = Fixture::new(
        r#"{"policy_name":"action","principals":{"A":{"principal_id":"alice","scope":"north"}},
 "action_authorization":{"approvers":["reviewer"],"grants":{"g":{"principal_id":"alice","scope":"north","approved_by":"reviewer",
 "method":"POST","path":"/jobs","version":"r1","expires_at":4102444800}}}}"#,
    );
    let request = || {
        let mut r = req();
        r.method = "POST".into();
        r.headers.extend([
            ("If-Match".into(), "\"r1\"".into()),
            ("X-FoF-Action".into(), "g".into()),
        ]);
        r
    };
    f.worker()
        .admit("first", request())
        .unwrap()
        .cancel()
        .unwrap();
    assert!(matches!(
        f.worker().admit("different", request()),
        Err(Rejection::Shared(Refusal::Capacity))
    ));
}

#[test]
fn parent_task_spend_is_shared_across_siblings() {
    let raw = include_str!("../../../behavior-bench/analysis/task_authorization.json");
    let f = Fixture::new(raw);
    let mut secret = [0; 32];
    getrandom::fill(&mut secret).unwrap();
    for child in ["a", "b"] {
        let worker = SharedDetector::new(
            &f.raw,
            Options {
                jwt_secret: Some(secret.to_vec()),
                ..Default::default()
            },
            f.store(),
        )
        .unwrap();
        let claims = format!(
            r#"{{"sub":"worker-{child}","act":"agent","fof_task_id":"{child}","principal_scope":"north","exp":2000000000}}"#
        );
        let token = friendorfoe::jwt::sign_hs256_jwt(&claims, &secret, &StandardCrypto);
        let mut read = Request::new("GET", "/records/R1");
        read.headers
            .push(("Authorization".into(), format!("Bearer {token}")));
        let _ = worker
            .admit(&format!("read-{child}"), read.clone())
            .unwrap()
            .finish(200, br#"{"items":[{"id":"R1"}]}"#)
            .unwrap();
        let mut edit = Request::new("PATCH", "/batch");
        edit.headers = read.headers;
        edit.body = br#"{"changes":[{"id":"R1"}]}"#.to_vec();
        let outcome = worker.admit(child, edit);
        if child == "a" {
            let _ = outcome.unwrap().finish(204, b"").unwrap();
        } else {
            assert!(matches!(outcome, Err(Rejection::Shared(Refusal::Capacity))));
        }
    }
}
