# Share authorization across Rust workers

The [facade](../../crates/friendorfoe-facade/src/shared.rs) makes two
atomic decisions. It reserves capacity before the handler and settles
the actual usage before sending the response. The SQLite adapter here
serves worker processes on a single host with a trusted clock and local
durable storage. For multiple machines implement the same `Store` contract
on a transactional service. Never share this file over a network filesystem.

Run `cargo test --locked --manifest-path integrations/shared/Cargo.toml`
for [executable examples](tests/shared.rs). Add local dependencies on
`friendorfoe-shared` and `friendorfoe-facade`. In a private directory,
provision a new database once with `SqliteStore::initialize(path, &digest)`.
Use the verified detector's `policy_sha256()` for the digest. Never initialize
on worker startup. A missing database must stop admissions.

```rust
use friendorfoe_facade::{shared::SharedDetector, Options, Request};
use friendorfoe_shared::SqliteStore;
use std::sync::Arc;

// Each worker opens the provisioned file. Handle all errors before forwarding.
let store = Arc::new(SqliteStore::open(path, &digest, 30)?);
let detector = SharedDetector::new(&policy, Options::default(), store)?;
let admission = detector.admit(delivery_id, request)?;
// Run the handler once and buffer the complete response.
let checked = admission.finish(status, &body)?;
let bytes = checked.body.as_deref().unwrap_or(&body);
```

Use an opaque, stable host delivery ID for each logical attempt. Verify your
policy source, pass trusted identities and use enforce mode. On rejection
inspect `Rejection::Local` for a challenge. A challenge consumes no delivery
ID. A shared error stops forwarding or withholds the entire response.
Never infer that a failed settlement undid a mutation. Enforce version and
idempotency checks inside the application transaction.

## Store contract

- Reserve every charge and the delivery ID in one transaction. Check the
  active digest, generation, expiry and available capacity including pending
  holds. Grant IDs, task calls and mutations are permanent attempts.
- The lease expires at the earlier of the request deadline and credential
  expiry. At settlement, atomically replace this request's estimates with
  actual successful consumption. Check other pending reservations and reject
  expired, duplicate or revoked requests. Cancellation releases only pending
  response charges. Dropping the handle attempts cancellation. Crashed workers
  leave estimates until lease expiry. Choose a deadline beyond normal latency.
- Use `rotate(new_digest)` on a trusted administrative handle for revocation
  or updates. Workers with an older generation fail closed, including after
  rollback. Reopen workers. Preserve account names for continuous limits.
  A rotation cannot recall a request already sent.
- Task limits include every ancestor. Principal limits overlap. Repeated
  records in separate replies count again toward shared distinct, novelty
  and coverage caps, which can refuse work sooner. Local scoring, workflow
  history and step-up challenges stay on each worker. Local checks can
  charge an attempt or response before a shared refusal. This can reduce
  availability. Keep related workflows on the same worker.
- The adapter serializes writers, blocks on I/O and retains audit rows and
  delivery tombstones. Use a blocking executor and monitor disk growth.
  Never truncate live spend history or restore a stale snapshot. The adapter
  illustrates transaction semantics and has no automatic retention policy.
