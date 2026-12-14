<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <img src="assets/logo-light.png" alt="FriendOrFoe: security traffic analysis" width="420">
  </picture>
</p>

# friendorfoe

Judge callers by what they do, whether human or agent.

`friendorfoe` is a detection library for HTTP, gRPC and WebSocket traffic. You
hand it a request, and later the response, and it returns findings: what it
saw, which layer saw it, and whether it recommends denying or diverting the
caller. It performs no I/O. It never opens a socket, reads the environment or
touches the filesystem, so it embeds in a proxy, a gateway, a sidecar or a
service's own middleware, and what a finding means on the wire is your
decision.

- **Zero dependencies.** The library crate uses the Rust standard library only.
- **No unsafe code.** `unsafe_code = "forbid"` across the workspace.
- **Bring your own crypto.** HMAC and Ed25519 go through a `CryptoProvider`
  trait you implement over an audited crate or an HSM.
- **Source-available.** Free to use for defending your own systems under
  [PolyForm Shield](#licence).
- **Observe before you enforce.** `Mode::Observe` records what would have been
  blocked without blocking anything.

Embedding it in your own code? Start at the [quick start](#quick-start).
Putting it in front of an application you would rather not change? Start at
[the Envoy sidecar](#in-front-of-a-service-you-cannot-change).

> **Status: early (0.x).** Released and usable, but the API, the policy format
> and finding labels may change in any minor release; the
> [changelog](CHANGELOG.md) records each one. See
> [What is and is not validated](#what-is-and-is-not-validated).

## Quick start

[Version 0.5.0](CHANGELOG.md#050---2026-12-14) adds opt-in detection
across identities, task-specific limits and damage accounting in the
benchmark. The Rust API also supports host-managed exchange of detection
evidence across replicas. [Python](bindings/python/README.md) and
[Node.js](bindings/node/README.md) include the updated engine.

Try the Rust example from a clone with no API key or model account.
Cargo may need network access for the initial build.

```bash
cargo run --locked -p friendorfoe --example screen_requests --features test-util
```

The [example](crates/friendorfoe/examples/screen_requests.rs) allows one
in-scope read and blocks an out-of-scope read and a SQL injection test.
It uses test cryptography. For a real integration, supply your own provider.
The following sketch shows the enforcement flow.

```rust
use std::sync::Arc;
use friendorfoe::engine::{Engine, Mode, RequestView};

let engine = Engine::new(policy, Arc::new(my_crypto));

let req = RequestView { method, path, query_params, headers, body, client_ip };

// 1. Resolve who is calling and bind the session.
let mut ctx = engine.begin(&req, jwt_secret, Mode::Enforce);

// 2. Checks that need only the request.
if let Some(finding) = engine.screen(&ctx, &req).blocking {
    return refuse(finding);
}

// 3. Stateful guards: ownership, protocol inspection, serialization.
let guarding = engine.guard(&mut ctx, &req);
if let Some(finding) = guarding.blocking {
    return refuse(finding);
}

// 4. Forward the request yourself, then hand back the response.
let evaluation = engine.evaluate_response(&ctx, &req, status, &upstream_body);
```

The same four calls, as a sequence. Your host sits between the caller and the
service, and the engine never touches the network:

```mermaid
sequenceDiagram
    participant C as Caller
    participant H as Your host (proxy or middleware)
    participant E as friendorfoe engine
    participant S as Your service
    C->>H: request
    H->>E: begin(request)
    E-->>H: context: who is calling, which session
    H->>E: screen(context, request)
    E-->>H: findings from the request alone
    H->>E: guard(context, request)
    E-->>H: findings from session state
    alt a finding recommends deny or divert
        H-->>C: refuse, or send to a decoy (your decision)
    else nothing blocking
        H->>S: forward the request
        S-->>H: status and body
        H->>E: evaluate_response(context, request, status, body)
        E-->>H: findings from the response
        H-->>C: response
    end
```

## What it detects

| Layer | What it looks for |
|---|---|
| Invariants | SQL injection, OS command injection, path traversal and null bytes, sensitive-file requests, mass assignment, out-of-scope resource reads |
| Canaries | Planted markers coming back in a later request, from the same or a different session |
| Token capabilities | Signed-token scopes, resource lists and call budgets being exceeded |
| Workflow | Steps taken out of order, and route transitions a role never makes |
| Ownership | Access to a resource that another principal created |
| Coordination | Several verified principals dividing up a scoped resource collection within one time window |
| Behaviour | Machine-tempo bursts, LLM-style think-then-act cadence, id enumeration, error-oracle probing, route sweeps |
| Protocols | Injection inside gRPC messages and WebSocket frames, compressed or not |
| Catalog workflows | Correlate expected catalog bursts and detect restricted roles leaving a review |
| Task authorization | Signed task identity, operation and resource checks, workflow prerequisites and budgets shared across workers |
| Adaptive baselines | Detect increases in request volume, writes, distinct paths and bytes relative to each verified principal’s workload history |
| Response consumption | Rolling limits on body bytes, unique records, newly seen records, sensitive values and collection coverage |
| Egress | Sensitive values leaving in a response to a caller who should not see them |

Each layer can be run on its own with `Engine::screen_layers`, and you can add
your own by implementing `CustomLayer`.

## Telling a good agent from a bad one

Being an agent is not an offence. The engine never blocks a caller for being
automated; it asks two separate questions.

**Who does the caller say it is?** Every request gets an actor class: `human`,
`agent`, or whatever your policy names. It comes from the signed `act` claim
of a bearer token, or from the principal's entry in the policy, and defaults
to `human`. A token can also carry the scopes, resources and call budget the
agent was issued.

**Does it behave like that?** The stateful layers compare what the session
does with what it declared:

- A **declared agent** is expected to be fast and regular, so the tempo
  signals do not count against it. It is held to its token instead: the
  scopes, resources and number of calls it was granted, and the workflow
  order and route transitions its role allows. Policies can give agents their
  own behavioural envelope.
- An **undeclared agent** is a session presenting itself as human while moving
  like a machine: bursts at machine tempo, or the think-then-act rhythm of an
  LLM working through a chain of routes. That mismatch is itself a signal.
- **Either kind** is hostile once it does what no legitimate caller does:
  replays a planted canary, reads outside its scope, enumerates identifiers,
  fans out across resources or routes, or sends an injection payload.

So a good agent is one that says what it is and stays inside what it was
granted, and a bad one is caught by overstepping or by pretending. Two limits
apply. The actor class is only as trustworthy as your tokens: sign them, and
do not accept a class the client chose for itself. And the behavioural
signals have [measured limits](#what-is-and-is-not-validated): they stop most
callers who overstep, not one who stays inside what a stolen login allows, so
observe them before you enforce on them.

## Calibrating behavioral thresholds offline

Use `calibrate_policy` with sanitized, independently labeled tuning traces.
Include legitimate workflows and attempted hostile sessions for the same
application. The [trace format and paired example](behavior-bench/README.md#offline-policy-calibration)
show how to reproduce a run.

```sh
cargo run --release -p friendorfoe-bench --bin calibrate_policy -- \
  --policy policy.json --candidate review.json tuning/*.jsonl
```

The command replays the full pipeline in observe and enforce mode. It tries
one count change at a time in the global envelope. Use `--role KEY` to
select an existing role envelope instead. Use `--shared-engine` for
interleaved sessions recorded together. Only attempted, nonempty sessions
with `"split":"tuning"` enter the comparison.

Read the JSON report on stdout. A null `recommendation` means keep the
current policy. Otherwise `trial_index` identifies the proposed change in
the zero-based `trials` array. The optional `--candidate` writes a new
unsigned bundle only when a change qualifies. It refuses to overwrite
files. The benchmark checks the policy digest and uses test crypto. Verify
the source bundle separately and protect the output like the original
policy. Review the diff, evaluate fresh sessions and sign through your
normal process before deployment.

Rust hosts can use [`calibration::calibrate`](crates/friendorfoe/src/calibration.rs)
without file access. Supply a callback that replays each policy from fresh
state and returns the same session IDs, intent labels and recordings in
both modes. The returned candidate has a new digest and no signatures.
The API never edits the input policy or changes a live engine.

## Learning a principal’s normal workload

Two authenticated clients can make the same requests while only one has
departed from its normal activity. The optional `adaptive_baselines` layer
compares each verified principal with its own recent history for a named
workload. It works for both humans and agents. The passive policy exporter
remains separate. Live estimates never change a signed policy.

For example, the following entry monitors an operator's activity across a
collection and its detail route.

```json
{
  "adaptive_baselines": [{
    "name": "orders",
    "roles": ["operator"],
    "routes": ["/orders", "/orders/{id}"],
    "window_seconds": 60,
    "min_windows": 7,
    "history_seconds": 86400,
    "request_floor": 30,
    "write_floor": 5,
    "path_floor": 20,
    "byte_floor": 1048576
  }]
}
```

Each positive floor enables one metric and sets its minimum allowance.
Omit unused metrics. The engine keeps up to 31 completed active windows
within `history_seconds`. Windows align to Unix time. They do not slide.
Idle periods add no zeros. Without a peer profile, until `min_windows` qualify the adaptive layer
reports usage without applying statistical limits. After warm-up the limit
is the largest of the floor, twice the median and the median plus six
median absolute deviations. Both medians use the upper middle sample.
For example, seven periods at ten requests each with a floor of 15 give
a limit of 20. Request 21 triggers `adaptive_deviation`.

- **Screening** reserves requests, writes and distinct paths before
  forwarding. This includes concurrent calls. Only GET, HEAD and OPTIONS
  are reads. Earlier layers still apply, including per-token and task
  attempt limits. A failed call retains its reservation for that window.
- **Response evaluation** checks successful body bytes before delivery,
  using the larger of the supplied body and trusted total size. Only
  responses admitted by all egress budgets spend bytes. Supply the full
  request and finish each response. Mirrored requests alone cannot train.
- **Training** excludes a window if an adaptive limit was exceeded or any
  reserved exchange lacked an admitted, unshunted 2xx completion in the
  same window. Responses spanning a boundary charge bytes on arrival and
  exclude both windows from training. Estimates stay fixed within a window.
- **Evidence** appears in the `adaptive` finding with workload, metric,
  window size, sample count, median, median absolute deviation (`mad`),
  current value, projected value and limit. Inspect
  `Engine::adaptive_usage(principal_id, scope, mode)` or the Rust facade's
  `Detector::adaptive_usage(principal_id, scope)` to review a profile.
  A missing limit means the profile is warming up.

Use 1–16 named workloads, up to 32 routes and optionally up to 32 roles
per workload. Omitted roles include all verified principals with nonempty
IDs and scopes. Roles and canonical route matches are ASCII case-insensitive.
Use literal segments or a whole `{id}` segment. Workloads whose routes and roles
overlap are rejected. Distinct paths use the case-preserving, percent-decoded
canonical path without the query. Select windows of 1–86,400 seconds, 3–31
training windows and enough history to cover them, up to 31 days.

Each mode tracks up to 4,096 principal/scope/workload combinations per
engine. The tracker retains aggregate counts and engine-local fingerprints.
When distinct-path tracking is enabled, each account can track 512 paths
per window. A full table or path set produces `adaptive_capacity` even during
warm-up. Reused or invalidated response tickets produce
`adaptive_stale_request`. Treat these as operational failures.

Start in observe mode. Use stable routing by principal. Credential changes
preserve activity for the same principal, scope and workload. Enforcement
learns separately from observation. Restarts and policy replacement reset
learning. Long idle periods or repeated rejected windows can age out the
baseline. Sustained changes can influence it. Keep fixed budgets and
authorization checks for hard limits, particularly during warm-up or for
workloads with legitimate seasonal peaks. See the [paired replay](behavior-bench/README.md#adaptive-baseline-fixture).

## Comparing a workload with its peers

Add `peer_profile` to an `adaptive_baselines` entry to learn from other
verified principals running the same workload. This can catch a new
account reading an unusually large response on its first request.
The [complete example](behavior-bench/analysis/peer_profiles.json)
also allows for an established worker taking on a normal team workload.

```json
{
  "adaptive_baselines": [{
    "name": "review",
    "routes": ["/jobs/{id}"],
    "window_seconds": 60,
    "history_seconds": 600,
    "min_windows": 3,
    "request_floor": 2,
    "write_floor": 1,
    "path_floor": 2,
    "byte_floor": 50,
    "peer_profile": {"min_peers": 3, "mode": "corroborate"}
  }]
}
```

Each peer must match the caller's scope, role, resolved actor class and
workload. Roles and classes must be nonempty and match ignoring ASCII
case. Credential aliases of one principal share a single account. If they
disagree on role or class, that account falls back to its personal history
and stays out of new peer estimates until expiry or policy replacement.

Set `min_peers` from 3 to 4,095. The caller never counts toward this minimum.
Each other qualifying principal contributes one median per metric from
at least `min_windows` completed, clean windows. The same median and
deviation formula used for personal limits applies to the peer medians.
For example, peers normally making 3, 3 and 9 requests per window give
a peer median of 3, a median absolute deviation of 0 and a limit of 6
with the example floor.

| Required mode | When both limits are available |
|---|---|
| `cold_start` | Use the personal limit. |
| `either` | Exceeding either limit triggers a finding. |
| `corroborate` | Exceeding both limits triggers a finding. |

All three modes use the sole available limit while the other warms up.
If neither qualifies, only the normal capacity and fixed controls apply.
A crossing caused solely by peers reports `peer_deviation` in the
`adaptive` layer. A crossing of the personal limit reports
`adaptive_deviation`. Inspect `AdaptiveUsage.peer` for the mode, qualifying
count, minimum, personal limit and aggregate peer statistics. Peer medians,
deviations and limits are withheld below the minimum. The outer `limit`
is the effective threshold.

Route comparable traffic to the same engine. On first use per account
and window the tracker scans the bounded account table and fixes the
estimate for that window. It stores no list of peer identities in findings.
Each mode has separate history. Start in observe mode and keep fixed
controls. A coordinated majority can distort the population, and
`corroborate` can relax a personal limit. See the
[paired replay and limits](behavior-bench/README.md#peer-profile-fixture).

## Recognizing bounded catalog reviews

An operator may use automation to review every item in a known catalog.
A dedicated agent may be allowed to read the same items but have no reason
to switch to another job during a review. The optional top-level
`catalog_workflows` policy lets deployments express these two expectations
separately. Start in observe mode. For example, a three-item catalog could use
the following rule.

```json
{
  "catalog_workflows": [{
    "collection": "/jobs",
    "member_ids": ["J-1", "J-2", "J-3"],
    "group_roles": ["reviewer"],
    "restricted_roles": ["digest-worker"],
    "restriction_seconds": 60,
    "allowed_actions": ["GET /me", "POST /heartbeat"]
  }]
}
```

**Grouping** applies only to verified roles listed in `group_roles` with
`group_correlated_signals` enabled. The entire successful request window
must start with an exact, query-free GET of the collection, followed only
by query-free GETs of known members. Requests must have empty bodies.
The number of detail requests, including repeats, cannot exceed the number
of configured IDs. If both `max_distinct_reads_per_template` and the machine
tempo threshold fire, the engine records `catalog_read_burst` in the fanout
group alongside `read_template_fanout`. Both signals remain visible. Normal
timing can score independently again as soon as the pattern breaks. Resource
counts, longer budgets, canaries, approvals and scope checks remain active.
Only use grouping where reading the whole catalog is expected. A hostile
caller performing exactly that review can look legitimate too.

**Restriction** applies to verified `restricted_roles`. An admitted 2xx
GET of a known detail starts or renews a restriction for 1 to 3,600 seconds.
During that time, the engine accepts only exact, bodyless GETs of the
collection and known members, plus explicitly listed method/path pairs.
No query strings are allowed in this period. Listed actions can have bodies
and remain subject to all other policies. Identity checks or heartbeats
do not end the restriction. A switch produces a `catalog` denial with
`catalog_workflow_violation`. The response gate checks again before
releasing a concurrent successful response. It cannot undo upstream writes
already in flight.

Use separate principals for concurrent jobs. A legitimate switch during
the window will also be refused. This rule follows the authenticated
principal, scope, role and catalog configuration across credential changes
on one engine. A changed catalog section or process restart starts a new
history. Observe and enforce have separate trackers with 4,096 entries each.
At capacity a new binding is refused with `catalog_tracking_capacity`.
This is a capacity limit, not a judgment of intent.

Configure up to 32 rules, each with 1 to 128 literal, case-sensitive IDs.
Name each lowercase role once. Lists, when present, must be nonempty and
unique. Use unreserved ASCII path segments. Allowed actions support GET,
HEAD and POST. Omit the duration and actions for grouping alone. The
[fleet example](behavior-bench/analysis/candidate_catalog.json) and
[paired results](behavior-bench/README.md#catalog-workflows) illustrate the
tradeoff. Use task authorization for explicit per-task grants and budgets.

## Limiting an agent to its assigned task

A support agent may have access to a whole tenant while its current job
covers just one record. Enable `task_authorization` on a dedicated engine
for that traffic. **Every request on that engine needs a task**, including
requests with a trusted client certificate. Route ordinary traffic separately
using trusted ingress configuration. Never choose the unrestricted engine
based on a missing token or a caller-supplied actor label.

Start with the [example policy](behavior-bench/analysis/task_authorization.json).
The fixture uses a digest for replay. In production authenticate the bundle
with the existing HMAC or Ed25519 option, or provision it through a trusted
channel. Set the JWT verification secret separately. A trusted issuer supplies
one HS256 bearer token per caller. For example, the verified payload below
selects worker A's grant.

```json
{"sub":"worker-a","principal_scope":"north","act":"agent","fof_task_id":"a","exp":2000000000}
```

The subject and scope must match the grant and any authenticated certificate.
The earlier of JWT `exp` and grant `expires_at` applies, in Unix seconds.
Other layers, including existing token restrictions, continue to apply.
An agent label alone confers no access.

- Each named operation matches one exact uppercase method and one case-sensitive
  path. A whole `{id}` segment captures a resource ID. Use literal ASCII
  unreserved path segments. Ambiguous matches and encoded routes are denied.
- List every query key in `query_ids`. All listed keys must be present and
  every occurrence must be an allowed ID. With no `body_ids`, the request
  body must be empty. Otherwise supply required dotted paths such as
  `changes.id`. Arrays are traversed before the final string field. Form
  bodies support top-level fields. Validate other fields against the
  application schema and declare every field that can select a resource.
- Set `response_id` to a dotted path such as `items.id` for a complete JSON
  response. Each returned ID must be authorized. Repeats count each time.
  An empty collection costs zero records. Omitting the selector requires
  an empty successful body. Nonempty error and redirect bodies, incomplete
  responses and WebSocket upgrades are denied. Supply the complete request
  and call the response check before releasing data to the client.
- A grant lists `operations` and `resource_ids`. Its `max_calls` and
  `max_mutations` count attempts admitted at screening even if a later guard
  or upstream call fails. GET and HEAD count as reads. A batch write costs
  one mutation. `max_records` and `max_bytes` count successful responses
  admitted by both the task and rolling response checks. Zero means no
  allowance. Only an admitted 2xx response satisfies an operation's
  `requires` prerequisites for later steps. Completion applies across that
  task's resources. Use a separate task per resource for per-record sequencing.
- Provision children in the bundle using `parent_task_id` and list authorized
  worker principals in the parent's `delegate_to`. Children must stay within
  the parent's scope, operation set, resources, delegation list, expiry and
  limits. Each action is checked and charged up through every ancestor.
  Workflow completion propagates up, never sideways to another worker.
  A worker cannot create grants by adding claims to a token.
- The engine supports 64 operations, 1,024 grants, 1,024 resource IDs per
  grant and eight levels including the root. Accounting is in memory per
  engine with separate observe and enforce totals. Route the entire tree
  to one long-lived engine. Token refresh and policy reloads retaining an
  ID preserve spending. Changes to the task section clear workflow credit.
  Replacing the task configuration invalidates pending responses. Use fresh
  IDs for new jobs. Restarts and independent replicas have separate budgets.

Run `cargo test -p friendorfoe-bench --test tasks` for the paired synthetic
checks, concurrent worker limits and policy validation. These checks measure
enforcement of explicit grants. They cannot distinguish intent when an
agent's actions stay within its grant.

## Measuring data consumption

A single response can include most of a collection. Use `response_budgets`
to check the projected total before releasing a successful response. These
opt-in limits complement per-response egress checks and long-horizon request
and row counts. Here are two overlapping windows for one collection.

```json
{
  "response_budgets": [
    {
      "name": "contact-reads",
      "routes": ["/contacts", "/contacts/{id}"],
      "roles": ["operator"],
      "window_seconds": 600,
      "history_seconds": 86400,
      "record_id_paths": ["items.id", "id"],
      "sensitive_paths": ["items.email", "email"],
      "max_distinct_records": 100,
      "max_new_records": 30,
      "max_sensitive_values": 60,
      "collection_size": 500,
      "max_coverage_percent": 15
    },
    {
      "name": "contact-volume",
      "routes": ["/contacts", "/contacts/{id}"],
      "window_seconds": 3600,
      "max_bytes": 1048576
    }
  ]
}
```

Each rule pools its routes across sessions of the same authenticated
principal and scope. A route matches an exact canonical path or the
engine's normalized route template, regardless of HTTP method. Omit
`roles` to cover all verified roles. Use separate rules for different
workloads. Every matching rule must allow a response. Limits are inclusive.

| Limit | What counts |
|---|---|
| `max_bytes` | Original upstream body bytes, including repeated downloads |
| `max_distinct_records` | Different IDs returned during this window |
| `max_new_records` | IDs first seen during this window after no sighting for `history_seconds` |
| `max_sensitive_values` | Every non-null scalar at a named path, including repeats |
| `max_coverage_percent` | Distinct IDs as a percentage of the configured collection size, rounded up |

Paths use dots and traverse arrays automatically. Field names ignore ASCII
case. String IDs retain case. Integers within the exact JSON safe integer
range match their decimal string form. Use one ID namespace per rule and
supply the size of the accessible collection when limiting coverage.
History defaults to the window. Start in observe mode because the first
sighting of every ID is new on a cold engine.

Call `Engine::evaluate_response` once, before writing the body downstream.
For matching 2xx responses that pass egress, the engine checks and charges all
windows atomically. In enforce mode a violation returns a blocking
`Layer::Consumption` denial with the budget name, window, projected value
and limit. Withhold that response. No overlapping window is charged and
the session stays usable. Observe mode uses a separate ledger and reports
what would have been denied. Non-2xx responses and earlier refusals are
excluded. The engine measures admissions, so a later transport failure
cannot undo a charge.

For a size-only recording or partial buffer, pass a trusted body size to
`Engine::evaluate_response_with_size` or the facade's `finish_with_size`.
Byte accounting uses the greater of that size and the supplied body length.
Field checks require parseable JSON and matching paths. Missing fields and
unparseable bodies cannot contribute record or sensitive-value counts.
Use a byte limit as well when the response format varies.

For off-path review, `Engine::response_usage(principal_id, scope, mode)`
returns each active budget's totals, peer count and peer totals. Divide a
peer total by the nonzero count to compare with the mean of other active
principals in that scope, role, mode and budget. Peer comparisons are
informational. Only configured limits trigger denials. The facade's
`Detector::response_usage` uses the detector's mode.

### Accounting limits

- Up to 32 named budgets, each with a window of 1 second to 7 days.
  History must cover at least the window and may span up to 7 days.
- Each engine keeps up to 4,096 active principal/scope/budget/mode entries
  and 4,096 record fingerprints per entry. The tracker stores no response
  bodies, raw IDs or sensitive field values. A new entry or record beyond
  capacity produces `response_account_capacity` or `response_record_capacity`.
  These are capacity refusals, not evidence of hostile intent.
- Byte and sensitive-value counts use up to 256 time slices. They can
  remain charged for up to 1/255 of the window beyond exact expiry.
  Record timestamps are tracked individually.
- Policy replacement and process restarts clear the history. Separate
  engines maintain independent totals. Use consistent routing for a
  principal and monitor capacity before enforcing.

See the [response replay](behavior-bench/README.md#response-consumption-fixture)
for examples of each check and the effect of a credential change.

## Sharing detection state between replicas

The Rust engine and facade can exchange authenticated events through a
host-managed transport. This is opt-in. Each replica still makes local
decisions. A decision can use remote evidence only after it arrives.

| Shared | Stays local |
|---|---|
| Session score contributions, category maxima and sticky diversions | Request histories, timing samples, workflow prerequisites, approval proofs and canaries |
| Scoped partitioned reads and evidence of a shared read breach | Token, task, response and long-horizon counters, adaptive and peer histories |
| Ordered campaign steps on known resources | Ownership, serialization leases, baseline learning and catalog state |

Use a single authoritative owner for limits that must hold across
simultaneous calls. Keep related traffic together for detectors that
depend on local histories. A remote score can help reach a threshold,
but two fragments of a burst that individually score nothing still
require a common engine to recognize the burst.

### Integration

Use the same verified policy, scoring configuration, generation and
dedicated random 32-byte key on trusted replicas. Give each process
incarnation a different nonzero sender ID. Enable exchange on fresh
engines before serving requests. With the Rust facade, enable it before
cloning the detector.

```rust
use friendorfoe_facade::{Detector, ExchangeConfig, ExchangeError};

fn configure(detector: &mut Detector, key: [u8; 32], sender: u64, generation: u64)
    -> Result<(), ExchangeError>
{
    detector.enable_exchange(ExchangeConfig { key, sender, generation })
}
```

1. After screening and response handling, call `detector.drain_exchange()?`
   on the producer. One ordered publisher should own draining. Check
   `batch.dropped` and retain `batch.frames` until the host has delivered
   each frame to every other replica. A drain transfers ownership to the
   host. Imported frames are never emitted again.
2. Deliver frames in order over a private authenticated channel. Each
   recipient calls `detector.apply_exchange(&frame)?`. The core engine's
   equivalent takes the intended `Mode` as a second argument. Keep observe
   and enforce streams separate. The receipt gives the sender, sequence
   and number of skipped events. Record gaps and drops as coverage loss.
3. Treat `Replay` as an already processed or out-of-order sequence. A
   later sequence advances the watermark even across a gap. Older frames
   cannot fill it afterward. Retry `Future` only when the receiver clock
   catches up. Never retry a rejected frame in a different mode.
4. Synchronize clocks. Events older than 60 seconds are rejected, and
   shorter read windows also apply. Scores age from their original times.
   Late workflow steps cannot reverse a more recent sequence. Simultaneous,
   missing or reordered traffic may produce different decisions on peers.

### Trust and lifecycle

The core delegates HMAC-SHA256 to its crypto provider. Each 142-byte
frame is bound to the canonical policy, generation, sender, sequence,
timestamp and mode. Read events use keyed scope, principal and resource
fingerprints. Score events carry the session digest, numeric contributions
and any expiry. Frames are linkable and authenticated without encryption.
Keep them confidential. Anyone with the shared key can produce events
for the deployment. Never use a token or policy signing secret here.

The queue holds 4,096 events and drops the oldest on overflow. Each
receiver tracks 256 sender/mode streams and rejects new streams at
capacity. State is in memory. A restart loses local history and inbound
watermarks. Coordinate a fresh nonzero generation across peers when
resetting history or replacing policy, and discard old frames. Taking
`Engine::policy_mut()` or replacing policy disables exchange on that
engine. Rebuild it to resume sharing.

See the [three-replica replay](behavior-bench/README.md#three-replica-replay)
and [integration tests](crates/friendorfoe-bench/tests/exchange.rs).

## Detecting coordinated reads

One dispatcher reading two units may be routine. Three dispatchers dividing
up six units in 30 seconds may exceed the shared budget for their sector.
To check this at request time, set a top-level `coordinated_reads` rule
alongside `scope_route_prefix`, the applicable suffixes and
`resource_scopes`. The [example policy](behavior-bench/analysis/coordinated_reads.json)
uses these settings.

```json
{
  "coordinated_reads": {
    "window_seconds": 30,
    "min_principals": 3,
    "min_resources_per_principal": 2,
    "max_distinct_resources": 5,
    "exempt_roles": ["sync-worker"]
  }
}
```

The rule is off when absent. `Engine::screen` counts eligible GET attempts
before forwarding, including requests that may subsequently fail. It uses
verified principal IDs and known resources belonging to the same scope.
A new session for the same principal adds no participant. Different suffixes
and query options for a single resource share one entry. Repeats refresh
the time. A record read by multiple principals counts toward nobody's
individual contribution.

The proposed read must take the total above the limit, meet both participation
minimums and belong to a qualifying principal. When this happens, the layer
reports `coordinated_read_budget` with aggregate counts, window and limit.
Enforcement denies that request. The first group crossing the budget also
has new reads limited until its oldest supporting read expires. Previously
admitted reads remain available. A denial never extends the interval or adds
a session score. Observe mode reports the same decision without blocking.
Both modes maintain separate histories.

Choose a budget for each application and use observe mode first. Humans and
agents follow the same rule. A legitimate team dividing up work can look
identical. Only exempt a role when its identity is verified and the role
is authorized for that workload. Exempt reads are excluded from accounting.

Each engine tracks up to 1,024 scope/mode windows and 512 principal-resource
pairs per window. At capacity the oldest inserted entry is evicted. Use a
shared engine for traffic in one scope. Separate replicas can opt into
[state exchange](#sharing-detection-state-between-replicas). Policy replacement clears coordination history. This layer covers
known scoped GET resources. Anonymous traffic, searches returning multiple
records and other forms of coordination need their own controls.

## Correlating workflows across identities

A shared dashboard may show the same records to many people. When a
particular sequence of reads on those records is unusual, add a top-level
`campaign` rule to a policy with scoped routes and known resource IDs.
The [example policy](behavior-bench/analysis/campaign.json) uses this rule
alongside the partitioned read budget.

```json
{
  "campaign": {
    "steps": ["/status", "/position"],
    "windows": [
      {"seconds": 15, "min_principals": 3, "min_shared_resources": 2},
      {"seconds": 180, "min_principals": 3, "min_shared_resources": 3}
    ],
    "exempt_roles": ["sync-worker"]
  }
}
```

Each verified principal can use several sessions. On each known record in
that principal's scope, the engine looks for the configured GET steps in
order. Other reads may intervene. The entire sequence must fit within the
window. Repeating the last step alone cannot refresh an expired sequence.

In this example, when a caller reads a position after checking status,
the engine looks for two other identities that each followed the same
sequence on that record and at least one other record in common with
the caller within 15 seconds. Each peer may share a different second
record. The longer window requires three shared records per peer.
The shortest matching window supplies the evidence.

The `campaign` layer reports `campaign_overlap` on the crossing request.
It gives the principal count including the caller, the smallest qualifying
pairwise overlap and the window length. Enforcement refuses that request
before forwarding. Earlier callers receive no retrospective findings.
Campaign denials do not enter history. The layer counts attempts after
task authorization, even if a later limit or upstream error prevents delivery.

Configure 2–8 distinct canonical suffixes from the scoped routes and 1–4
distinct windows of 1–86,400 seconds. Each minimum must be at least two
and their product at most 512. Start in observe mode. Legitimate agents
can follow an identical workflow, so exempt only verified roles explicitly
authorized to do so. Exempt identities contribute no evidence.

Each mode keeps separate keyed fingerprints for up to 128 scopes per
engine and 512 principal-record pairs per scope. At capacity the earliest
inserted scope or least recently started pair is evicted, which can miss
a campaign. Policy replacement and restarts clear history. Replicas can opt
into [state exchange](#sharing-detection-state-between-replicas). See the [scripted comparison](behavior-bench/README.md#campaign-replay).

## Checking a proposed action before forwarding

Ordinarily the behavioral envelope scores a request after a successful
response. On sensitive routes you can ask the engine to evaluate the
proposed action against the session's recent successful steps during
request screening. Add this top-level section alongside an enabled envelope.

```json
{
  "prospective_scoring": {
    "routes": ["/api/v1/units/{id}/status", "/api/v1/units/{id}/position"],
    "defer_reads_after": ["/api/v1/units/search"],
    "direct_read_burst_count": 5
  }
}
```

The [complete example](behavior-bench/analysis/candidate_prospective.json)
allows three distinct reads per template. A dispatcher who visits their
profile then rapidly reads four different unit statuses can cross the
threshold on request five. A recent successful search leaves those reads
on the usual response-side scoring path. Searches grant no authority and
do not bypass scope, task, campaign or response limits.

- `routes` takes 1–32 canonical paths or templates from the scorer's
  `normalize_route_template`. Matching ignores ASCII case and query strings.
  Each selected path applies to all HTTP methods.
- Optional `defer_reads_after` takes 1–32 exact paths. A successful GET
  there in the same session's envelope window defers prospective GET
  scoring. Writes are still checked.
- Optional `direct_read_burst_count` (3–256) can shorten the machine-tempo
  sample when a new GET path exceeds its template's distinct read limit.
  The sample includes distinct steps across the session. The normal
  timing threshold, authorized agent exemptions, catalog grouping and
  correlated-signal caps still apply. Omit it to keep the usual sample.

Only verified callers with an enabled effective envelope qualify. A
crossing returns a `prospective` diversion with the contributing signal
names and score. Observe mode records the projected diversion in shadow.
A preview below threshold adds no points or visits. The normal response
path still scores successful calls and checks response-dependent evidence.

Start in observe mode. A projected request might have failed upstream,
and an ordinary review can resemble collection. Concurrent requests can
arrive before earlier responses enter history. This check uses the existing
bounded history and adds a scan on selected requests. The
[paired replay](behavior-bench/README.md#prospective-scoring) measures
intervention timing. It does not measure added processing cost.

## Combining independent evidence across layers

Set `"independent_evidence": true` at the top level of a policy to group
built-in signals across layers. This also enables timing and fanout grouping
in every effective envelope. Omit the field to retain existing behavior.
The [example policy](behavior-bench/analysis/independent_evidence.json)
shows how to combine this option with a shared read budget.

Within a session's scoring window the strongest active contribution in
each category counts. Contributions from different categories add together.
A second observation in one category can extend its lifetime. An existing
denial, forced diversion or mandatory approval still applies even if the
score is below the usual diversion threshold of 60.

| Category | Contributions |
|---|---|
| Automation | Timing, bursts, dwell and a non-browser client using a console-only role |
| Collection | Resource, route and template fanout, catalog bursts, long-window budgets and enumeration review. Response, call and adaptive volume limits contribute 35 points. |
| Mutations | Abnormal write ratio, adaptive write deviations and task mutation limits, 35 points |
| Authorization | Scope, ownership, mass assignment, JWT restrictions and task identity or operation violations, 40 points |
| Workflow | Missing prerequisites or illegal transitions, 60 points. Catalog restrictions and task prerequisites contribute 35. |
| Coordination | Campaign or partitioned read denials, 30 points. Reaching the shared limit contributes up to 20. |
| Deception | Canary and breadcrumb hits, 100 points |

Payload, error and custom scores stay additive. Tracker capacity failures,
stale tickets and expired credentials add no new category points. The
categories are scoring choices. They do not prove statistical independence.

For example, a 40-point template sweep followed by a 35-point response
budget denial still counts as 40 collection points. A separate 40-point
ownership denial then takes the session to 80. Repeated scope violations
remain denied but cannot stack to 80 by themselves in this mode. This can
change later score-based approvals and sticky diversions.

When `coordinated_reads` reaches exactly its limit with the configured
participation and unique records, the caller receives 20 coordination
points, capped below the shunt threshold. The read proceeds unless the
combined score warrants diversion. A `coordinated_read_corroborated`
diversion applies to the caller before forwarding, without admitting the
read or treating the group as over budget. Exceeding the limit still
produces `coordinated_read_budget`. Verified role exemptions still apply.

Use `Engine::session_evidence(session, mode)` or the Rust facade's
`Detector::session_evidence(&check.session)` for the active category
scores and `total()`. Observation combines real and shadow evidence
without writing to enforcement. A sticky diversion can outlast its score.
Policy replacement retains previously recorded scores until they expire.
Start in observe mode and compare [paired results](behavior-bench/README.md#independent-evidence-replay)
before changing enforcement.

## Grouping correlated behavior signals

A single burst can trigger several timing rules. To prevent that burst from
being counted multiple times, enable grouping in the applicable
`behavioral_envelope` or role envelope. Both settings below are optional.
An explicit role envelope uses its own settings.

```json
{
  "behavioral_envelope": {
    "enabled": true,
    "group_correlated_signals": true,
    "max_distinct_reads_per_template": 3
  }
}
```

With grouping on, the scorer takes the strongest active signal in each row
and adds the rows together.

| Group | Signals |
|---|---|
| Timing | `machine_tempo_burst`, `llm_cadence_chain`, `oversized_request_burst`, `write_without_dwell` |
| Fanout | `valid_cred_resource_fanout`, `valid_cred_route_fanout`, `read_template_fanout` |

For example, a 35-point burst followed by a 40-point cadence signal
contributes 40 points. A separate 40-point fanout then brings the total to
80, above the default diversion threshold of 60. If the strongest event
expires, the next strongest active event still counts. A diversion already
in force keeps its usual lifetime. The same calculation applies to observed
scores. All newly fired names remain visible, even with a zero increment.

Other evidence stays additive, including explicit long-window budgets,
write ratios, error patterns and calls to `record_signal`. Direct denials,
workflow rules and mandatory approvals retain their semantics. A lower
aggregate score can change score-based step-up decisions.

`max_distinct_reads_per_template` independently enables a 40-point fanout
signal. With the example setting, a fourth distinct successful GET path
under the same dynamic template (for example, `/orders/{id}`) triggers it.
The reads must fit inside both the behavioral window and the scorer's
route-sweep window (10 seconds by default). Repeated reads and query changes
on the same canonical path count once. The limit counts paths, so it does
not estimate the number of records in a list response. Zero disables it.

Start in observe mode. The [paired tuning comparison](behavior-bench/README.md#correlated-scoring)
shows the effect on legitimate automation as well as hostile sessions.

## Checking resource scope before forwarding

For a known principal, a resource ID is checked against the policy's
`resource_scopes` map. A scope value is compared directly with the
principal's scope. Configure only routes where this boundary applies.
For example, a policy can include these entries.

```json
{
  "scope_resource_fields": {"/api/v1/dispatch/assign": ["unit_id"]},
  "scope_value_fields": {"/api/v1/units/search": ["sector"]},
  "scope_resource_paths": {"/api/v1/batch": ["assignments.unit_id"]},
  "scope_value_paths": {"/api/v1/batch": ["filters.sector"]}
}
```

The field maps check query parameters and top-level body fields by literal
name. The path maps follow named fields in the parsed body. Arrays at any
level are traversed automatically, including a top-level batch or a list of
IDs. For example, `assignments.unit_id` checks every unit in
`{"assignments":[{"unit_id":"AMBER-1"},{"unit_id":"BIRCH-1"}]}`. A matching
out-of-scope string anywhere in the batch yields `resource_scope_violation`
for the whole request. Observe mode reports it and enforce mode denies it.

Routes match exactly after canonicalization, on any HTTP method. Route and
field names ignore ASCII case. Values compare exactly. Paths use dots between
names and support neither indexes nor wildcards. Missing fields, non-string
leaves and unknown resource IDs for authenticated callers do not trigger
this rule. A caller without a principal is denied on any matched string.
Keep application validation and authorization in place. Start with observe
mode and check the [paired benchmark](behavior-bench/README.md#scope-only-comparison)
before enforcing.

## Canaries and decoys

Planting a decoy record in a list response, then watching for its identifier
to come back, is one of the strongest signals the library has. It also
rewrites response bodies, so it is off until you turn it on:

- the policy must opt in (`per_session_canaries`, or declared breadcrumb routes);
- for per-session canaries the host must also supply a key and a prefix with
  `Engine::enable_session_canaries`. Identifiers are an HMAC under that key,
  so they cannot be predicted or recognised by recomputing them.

By default a decoy mirrors a neighbouring record and changes only its
identifiers, with no marker field. Implement `DecoyFactory` to build your own.

## Identity

Which headers carry a caller's verified certificate identity is declared by
the policy (`identity_headers`), defaulting to `X-Client-Cert` and
`X-Principal-Cert`. Only list headers your ingress sets and strips itself.

## What is and is not validated

**Payload checks: measured on public data.** Scored against
[HttpParamsDataset](https://github.com/Morzeux/HttpParamsDataset) (MIT,
31,067 labelled parameter values), each sent through the whole engine as a
query parameter:

| Class | Samples | Flagged |
|---|---|---|
| Benign | 19,304 | 0 (0.00% false positives) |
| SQL injection | 10,852 | 98.4% |
| Path traversal | 290 | 80.0% |
| Command injection | 89 | 65.2% |
| Cross-site scripting | 532 | 6.8% |

The 36 cross-site scripting samples flagged triggered SQL or command
injection rules. This test does not establish dedicated XSS coverage.

The benign values are short form fields, not free text,
so they say little about prose-heavy inputs. The attacks are tool-generated,
and the rules were tuned with this dataset in view, so the recall figures are
in-sample. Reproduce them with:

```bash
scripts/fetch-eval-data.sh
cargo run --release -p friendorfoe-bench --bin eval_params -- eval-data/httpparams/payload_full.csv
```

**Misuse of a valid login by an AI agent.** The historical
[stolen-login benchmark](behavior-bench/FREEZE.md) used one small reference
API, real dispatcher credentials for that API and a frozen strict policy.
The table counts each session by its first intervention.

| Held-out stolen-login tasks | Attempts | Flag first | Approval first | Neither |
|---|---:|---:|---:|---:|
| Model never used in tuning | 48 | 21 | 10 | 17 |
| Model also used in tuning, on new tasks | 50 | 23 | 10 | 17 |

The [original report](behavior-bench/results/hostile-heldout-strict-v2.txt)
counted flags at any point. Two sessions in the first row and three in
the second were flagged after an approval prompt. That gives 23 flagged
and 8 held only in the first row, 26 flagged and 7 held only in the second.
Whether an approval stops an attacker depends on who can give it. A flag
may arrive after the application has acted. These traces lack the labels
needed to [measure damage](behavior-bench/README.md#damage-before-detection).

On scripted honest dispatchers and honest declared agents the same policy
wrongly flagged 1 of 111 sessions. Including legitimate automation using
human credentials raises that to **34 of 174 sessions (19.5%)** in the
[scripted and tuning replay](behavior-bench/README.md#strict-policy-comparison).
This assumes humans pass approval prompts.

Read these with care too:

- About half of what got through was reads and searches the stolen login is
  allowed to make. Identical requests can carry different intent. Distinguishing
  them requires additional context, such as a trusted task assignment.
- The human sessions are scripted, so the
  false-alarm figure says little about real users. The policy also asks a
  dispatcher to approve each confirm and export, a cost measured only on
  those scripts.
- It is one small API, one unseen model and 48 attempts.
- Prompt injection of an authorised agent is not rated. Only 7 held-out
  sessions followed the planted instruction, and 3 were flagged.
- A later policy closes two gaps the held-out run exposed. It has no held-out
  figure yet, so none is quoted.

[Reproduce the historical counts](behavior-bench/README.md#reproduce-the-stolen-login-results)
using the tagged v0.4.1 evaluator. These results do not validate the
new features in 0.5.0. See the [paired tuning diagnostics](behavior-bench/validation/RESULTS.md)
for separate comparisons.

**Telling an undeclared agent from a person by behaviour alone: not
supported.** On an earlier held-out set of honest tasks, the reference policy
flagged 0 of 30 sessions from agents that did not declare themselves. An agent
doing ordinary work at an ordinary pace looks like a person. Rely on signed
identity for that, and on these signals for what a caller does.

## Performance

Measured with criterion on an Apple-silicon laptop; run `cargo bench -p friendorfoe-bench` for your hardware.

| Path | Time per request |
|---|---|
| GET through every stage | about 20 µs |
| POST with a JSON body through every stage | about 30 µs |
| Request blocked at the first check | about 5 µs |

Per-request cost does not grow with the number of sessions being tracked, and
per-session state is capped.

## Fuzzing

Eight `cargo-fuzz` targets cover the JSON, JWT and policy parsers, gRPC and
WebSocket decoding, the payload matchers, response rewriting, and the whole
engine driven by an arbitrary sequence of requests. The engine target also
checks that observe mode never blocks and that the engine is deterministic.

```bash
cargo install cargo-fuzz
fuzz/run.sh 60        # seconds per target; needs a nightly toolchain
```

## Other languages

The engine borrows its inputs and asks the host for cryptography, which suits
Rust and little else. `friendorfoe-facade` wraps it for everyone else: owned
data, two calls (`check_request`, then `check_response`), and HMAC and Ed25519
supplied from the RustCrypto and dalek crates. It trades away custom layers,
WebSocket frames, mirrored traffic and a replaceable clock; hosts that need
those use the engine directly.

Language bindings are thin layers over the facade. There are two so far.

Python:

```python
from friendorfoe import Detector

detector = Detector(policy_json, policy_hmac_secret=secret)
check = detector.check_request("GET", path, query=raw_query, headers=headers)
if check.allowed:
    response = check.check_response(upstream_status, upstream_body)
```

Install it with `pip install friendorfoe-detect`; the module you import is
`friendorfoe`. See [`bindings/python`](bindings/python/README.md).

Node.js, with TypeScript types:

```js
const { Detector } = require('@rigcodeai/friendorfoe')

const detector = new Detector(policyJson, { policyHmacSecret: secret })
const check = detector.checkRequest({ method, path, query, headers: req.headers })
if (check.allowed) {
  const response = check.checkResponse(upstreamStatus, upstreamBody)
}
```

Install it with `npm install @rigcodeai/friendorfoe`. See
[`bindings/node`](bindings/node/README.md).

## In front of a service you cannot change

The [Envoy sidecar](integrations/envoy/README.md) runs the library behind
Envoy's external-processing filter, so it can sit in front of a service in any
language without touching the service's code. It refuses what the policy
forbids, adds decoys to responses, and reports every finding as a JSON line.
It observes by default and enforces when told to.

```
client → Envoy → your web server → application
           ↕
      friendorfoe
```

```bash
integrations/envoy/example/smoke.sh   # Envoy, the sidecar and a stand-in app, in Docker
```

[In front of your own application](integrations/envoy/README.md#in-front-of-your-own-application)
has the steps and a first policy.

## Workspace layout

| Path | Contents |
|---|---|
| `crates/friendorfoe` | The library |
| `crates/friendorfoe-facade` | A flat, owned-data API with cryptography built in |
| `crates/friendorfoe-bench` | Benchmarks and the dataset evaluator |
| `behavior-bench` | The behavioural benchmark: policies, recorded traces, pinned verdicts and the freeze record |
| `bindings/python` | The Python package, built on the facade |
| `bindings/node` | The Node.js package, built on the facade |
| `integrations/envoy` | The Envoy external-processing sidecar, built on the facade |
| `fuzz` | Fuzz targets and seed inputs |
| `eval-data` | Third-party evaluation data, fetched on demand |

Minimum supported Rust version: 1.85 for the library; 1.88 for the facade, the
bindings, the Envoy sidecar and the benchmarks.

## Who builds this

friendorfoe is built and maintained by [Rig](https://rig.ai) (Cortex Coding,
Corp.). The library returns a recommendation to deny or divert and stops
there. Rig's product, Rig Shield, is a proxy built on it that acts on those
findings and gives a diverted session somewhere to go.
[What is in each, and what stays free](RIG_SHIELD.md).

What is planned next is in the [roadmap](ROADMAP.md).

## Licence

Copyright 2026 Cortex Coding, Corp. Licensed under
[PolyForm Shield 1.0.0](LICENSE.md). You may use, modify and redistribute
`friendorfoe` for any purpose, including inside a company to defend its own
systems, except to provide a product that competes with it or with a product
the licensor offers using it. This is a source-available licence, not an
OSI-approved open-source one.

To embed `friendorfoe` in a product you sell, ask about a commercial licence.

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).
