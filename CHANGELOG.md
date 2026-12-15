# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/).

## Unreleased

## [0.8.0] - 2026-12-14

- Added optional [session changes](https://github.com/RigCodeAI/friendorfoe/blob/v0.8.0/docs/policy/baselines.md#detect-a-change-within-a-verified-session)
  to screen unfamiliar writes, sensitive actions and bursts of new reads
  after a stable working set. Review the [handoff and replay results](https://github.com/RigCodeAI/friendorfoe/blob/v0.8.0/behavior-bench/TUNING.md#changes-after-a-trusted-start)
  before enforcement.

- Added [optional catalog read evidence](https://github.com/RigCodeAI/friendorfoe/blob/v0.8.0/docs/policy/catalog.md#check-successive-reads-against-a-closed-catalog)
  to check a proposed read against a recent complete listing or distinct
  404. Review the [stale bookmark tradeoff](https://github.com/RigCodeAI/friendorfoe/blob/v0.8.0/behavior-bench/TUNING.md#early-catalog-decisions)
  before enabling it.

- Added [payload field checks](https://github.com/RigCodeAI/friendorfoe/blob/v0.8.0/docs/policy/payloads.md) and an XSS finding.
  Command, traversal and decoding changes also affect existing policies.
  Review [the measured false positives](https://github.com/RigCodeAI/friendorfoe/blob/v0.8.0/behavior-bench/EVIDENCE.md#payload-checks)
  before enforcing on source code or documentation. Rust callers using
  exhaustive `PolicyConfig` literals can set `payload_fields` to
  `Default::default()` and `session_changes` to `None`.

## [0.7.0] - 2026-12-14

- Added a [durable authorization interface](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/integrations/shared/README.md)
  with a SQLite host adapter, [ASGI, Express and tool adapters](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/docs/adapters.md),
  and a [compatibility guide](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/docs/compatibility.md).
- The study runner can [preflight cohort coverage](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/behavior-bench/validation/STUDY.md)
  without scoring. [Performance diagnostics](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/behavior-bench/REPLAY.md#calibrate-overlapping-limits-under-load)
  now include scorer lock acquisition and synchronized workers.

- Added [local paired validation](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/behavior-bench/validation/STUDY.md), [decision timing](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/behavior-bench/TUNING.md#when-can-the-handler-be-stopped)
  and [approval comparisons](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/behavior-bench/DAMAGE.md#who-can-answer-an-approval).
- Policies can specify [assigned read sequences](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/docs/policy/catalog.md#assigned-reads),
  [required query filters](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/docs/policy/access.md#require-an-explicit-query-scope),
  [per-operation resources](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/docs/policy/tasks.md#different-resources-for-each-operation)
  and [independent agent approval](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/docs/policy/writes.md#when-an-agent-cannot-answer-a-prompt).
  All are opt-in. Rust callers constructing exhaustive `PolicyConfig` literals
  should initialize `required_scope_query` and `agent_approval_routes` with
  `Default::default()`. Benchmark users can do the same for
  `ReplayOptions::all_pass_step_up`.

- Added [paired damage and legitimate work measurements](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/behavior-bench/DAMAGE.md#damage-and-legitimate-work-across-matched-workloads),
  including refusal costs, response withholding, approval burden and unknown effects.

- [Reserve in-flight capacity](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/docs/policy/budgets.md#reserving-capacity-before-forwarding)
  across overlapping response budgets and delegated tasks. Rust literals for
  `ResponseBudget` can use `..Default::default()` for the new reservation fields.

- Added opt-in [single-use action grants](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/docs/policy/writes.md)
  for humans and agents, with [matched damage tests](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/behavior-bench/DAMAGE.md#matched-write-authorization).
  Existing policies remain unchanged. Rust callers using explicit `PolicyConfig`
  literals should initialize `action_authorization` to `None`.

- Response budgets can now require a minimum remaining byte allowance
  before forwarding writes. See [policy configuration](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/docs/policy/budgets.md#measuring-data-consumption)
  and the [paired damage replay](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/behavior-bench/DAMAGE.md#preventing-writes-before-execution).
  Rust code constructing `ResponseBudget` explicitly should initialize
  `min_remaining_bytes_for_write` to zero to retain the previous behavior.

## [0.6.0] - 2026-12-14

Start in observe mode with runnable FastAPI, Express, Axum and Envoy examples.
Use the new `check_policy` command to catch configuration mistakes before deployment.
See the [quick start](https://github.com/RigCodeAI/friendorfoe/tree/v0.6.0#quick-start)
and [migration guide](https://github.com/RigCodeAI/friendorfoe/blob/v0.6.0/POLICY.md#upgrading-from-050).

### Migration from 0.5.0

- **Row caps are now explicit.** Set `default_max_rows` to 3 and reseal
  your bundle to keep the old fallback. Without a configured cap, ordinary
  lists no longer trigger a row-count diversion. Principal and token
  `max_rows` still take precedence. Rust uses zero to represent inheritance.
- Requests without a verified identity, peer address or other session
  inputs get a temporary identifier. Check `ephemeral_session` in the Rust
  facade or Python and `ephemeralSession` in Node. Supply a trusted address
  for anonymous correlation.
- Policy loading and sealing now reject unknown fields, duplicate keys
  and malformed settings. Review existing bundles with
  [the offline validator](https://github.com/RigCodeAI/friendorfoe/blob/v0.6.0/POLICY.md#validate-and-deploy) before deploying.
- Added tested observation examples for Rust, Python and Node, framework
  integrations for Axum, FastAPI and Express, and an Envoy setup for
  existing Docker applications. The [policy reference](https://github.com/RigCodeAI/friendorfoe/blob/v0.6.0/POLICY.md)
  contains the detailed configuration guides.

## [0.5.0] - 2026-12-14

FriendOrFoe can now correlate reads across identities and replicas,
enforce shared budgets for delegated tasks, and check selected requests
before forwarding them. Replay distinguishes completed actions from
sensitive data delivered to the caller.

### Upgrading

- New detection policies are opt-in. Start in observe mode and review
  legitimate traffic before enabling enforcement. Rust callers using
  exhaustive struct literals or matches should review the additions below.
- Python and Node ship the updated engine. The host-managed exchange API
  is available through Rust. Benchmark tools run from a source checkout.
- Historical stolen-login figures describe the frozen policy on one API.
  Fresh independent accuracy measurements for 0.5.0 are still needed.

### Changes

- Added optional request-level damage labels and exposure reporting to
  `eval_behavior`. The evaluator separates completed upstream actions
  from delivered sensitive data and reports missing label coverage.

- Reduced response parsing, route normalization and per-session history
  allocations. Added a release benchmark for request latency, shared
  scorer contention and memory under high session counts.

- Added optional authenticated state exchange to the Rust engine and
  facade. Hosts transport bounded event batches for session scores,
  sticky diversions, coordinated reads and campaign steps. Existing
  policies and default deployments require no changes.

- Added optional `independent_evidence` for cross-layer session scoring.
  The engine and Rust facade expose category contributions. A partitioned
  read at the shared limit can now be diverted when other evidence agrees.
  Existing policies retain their scoring and canonical digests.

- Added optional `peer_profile` to adaptive workloads. The engine and
  facade report aggregate peer evidence and the effective threshold.
  Existing policies keep their digests. Rust callers constructing
  `AdaptiveUsage` directly must supply the new `peer` field.
- Expired adaptive accounts now invalidate outstanding response tickets
  when reactivated, preventing late responses from charging fresh usage.

- Added offline Rust policy calibration and a `calibrate_policy` replay
  command. Recommendations require fewer legitimate flags in both modes
  with no lost or delayed detections, new or earlier false flags, or
  changes to the first approval position or total approval count.

- Added optional `prospective_scoring` to divert a verified caller before
  forwarding a selected request that would cross the short-window score
  threshold. Existing policies retain their behavior and canonical digests.
  Replay reports how many first flags occurred before forwarding.

- Added opt-in `campaign` screening for ordered reads of overlapping
  records by verified principals. The engine and facade expose aggregate
  evidence. Policies omitting the rule retain their canonical digests.

- Added optional `adaptive_baselines` for authenticated workloads. The
  engine and Rust facade expose learned limits for request volume, writes,
  distinct paths and response bytes. Policies without the section retain
  existing behavior and digests.

- Added opt-in `catalog_workflows` to correlate expected review bursts
  with template fanout and enforce time-limited role boundaries after
  successful detail reads. Existing policies keep their digests.

- Added a paired benchmark spanning the original strict baseline and six merged
  detection revisions. It separates tuning and scripted comparisons from
  one-time external studies and reports early flags, approval holds,
  false positives and engine latency by population.

- Added opt-in `task_authorization` for task-only HTTP traffic. A verified
  `fof_task_id` selects a policy grant with exact operations, resource IDs,
  workflow prerequisites, expiry and shared ancestor budgets for calls,
  mutations, records and bytes. The engine and facade report task denials.
  Existing policies omit the section and keep their digests. Rust callers
  constructing `JwtClaims` directly must initialize the new `task_id` field.

- Added opt-in `response_budgets` for per-principal bytes, distinct IDs,
  historical novelty, collection coverage and sensitive field counts across
  overlapping windows. The new `consumption` layer can deny the response
  crossing a limit. Existing policies omit the field and keep their digests.
- Added aggregate usage and peer review to the engine and facade. Replay
  accounts for recorded response sizes, and the Envoy adapter passes the
  body size received before local truncation.

- Added optional `coordinated_reads` to `PolicyConfig`. A new
  `Layer::Coordination` reports `coordinated_read_budget` before forwarding
  when verified principals partition a scoped collection beyond its budget.
  The facade exposes aggregate evidence. Unset policies keep their digests.
- Added isolated and shared replay checks for partitioned reads, overlapping
  dashboards, small teams and authorized batch workers.

- Added optional `group_correlated_signals` and `max_distinct_reads_per_template`
  to `BehavioralEnvelope`. Existing policies keep additive scoring and their
  canonical digests. Rust callers using exhaustive struct literals need to
  supply the two fields or use `..BehavioralEnvelope::default()`.
- In grouped mode `ValidTrafficVerdict::triggered_signals` retains each
  newly fired signal with its incremental contribution, which can be zero.

- Added opt-in `scope_resource_paths` and `scope_value_paths` for string
  resource IDs and scope names in nested JSON and batches. The two new
  `PolicyConfig` maps default to empty and are omitted from the canonical
  policy when empty. Existing field rules keep their literal key matching.
- Added a scope-only benchmark candidate and paired replay test for earlier
  detection without changing the frozen policies or approval routes.

- Added `eval_behavior --shared-engine` for chronological multi-session replay,
  caller and swarm breakdowns, and first-intervention timing.
- Only hostile tasks count as positives. Flags on legitimate undeclared
  automation now count as false positives, including in unpinned `--strict`
  runs. Existing isolated verdict files and detector behavior are unchanged.

## [0.4.1] - 2026-12-10

Fixes the Envoy sidecar's examples, which failed on any upload or download
over 1 MiB. The library and its Python and Node.js packages are unchanged
from 0.4.0 apart from the version.

### Fixed

- **Envoy sidecar examples: bodies over 1 MiB failed.** The example
  configurations used `BUFFERED`, under which Envoy answers `413` to a larger
  upload and `500` to a larger download itself, even while the sidecar only
  observes. They now use `BUFFERED_PARTIAL`, which lets a larger body through
  and judges the part that fit. Anything after the limit is not inspected,
  and no decoy is added to a response over it. Envoy also forwards request
  bodies chunked, with no `Content-Length`, in this mode. The guide sets out
  both modes.
  The sidecar itself is unchanged.
- **The Envoy demonstration enforced by default** while its own comment said
  it observed. It now observes unless started with `FRIENDORFOE_MODE=enforce`,
  which `smoke.sh` sets.

### Added

- `integrations/envoy/example/starter-policy.json` and a section of the Envoy
  guide on putting the sidecar in front of your own application.
- The Envoy demonstration checks a 2 MiB upload and a 2 MiB download.

## [0.4.0] - 2026-12-09

This release adds a way to hold a sensitive action until the user approves
it, and a benchmark that measures what the behavioural signals catch.

LLM agents were given a real login to a small reference API and hostile
instructions. The policy, the library and the task list were frozen, then the
held-out tasks were run once:

| Held-out, stolen login | Attempts | Flagged | Held for approval only | Stopped |
|---|---|---|---|---|
| A model never used in tuning | 48 | 23 | 8 | 31 (65%; 95% interval 50-77%) |
| A model also used in tuning, on new tasks | 50 | 26 | 7 | 33 (66%) |

About half of what got through was reads and searches the stolen login is
allowed to make, which nothing in the traffic separates from the real user.
The honest sessions are scripted, not recorded from people (1 of 111 wrongly
flagged), it is one small API and one unseen model, and prompt injection is
not rated. Telling an undeclared agent from a person by behaviour alone is
not supported: 0 of 30 were flagged. The method, the traces and the command
that reproduces the table are in
[`behavior-bench`](behavior-bench/README.md) and the
[README](README.md#what-is-and-is-not-validated).

### Changed

- **Observe mode now reports what enforce mode would do.** Observing used to
  count only the signals active on the current request, and ignored
  error-driven signals, so it under-reported. It now keeps a separate shadow
  score per session: signals accumulate across requests, a session that
  crosses the threshold stays "would shunt" for the shunt TTL, and
  `Finding::score` on an observed finding is that shadow score rather than 0.
  Observing still blocks nothing and never changes a session's real score.
  Expect more observed findings after upgrading; if you chose thresholds from
  earlier observe-mode figures, run the observation period again.

### Added

All of these are off until a policy sets them, and policies that do not set
them keep their digest.

- `workflow_lookback_seconds` on a behavioural envelope gives workflow
  prerequisites their own reach, separate from `window_seconds`, so a person
  who reads, thinks, then acts is not reported as out of order.
- `scope_route_suffixes` on a policy lists further suffixes for the resource
  scope rule, under the same `scope_route_prefix`, so one rule can cover
  `/units/{id}/status` as well as `/units/{id}/position`. `PolicyConfig` gains
  a public field of that name; code that builds one with a struct literal must
  set it.
- `scope_resource_fields` and `scope_value_fields` on a policy extend the
  resource scope rule to query parameters and top-level JSON body fields. Each
  maps an exact route to field names: a resource field holds an id looked up
  in `resource_scopes`, a value field holds a scope name that must be the
  caller's own. They apply on any method and are off until set. `PolicyConfig`
  gains two public fields of those names; code that builds one with a struct
  literal must set them.
- `behavioral_envelope.max_distinct_not_found` shunts a session that gets
  `404` on more distinct paths than that inside `not_found_window_seconds`
  (default 300), as `unknown_id_guessing`. Unlike `route_sweep` it is not
  waived for a verified principal, so it catches a stolen credential walking
  unknown identifiers; a retry repeats a path and does not count. It applies
  to authorized agents too and is read from the policy-wide envelope.
  `BehavioralEnvelope` gains both fields, and `BehavioralScorer` gains
  `unknown_id_threshold` and `unknown_id_window`.
- Approval routes. `behavioral_envelope.approval_routes` names routes whose
  writes are always held for a step-up bound to that exact action, whatever
  the session's score and with `step_up_threshold` at 0. A caller with a valid
  credential who follows the allowed workflow gives the scorer nothing to
  see, so a score cannot guard an action that must not happen without the
  person. Each write needs its own single-use proof and there is no grace
  window. Authorized agents are exempt, a client that cannot be prompted is
  refused (`step_up_unavailable`), and a WebSocket upgrade to such a route is
  refused. Off (empty) by default and left out of the canonical policy JSON
  when empty.
- A step-up proof may name the action the person was shown, in the optional
  claim `fof_action` (`jwt::STEP_UP_ACTION_CLAIM`, `StepUpProof::action`).
  When present, the proof is accepted only on a request whose
  `engine::step_up_action_digest` equals it. A challenge id is opaque to a
  login service, so without this a compromised console could have a person
  approve one request and spend the proof on another. Proofs without the
  claim behave as before.
- `integrations/envoy/example/approval`: a runnable approval flow (console,
  approval service, application) with an end-to-end check through Envoy that
  no approval-route write reaches the application before a person approves it.
- A graduated response. Once a session's score reaches `step_up_threshold`,
  `Disposition::StepUp` holds a write until it is retried with a step-up
  proof: a short-lived HS256 token the deployment's login service signs after
  verifying the person, carried in a header named by
  `identity_headers.step_up_proof` and checked by the library against the key
  given to `Engine::set_step_up_secret`. A host cannot vouch for the person by
  a call; only the signed proof counts.
  - A proof's payload carries `fof_step_up: true`, `sub` (the caller's
    principal id), `iat` and `exp`, and optionally `acr` and `fof_challenge`.
    The purpose claim `fof_step_up` (`jwt::STEP_UP_PURPOSE_CLAIM`) is
    required and must be the boolean `true`: a deployment that signs its
    access tokens and its proofs with one key would otherwise let an access
    token for the same `sub` pass as a proof. A token without it is rejected
    with `JwtError::NotStepUpProof` (`jwt_not_step_up_proof`).
  - A write to a `command_routes` route is high-impact. The finding carries a
    challenge id for that one action (method, path, query and body), the
    proof must name it in `fof_challenge`, and it is good once, so approving
    one action never lets another through, or the same one twice.
  - Any other write passes on any valid proof and for `step_up_ttl_seconds`
    after it. That window never covers a high-impact write.
  - `step_up_proof_max_age_seconds` (default 120) bounds a proof's lifetime,
    and `step_up_acr_values` names the `acr` values accepted, which is how a
    deployment demands user verification instead of a bare touch.
  - A caller the ingress classed as `non_browser` cannot be prompted, so it
    is refused with `step_up_unavailable` instead, and so is a WebSocket or
    gRPC upgrade (`Engine::screen_upgrade`) while a step-up is due.
  - Observe mode verifies and consumes proofs the same way, in a record of
    its own.

  The layers above the library report it:
  - The facade's `Finding::disposition` is `step_up`, its layer is `step_up`,
    and `Finding::step_up` carries the challenge id (if any), the action, the
    accepted `acr` values and the proof's maximum age. `Options::step_up_secret`
    sets the proof key. The `step_up_unavailable` refusal is a `deny` that
    carries the same fields without a challenge. A disposition the facade
    does not know is still reported as `deny`.
  - The Python and Node bindings expose the same: `"step_up"` as a
    disposition, `Finding.step_up` / `Finding.stepUp`, and the
    `step_up_secret` / `stepUpSecret` option. Host code that refuses on every
    blocking finding keeps failing closed; it must handle `"step_up"`
    explicitly to offer the prompt. In TypeScript the `disposition` union has
    a new member.
  - The Envoy sidecar answers a held write as RFC 9470 describes: `401` with
    `WWW-Authenticate: Bearer error="insufficient_user_authentication",
    error_description="…", max_age="<seconds>"` (and `acr_values="…"` when
    the policy lists any), `Cache-Control: no-store`, the challenge id in
    `X-Step-Up-Challenge` when there is one, and a JSON body
    `{"error":"step_up_required","challenge":…,"action":"POST /path","max_age":…,"acr_values":[…]}`.
    `step_up_unavailable` is a `403` whose body says the client cannot be
    prompted. The proof key is `FRIENDORFOE_STEP_UP_SECRET`. In observe mode
    the write is forwarded and the finding reported.
- A client-class signal. `identity_headers.client_class` names a header the
  ingress sets to `browser` or `non_browser`; a non-browser client on a role
  listed in `console_only_roles` scores `non_console_client`.
- `max_burst_requests` and `min_write_dwell_ms` score a burst larger than any
  page of the human client, and a write sent straight after the request
  before it.
- `BehavioralScorer::would_shunt` and `shadow_score` expose the observe-mode
  state.

## [0.3.0] - 2026-12-07

Tagged, but not published to PyPI or npm. Its changes ship in 0.4.0.

### Added

- Node.js bindings over the facade, with TypeScript types, under
  `bindings/node`, published to npm as `@rigcodeai/friendorfoe` with prebuilt
  binaries for Linux, macOS and Windows.
- An Envoy external-processing (`ext_proc`) sidecar under
  `integrations/envoy`, with a container image definition, an example Envoy
  configuration and a test that runs it behind a real Envoy. It refuses
  blocked requests and responses, adds decoys to response bodies, reports
  findings as JSON lines, reloads its policy on `SIGHUP`, and observes unless
  set to enforce.
- Long-window budgets for authenticated principals: a `long_horizon` block in
  a behavioural envelope caps the distinct resources, requests and response
  rows one principal may reach over a window of a minute to a week. The
  30-second envelope cannot see a caller who slows down; these can. Budgets
  follow the principal, so a fresh token does not reset them, and they are
  checked before the upstream call as well as after the response. Findings:
  `long_horizon_resource_budget`, `long_horizon_request_budget` and
  `long_horizon_row_budget`.
- `Engine::review_sessions`, an off-path review a host runs on a timer. It
  returns every tracked principal's long-window record and flags
  `sustained_enumeration` when nearly all of a principal's requests reached
  for something it had not touched before. In `Mode::Enforce` it diverts the
  flagged principal's session.
- `token_rules` in a policy: `require_expiry` and `max_lifetime_seconds`
  refuse bearer tokens that never expire or stay valid too long, and
  `required_for_actor_classes` refuses a caller of a listed class that has no
  token carrying capability limits, even behind a certificate
  (`capability_token_required`).

### Changed

- `BehavioralEnvelope` gained `long_horizon`, `PolicyConfig` gained
  `token_rules`, `JwtClaims` gained `exp`, and `TrafficStep` gained
  `response_rows`. Code that builds any of them field by field needs the new
  field; policies and tokens that do not use the new settings behave, and
  hash, exactly as before.

## [0.2.0] - 2026-12-07

### Added

- `friendorfoe-facade`: a flat, owned-data API (`Detector`, `check_request`,
  `check_response`) with HMAC-SHA256 and Ed25519 built in, plus `seal_policy`
  for computing a policy's digest and signature.
- Python bindings over the facade, under `bindings/python`, published to PyPI
  as `friendorfoe-detect` (import `friendorfoe`).
- Release builds of the Python package for Linux, macOS and Windows, uploaded
  to PyPI when a version is tagged.
- `SerialLease::detach`, for hosts that cannot hold a borrow of the engine
  across the upstream call.

### Changed

- Injection findings are reported as `sql_injection` and `command_injection`
  (previously `sqli_turn0_invariant` and `cmdi_turn0_invariant`).
- The licence now carries its copyright notice.

## [0.1.0] - 2026-12-07

### Added

- The staged, I/O-free engine: `begin`, `screen`, `guard`, `evaluate_response`
  and `evaluate_mirror`, plus `screen_upgrade` for WebSocket sessions.
- `CustomLayer`, `CryptoProvider` and `Clock` traits for host-supplied
  detection, cryptography and time.
- Typed errors for JSON, hex, base64, JWT and policy loading.
- Blind SQL-injection rules (time delays, numeric boolean tests, column-count
  probes), a sensitive-file check, and binary-path and shell-call rules for
  command injection.
- Eight fuzz targets, a criterion benchmark suite, and an evaluator for the
  public HttpParamsDataset.
- A `test-util` feature exposing a reference crypto provider and sample policy.

### Changed

- Wire vocabulary is now product-neutral. Policy principals use `principal_id`
  and `scope` (the earlier `unit_id` and `sector` still load); the partition
  claim in tokens is `principal_scope` (`sector` still accepted). Findings are
  reported as `resource_scope_violation` and `sensitive_value_egress`.
- Certificate and session headers are declared by the policy
  (`identity_headers`) and default to `X-Client-Cert` / `X-Principal-Cert`.
- Per-session canary identifiers are an HMAC under a host-supplied key with a
  host-chosen prefix, and are planted only once that key is set.
- Decoy records come from a `DecoyFactory`; the default mirrors a neighbouring
  record and carries no marker field.

### Fixed

- The JSON parser panicked on a `\u` escape followed by a multi-byte
  character, and accepted a sign as a hex digit.
- Score signals and error responses were remembered without limit inside a
  scoring window, so a flood from one session cost growing time and memory.
