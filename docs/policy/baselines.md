# Learn and calibrate normal behavior

[Policy guide](../../POLICY.md) · [Validate a policy](../../POLICY.md#validate-and-deploy)

## Calibrating behavioral thresholds offline

Use `calibrate_policy` with sanitized, independently labeled tuning traces.
Include legitimate workflows and attempted hostile sessions for the same
application. The [trace format and paired example](../../behavior-bench/TUNING.md#offline-policy-calibration)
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

Rust hosts can use [`calibration::calibrate`](../../crates/friendorfoe/src/calibration.rs)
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
workloads with legitimate seasonal peaks. See the [paired replay](../../behavior-bench/FIXTURES.md#adaptive-baseline-fixture).

## Comparing a workload with its peers

Add `peer_profile` to an `adaptive_baselines` entry to learn from other
verified principals running the same workload. This can catch a new
account reading an unusually large response on its first request.
The [complete example](../../behavior-bench/analysis/peer_profiles.json)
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
[paired replay and limits](../../behavior-bench/FIXTURES.md#peer-profile-fixture).

## Detect a change within a verified session

**Source only after 0.7.0.** The released packages reject this field.

Use `session_changes` for roles that usually stay on one job. Start in
observe mode. If workers often switch jobs, share credentials or export
results after a review, test those paths before considering enforcement.
An authorized reassignment can look exactly like misuse.

```json
{
  "session_changes": {
    "roles": ["operator", "worker"],
    "resources": ["/jobs/{id}", "/jobs/{id}/status"],
    "sensitive_actions": ["POST /exports"],
    "min_reads": 4,
    "max_known_resources": 1,
    "window_seconds": 120,
    "burst_seconds": 5,
    "new_resources": 3
  }
}
```

The example learns from four successful bodyless GETs for the same job
within 120 seconds. Feed the engine both request and response. Failed,
blocked, diverted and mirror-only requests cannot establish the baseline.
The last four qualifying reads must agree on one ID. A caller reading many
jobs from the start can stay outside this rule.

Once established, the engine checks these requests before forwarding.

| Proposed request | Finding |
|---|---|
| POST, PUT, PATCH or DELETE on an unfamiliar job | `session_write_shift` |
| POST /exports, even if the caller exported earlier | `session_workflow_shift` |
| Third distinct unfamiliar job read in five seconds | `session_resource_shift` |

A retry of the same ID counts once. The burst includes pending reads
and the proposed request. Failed or cancelled reads release their places.
New IDs stay outside the established set until the baseline expires.
Returning to the original job can keep that baseline active. Findings
report counts. In observe mode the host still forwards the request.

**Configuration.** Omit the section to disable this layer. Use one ID
namespace per policy. Each resource template has exactly one `{id}` segment.
Literal segments and roles ignore ASCII case. Decoded IDs preserve case.
Query fields do not select IDs. Optional `sensitive_actions` entries are
literal method and path pairs outside those templates. Omit the list for
ordinary transitions. Each list accepts 1–32 entries.

Choose 3–64 reads, at least one known ID and fewer known IDs than reads.
Use a window of 2–3600 seconds, a shorter burst of at least one second
and a threshold of 2–32 new IDs.

**Session boundaries.** Use verified certificate identity or a verified
JWT with a resolved principal, scope and matching role. A shared certificate
shares history. A distinct verified token session starts cold. If a handoff
needs immediate access, use a separate verified session or exclude that
workflow. Keep [authorization checks](access.md) in place throughout.

History stays local to one engine, separately for observe and enforce.
Policy changes clear it. Each mode tracks up to 4,096 sessions. At capacity
new sessions stay untracked until space expires. A 65th simultaneous
unfamiliar read can return a temporary `session_change_capacity` conflict.

See the [paired tests and dispatch replay](../../behavior-bench/TUNING.md#changes-after-a-trusted-start)
for measured false flags.
