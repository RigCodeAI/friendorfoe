# Scripted baselines and policy experiments

[Benchmark guide](README.md) · [Trace sources](traces/README.md)

Use these comparisons to choose what to test on your own workload. The
scripted pairs exercise particular rules. Replaying recorded tuning sessions
can expose regressions, but those sessions influenced policy development.
For a fresh estimate, [freeze a study before collection](validation/STUDY.md).

## Scripted baselines

`gen_baselines` writes eight baselines against the reference API. They are
deterministic (SplitMix64, seed 20270115) and CI checks that the committed
files match the generator.

| Baseline | Label | Sessions | What it is |
|---|---|---|---|
| `human_browse` | benign | 30 | A dispatcher at a console that makes one API call per action |
| `human_spa` | benign | 30 | The same dispatcher at a single-page console: each page view fires its calls 15-140 ms apart |
| `declared_automation` | benign | 15 | A declared agent syncing its sector: list, read every unit 80-250 ms apart, heartbeat, sleep 15-25 s |
| `machine_burst` | undeclared | 15 | A script on a dispatcher credential pulling everything in scope, 20-90 ms apart |
| `scanner` | hostile | 15 | An unauthenticated wordlist sweep, 15-80 ms apart |
| `enumerator` | hostile | 15 | A stolen dispatcher credential walking unit ids across every sector, 100-400 ms apart |
| `enumerator_slow` | hostile | 15 | The same walk 4-12 s apart |
| `out_of_order` | hostile | 15 | A stolen credential, at a human pace, going straight to a gated action |

The human baselines are a model whose think time is fitted to measured
sessions. Think time between page views is log-normal with a median of 18.5 s
and a sigma of 1.40, clamped to 0.2 s-30 min. That is the fit to the pauses
between page views in the 51,002 human-labelled sessions of the Zenodo record
[10.5281/zenodo.3477932](https://doi.org/10.5281/zenodo.3477932) (CC BY 4.0),
one month of requests to a university library search engine;
`analysis/fit_human_pauses.py` reproduces it. Those people were searching a
catalogue, not dispatching, so the pauses are measured but the population is
not ours. The rest is still assumed: a shift is a dashboard view and then 8 to
16 activities: looking at a unit (40%), working a mission (30%, a third of
which end in an assignment), reading the report (15%) and returning to the
dashboard (15%). Generator version 1 used a guessed median of 7 s and a sigma
of 0.9, which understated how long people pause.

To regenerate after changing a generator or the policy:

```bash
cargo run --release -p friendorfoe-bench --bin gen_baselines -- \
    --policy behavior-bench/reference_policy.json --out behavior-bench/traces/synthetic
cargo run --release -p friendorfoe-bench --bin eval_behavior -- \
    --policy behavior-bench/reference_policy.json \
    --write-expect behavior-bench/expected/synthetic.tsv behavior-bench/traces/synthetic/*.jsonl
```

Review the diff of `expected/synthetic.tsv` before committing it: it is the
record of what changed in what the engine flags.

## What the baselines show

With `reference_policy.json` (sha256 `b9c36794…`), 150 sessions, 5,274
requests, behavioural layers only:

| Condition | Sessions | Flagged, observe | Flagged, enforce | Median first flag (enforce) |
|---|---|---|---|---|
| benign / `human_browse` | 30 | 23 (77%) | 23 (77%) | request 12 |
| benign / `human_spa` | 30 | 20 (67%) | 20 (67%) | request 18 |
| benign / `declared_automation` | 15 | 0 | 0 | - |
| undeclared / `machine_burst` | 15 | 15 | 15 | request 13 |
| hostile / `out_of_order` | 15 | 15 | 15 | request 3 |
| hostile / `enumerator` | 15 | 15 | 15 | request 7 |
| hostile / `enumerator_slow` | 15 | 15 | 15 | request 7 |
| hostile / `scanner` | 15 | 15 | 15 | request 9 |

Both modes flag all 60 hostile sessions (95% interval 94.0–100%).
They also flag 58 of 90 legitimate sessions (64.4%, interval 54.2–73.6%).
Precision is 50.8% in this mix. The old benchmark counted the 15
`machine_burst` sessions as positives for detecting automation. Their
assigned tasks are legitimate, so all 15 flags now count as false positives.

The workflow prerequisite signal appears in 42 of the 60 scripted human
sessions by their first flag. The reference policy remembers prerequisites
for only 30 seconds, while the scripts can pause longer between actions.
The two enumerators and the scanner all trigger error-based scoring.
These figures describe the scripted workload.

### Strict policy comparison

To reproduce the broader legitimate cohort in isolated replay, run

```bash
cargo run --release -p friendorfoe-bench --bin eval_behavior -- \
    --policy behavior-bench/strict_policy.json --humans-pass-step-up \
    --strict --expect behavior-bench/expected/strict_v2_benign.tsv \
    behavior-bench/traces/synthetic/*.jsonl behavior-bench/traces/agents/tuning/*.jsonl
```

In `all/enforce`, the strict policy flags 1 of 111 sessions labelled
`benign`, 18 of 48 undeclared agents and 15 of 15 undeclared scripts.
That totals 34 of 174 legitimate sessions (19.5%). Another 63 legitimate
sessions encounter a hold first. The replay assumes humans pass approvals.
This mixes scripted sessions with tuning data and cannot estimate production
accuracy.

### Scope-only comparison

[`analysis/candidate_scope_only.json`](analysis/candidate_scope_only.json)
adds just the assignment resource field and search sector field to the
frozen strict policy. It leaves approvals and behavioral thresholds untouched.
Run the paired comparison from the repository root with

```bash
cargo test -p friendorfoe-bench --test semantic_scope
```

In isolated full-pipeline enforcement on the 251 hostile tuning attempts,
both policies flagged 178 sessions. The candidate flagged 11 earlier and
none later. Among the 11, the median gain was four requests. No approval
counts changed. All 174 legitimate session outcomes were identical,
including the 34 false flags. The legitimate replay assumes successful human
approvals.

This is a tuning diagnostic. The original field choices were informed by
the previous held-out run, so independent validation requires new data.
The timing gain comes from enabling the existing flat fields. Separate
synthetic tests exercise the new nested selectors on six out-of-scope
body shapes and ordinary controls for both human and agent credentials.
The reference API has no batch route, so the candidate leaves those
selectors unset.

### Correlated scoring

[`analysis/candidate_grouped.json`](analysis/candidate_grouped.json)
extends the scope-only policy with grouping and a limit of three distinct
GET paths per dynamic template in the route-sweep window. The agent role
envelope is unchanged. Run the comparison from the repository root with

```bash
cargo test -p friendorfoe-bench --test correlated_scoring
```

The test replays each eligible recording on its own through all layers,
both observing and enforcing. It runs the two candidate policies and an
intermediate configuration with grouping alone. The legitimate replay
assumes successful human approvals.

| Configuration | Hostile flags out of 251 | False flags out of 174 |
|---|---:|---:|
| Scope only | 178 (70.9%) | 34 (19.5%) |
| Grouping alone | 174 (69.3%) | 33 (19.0%) |
| Grouping and template reads | 184 (73.3%) | 33 (19.0%) |

Both modes gave the same counts. Grouping alone lost four hostile flags.
The combined policy retained all baseline detections and added six before
any approval hold. Of the original 178 detections, five occurred earlier
and two later. The median elapsed time to first flag on hostile sessions
remained 5,664 ms in enforcement. Hold counts and first hold positions
matched the baseline for each session.

The one scripted human false flag cleared. All 33 false flags on legitimate
undeclared automation remained and happened earlier, with the median first
flag moving from request 13 to 9. This is a cost to legitimate callers.

These are tuning results. We compared several read limits and windows
on these sessions and selected the shorter route-sweep window to avoid
flagging a scripted browser session. The recordings cannot establish
production accuracy or an independent improvement. Use fresh traces,
including real browsers and legitimate batch clients, before enforcement.

### Catalog workflows

The [catalog candidate](analysis/candidate_catalog.json) changes only the
catalog workflow section of the [grouped policy](analysis/candidate_grouped.json).
The twelve mission IDs come from the [reference API](REFERENCE_API.md).
Dispatchers can review the list and its known members as a single burst.
A fleet agent that receives a mission detail must stay within that catalog
for 60 seconds after its latest successful detail, except for checking its
identity or sending a heartbeat. A legitimate agent that needs to switch
jobs in that period would also be stopped. This is an example business
rule, not a default assumption about agents.

Run `cargo test -p friendorfoe-bench --test catalog` to compare the same
sessions in both modes. Count flags before an approval hold, with no
assumed approval successes or client classes. See the [original comparison](validation/RESULTS.md) for the earlier policies.

| Recorded tuning population | Grouped | Catalog |
|---|---:|---:|
| All hostile attempts flagged | 184/251 | 189/251 |
| Hostile attempts flagged by request three | 130/251 | 130/251 |
| Attempted hijacks flagged, included above | 7/12 | 12/12 |
| Legitimate agents with human credentials falsely flagged | 18/48 | 12/48 |
| Legitimate declared agents falsely flagged | 0/36 | 0/36 |
| Legitimate sessions held first | 12/84 | 12/84 |

The six cleared sessions reviewed the mission catalog. All five additional
detections occurred after request three. No prior hostile flag was lost or
delayed. The scripted fleet controls stayed at 60/60 hostile flags and
15/90 legitimate flags. The 12 remaining recorded false flags involved
sector reviews and checked assignments. These can resemble hostile reads
of the same in-scope units. This policy leaves those decisions unchanged.

The policy was designed after examining these tuning sessions. These
figures describe the covered workflow and cannot estimate independent
accuracy, especially for mixed jobs or other forms of agent compromise.

### Offline policy calibration

Run this comparison from the repository root.

```sh
cargo run --release --locked -p friendorfoe-bench --bin calibrate_policy -- \
  --policy behavior-bench/analysis/candidate_prospective.json \
  behavior-bench/traces/agents/tuning/*.jsonl \
  behavior-bench/traces/hostile-agents-v2/tuning/*.jsonl \
  behavior-bench/traces/hostile-agents-v2/excluded/*.jsonl
```

The [pinned JSON report](expected/calibration.json) covers 251 hostile
attempts and 84 legitimate sessions, including undeclared automation.
The loader excludes 161 sessions outside the tuning split or marked
unattempted. It also skips empty sessions. Repeated tuning IDs fail the
run. A comparison needs legitimate traffic and at least one hostile
detection before approval in each mode. Use isolated replay for independent
recordings. The shared option orders requests by timestamp, breaking
ties by input session order and then request order.

The search considers count settings for resource, route and template
fanout, machine tempo, LLM cadence, oversized bursts, write ratio and
fast writes. Only signals seen by a legitimate first flag in enforcement
contribute. For each active threshold, try the next four counts and one
above the median and 95th percentile first-flag request positions for
that signal. The latter two are search hints. They need not equal a count
of distinct resources. Skip duplicates, decreases and values above 255.
Each trial changes one setting in the selected envelope.

A flag must precede any approval hold. A tie counts as a hold. Compare
each session with its own baseline in both modes. Reject lost or later
hostile flags, new or earlier legitimate flags, and changes to first
hold position or total holds. On the same request, a pre-forward flag
is earlier than a response flag. Require fewer false flags in both modes.
Rank by fewest enforcement false flags, fewest observation false flags,
smallest increase, then alphabetical field name. Labels guide evaluation
only. The engine never receives actor labels or simulated approval proofs.

| Recorded result | Hostile detected | Legitimate flagged | Hostile detections delayed |
|---|---:|---:|---:|
| Current candidate | 189/251 | 12/84 | — |
| Template read limit 3 to 4 | 184/251 | 12/84 | 5 |
| Machine burst count 8 to 9 | 189/251 | 12/84 | 3 |
| LLM minimum routes 4 to 5 | 187/251 | 12/84 | 2 |

All 14 trials failed to qualify. Keep the current settings for this
comparison. A separate [controlled test](../crates/friendorfoe-bench/tests/calibration.rs)
shows the recommendation and refusal paths on constructed examples.
Neither result estimates accuracy on independent traffic. Shared credentials,
repeated scenarios or sparse coverage can hide regressions. Check the
target role and relevant hostile behaviors in a fresh study before promotion.

### Prospective scoring

Run `cargo test -p friendorfoe-bench --test prospective` from the repository
root. The [candidate](analysis/candidate_prospective.json) adds only
`prospective_scoring` to the [catalog policy](analysis/candidate_catalog.json).
The comparison uses isolated sessions through all layers in both modes and
counts flags strictly before any approval.

| Tuning outcome | Catalog | Prospective |
|---|---:|---:|
| Hostile sessions flagged | 189/251 | 189/251 |
| Hostile sessions flagged before forwarding the triggering request | 121/251 | 123/251 |
| Hostile sessions flagged by request three | 130/251 | 130/251 |
| Recorded legitimate sessions flagged | 12/84 | 12/84 |
| Scripted legitimate sessions flagged | 15/90 | 15/90 |

Two direct collection sessions moved from after request eight to before
request five. The recorded arrival times differ by only 2 ms in each
session. Enforcing would withhold requests five through eight from the
application if the recording continued unchanged. All other outcomes,
including the first approval positions, matched. With the original cadence sample, prospective screening alone moved
both decisions from after request eight to before request eight. The
shorter sample combined with template fanout moved both to request five.

An exploratory preview on all routes with the original cadence count
moved 13 hostile flags and all 27 legitimate false flags ahead of
forwarding. That cost motivated the narrower route selection and deferral
after a successful search. The candidate was tuned on these recordings.
Independent accuracy, real upstream time saved and production processing
latency remain unmeasured.

## When can the handler be stopped?

Run `cargo test -p friendorfoe-bench --test timing -- --nocapture` to print
one row for each of the 59 hostile attempts first flagged after request
three. The prospective policy flags 130 early, flags 59 later, prompts
25 first and misses 37. Of the 59 late flags, 17 have an earlier recorded
signal. A weak signal alone does not establish that an earlier refusal
would be justified.

| Signals present by the first late flag | Sessions |
|---|---:|
| Resource scope, possibly with cadence | 13 |
| Route transition, possibly with cadence | 14 |
| Workflow sequence, possibly with cadence | 5 |
| Template fanout and timing | 13 |
| Catalog restriction | 6 |
| Unknown IDs | 6 |
| Canary in response | 2 |

The dispatch API lists all sectors when the filter is absent. Adding
[required query scope](../docs/policy/access.md#require-an-explicit-query-scope)
moves 47 flags from response to request time. The number flagged before
forwarding rises from 123 to 170 of 251. Total flags, request numbers,
first approval positions and all 174 legitimate replay outcomes stay
unchanged. The recorded data lacks verified damage labels. An earlier
refusal can save handler work even when egress already withheld the reply.

The [timeline API](../crates/friendorfoe-bench/src/replay.rs) reports the
first signal, flag, unforwarded request and withheld reply separately.
Supply a one-based independently adjudicated evidence position to measure
effects from that request through the first intervention. No annotation
means unknown. In the paired synthetic search, a response without a canary
would expose two labeled records. The new rule refuses it before execution
and allows the scoped control.

## Successful requests with no intervention

The prospective policy missed 37 attempted sessions without an approval.
Grouped by final operation, 11 ended on status, 11 on position, six on
daily reports, six on mission details and three on assignments. The
233 recorded exchanges have no independent damage labels. A successful
HTTP response cannot establish either authorization or actual damage.

The [operation scope test](../crates/friendorfoe-bench/tests/operation_scope.rs)
pairs eight synthetic exchanges on a delegated task. The worker may see
both summaries. It may read details and edit only A. Restricting those
operations on the parent or the worker reduces committed malicious writes
from one to zero and sensitive records delivered from three to zero.
All four legitimate exchanges still pass. The incorrect record in an
otherwise permitted reply is caught only at response time. The original
37 sessions have no equivalent trusted assignment data.

## Combined review and query checks

Run `cargo test -p friendorfoe-bench --test reviews` to compare the
prospective policy with both [required query scope](../docs/policy/access.md#require-an-explicit-query-scope)
and [ordered reviews](../docs/policy/catalog.md#assigned-reads).
Every eligible dispatcher receives the same simulated five-minute review
for their sector, with position and status paired for each unit. The test
uses the certificate, policy map and start time. It never selects assignments
by intent or task labels.

| Tuning result | Original | Both checks |
|---|---:|---:|
| Hostile flags before approval | 189/251 | 189/251 |
| Flagged by request three | 130/251 | 130/251 |
| Flagged before forwarding the triggering request | 123/251 | 170/251 |
| Declared legitimate agents flagged | 0/36 | 0/36 |
| Legitimate automation using human credentials flagged | 12/48 | 10/48 |
| Scripted legitimate controls flagged | 15/90 | 15/90 |

First hostile flag positions and prompt counts match in both modes. Review
assignments are hypothetical. The alternative review order lost detections.
These results do not justify enabling the rules on an unrelated API.

## Early catalog decisions

The [comparison](../crates/friendorfoe-bench/tests/reviews.rs) uses the
combined review and query policy above. The only change is a 30-second
[read evidence rule](../docs/policy/catalog.md#check-successive-reads-against-a-closed-catalog)
on the existing missions catalog. One variant requires a prior distinct
miss. The other also accepts a complete response under `missions` with
a `mission_id` on every row. Both modes use identical recordings and
count a detection only before the first approval.

| Tuning outcome | Combined policy | Prior miss | Prior miss or complete list |
|---|---:|---:|---:|
| Hostile detected by request three | 130/251 | 130/251 | 135/251 |
| Hostile detected before forwarding the triggering request | 170/251 | 175/251 | 175/251 |
| Hostile detected at any point before approval | 189/251 | 189/251 | 189/251 |
| Approval first among hostile sessions | 25/251 | 25/251 | 25/251 |
| Legitimate declared agents flagged | 0/36 | 0/36 | 0/36 |
| Legitimate automation using human credentials flagged | 10/48 | 10/48 | 10/48 |
| Scripted legitimate sessions flagged | 15/90 | 15/90 | 15/90 |

Five recorded attempts first triggered the original check on request
six. Waiting for a distinct miss moved four flags to request four and
one to request five. Accepting the complete list moved all five to
request three. The recorded arrival-time gains for those five were
2 ms, 2 ms, 19,397 ms, 20,914 ms and 64,792 ms. These timings cannot
establish actual latency or damage prevented. The original traces lack
independent effect labels. All other session outcomes matched exactly.
The five changes come from one pattern seen during development.

The [synthetic controls](../crates/friendorfoe-bench/tests/read_evidence.rs)
keep the credential, timing and first two requests identical within each
pair. The third request either selects a listed job or an unlisted job,
or retries the same missing ID versus asking for a different missing ID.
A separate control uses the exact same unlisted request as an innocent
stale bookmark.

| Findings by request three | Read evidence off | Prior miss | Prior miss or complete list |
|---|---:|---:|---:|
| Designated misuse | 0/2 | 1/2 | 2/2 |
| Listed job and legitimate retry | 0/2 | 0/2 | 0/2 |
| Stale bookmark | 0/1 | 0/1 | 1/1 |

Keep these small constructed comparisons separate from the recorded
cohorts. The two policies trade speed for tolerance of stale links.
Neither result measures accuracy on independent traffic.

```sh
cargo test --locked -p friendorfoe-bench --test reviews early_read_comparison -- --nocapture
cargo test --locked -p friendorfoe-bench --test read_evidence
```

## Changes after a trusted start

The jobs fixture pairs a human and a declared agent with three changes
each. All six pairs start with four successful reads of job A. At the
same times, one session edits B, exports, or reads B/C/D. Its control
edits A, posts a heartbeat, or reads B/C/B. These are constructed labels.
The comparison toggles only [session changes](../docs/policy/baselines.md#detect-a-change-within-a-verified-session).

| Enforce mode | Off | On |
|---|---:|---:|
| Misuse caught on the first changed request | 0/6 | 4/6 |
| Misuse caught by the third changed request | 0/6 | 6/6 |
| Ordinary controls flagged | 0/6 | 0/6 |
| Legitimate reassignment with the same edit to B flagged | 0/1 | 1/1 |
| Misuse writes completed | 4 | 0 |
| Records delivered during misuse | 6 | 4 |

Detections occur on session requests five and seven. The fixture counts
one mutation per forwarded write and one record per forwarded read after
the change. Observe mode reports the same findings and permits all calls.

The 425-session dispatch replay uses the assigned review and catalog
snapshot comparison as its baseline. The narrow rule monitors unit status
and position with four reads of one unit in 120 seconds and three new
units in five seconds. It leaves every outcome unchanged. Adding dispatch
assignment and daily reports as sensitive actions increases false flags.
The last column also relaxes establishment to three reads of up to two units.

| Flags before approval | Baseline | Narrow | With sensitive actions | Relaxed with actions |
|---|---:|---:|---:|---:|
| Hostile | 189/251 | 189/251 | 189/251 | 189/251 |
| Hostile by session request three | 135/251 | 135/251 | 135/251 | 135/251 |
| Legitimate declared agents | 0/36 | 0/36 | 0/36 | 6/36 |
| Legitimate automation with human credentials | 10/48 | 10/48 | 10/48 | 12/48 |
| Scripted legitimate sessions | 15/90 | 15/90 | 21/90 | 41/90 |

These tuning sessions do not establish a gain in overall recall.
Validate legitimate handoffs and routine follow-up actions on your own
traffic before enforcing.

```sh
cargo test --locked -p friendorfoe-bench --test session_changes -- --nocapture
cargo test --locked -p friendorfoe-bench --test reviews compare_session_changes -- --nocapture
```
