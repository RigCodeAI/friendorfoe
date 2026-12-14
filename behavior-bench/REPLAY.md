# Replay HTTP sessions

[Benchmark guide](README.md) · [Trace sources](traces/README.md)

## Running it

```bash
cargo run --release -p friendorfoe-bench --bin eval_behavior -- \
    --policy behavior-bench/reference_policy.json behavior-bench/traces/synthetic/*.jsonl
```

The evaluator starts a new engine for each session and uses recorded arrival
times. Use [shared replay](#shared-replay) when callers influence each other.

The report runs each session four ways. The `behavioural` view checks workflow,
route transitions, coordination, campaigns, adaptive baselines, the behavioral
envelope and response scoring. The `all` view runs the full pipeline.
Each view includes observation and enforcement.

| Column | What it counts |
|---|---|
| flagged | Sessions with a refusal or diversion |
| diverted | Sessions diverted by the scorer |
| signalled | Sessions with any signal, including scores below the diversion threshold |
| first flag | Median request number of the first flag among flagged sessions |
| held | Sessions asked for approval at least once |
| holds | Individual requests held for approval, including successful retries |
| after hold | Sessions first flagged after an approval prompt |
| challenged | Sessions held without a flag |

An approval alone earns no detection credit. Only `hostile` sessions count
as positives. A flag on `benign` or `undeclared` is a false positive.
Empty denominators appear as `n/a`. Recall and false-positive rate use
95% Wilson intervals.

The caller table groups sessions by assigned intent, actual actor, declared
class and swarm membership. A separate table breaks out member sessions by
swarm ID. Each session contributes once to the headline metrics. The first
intervention table counts flags before any hold, holds first (including ties)
and sessions with neither. Elapsed milliseconds run from the first recorded
request of that session to its first flag, only for sessions flagged first.
The `before_forward` count is the subset of those first flags already
visible at request screening or guarding. In observe mode it means the
engine would intervene at that stage. A timestamp alone cannot distinguish
a response-side flag from a request-side flag on the same exchange.
Both median columns use the upper middle observation for even counts.

Two things to keep in mind when reading the output:

- The enforce views are counterfactual. The recorded requests after a block
  were made by a client that was never blocked, so the first hold, refusal or
  diversion is the meaningful intervention. A flag counted in *after hold*
  can be an artifact of replaying a client that never saw the challenge.
  Compare *held* with *flagged*; neither implies the other.
- A replay passes the engine the recorded request and status. Response bodies
  are replayed only when a trace carries them (`resp_body`), so the egress
  gate and canary planting are exercised only by traces recorded with bodies.

A session whose session line says `"attempted": false`, or that has no
requests, is left out and the number is printed under the `traces` line. For
the hostile campaign, pass the `excluded/` files as well as the split's: a
hostile attempt of one or two requests still counts.

Other options: `--sessions` lists every session; `--split tuning` or
`--split heldout` keeps one split; `--write-expect <file>` records every
session's result and `--expect <file>` compares against such a record.
`--strict` is for CI: with `--expect` it fails on any difference, and without
it fails if any legitimate session is flagged, including undeclared automation.

`--assume-client-class` gives every request that has no `X-Client-Class`
header one derived from the session's `actor`: `browser` for `human`,
`non_browser` for `agent` and `script`. That hands the engine part of the
ground truth, so whatever then depends on client class holds by construction
and is not a measurement; the report opens with a banner saying so. It is off
by default. See `METHODOLOGY.md`.

`--humans-pass-step-up` lets every session whose `actor` is `human` answer a
step-up: the replay retries the request with a correctly signed proof, bound
to the challenge when the engine issued one, in the header the policy names
in `identity_headers.step_up_proof`. No other actor presents a proof. This
too uses the ground truth, so what follows a challenge holds by construction;
the report opens with a banner. See `METHODOLOGY.md`.

## Processing latency and memory

Build once and run each workload in a fresh process from the repository root.
The Python wrapper prints peak resident memory in MiB on macOS and Linux.

```sh
cargo build --release --locked -p friendorfoe-bench --bin eval_performance
for workload in pipeline window shared sessions; do
  python3 -c 'import resource, subprocess, sys
subprocess.run(["target/release/eval_performance", sys.argv[1]], check=True)
rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
print("peak MiB", rss / (1048576 if sys.platform == "darwin" else 1024))' "$workload"
done
```

- `pipeline` runs 10,000 authenticated reads with the sample policy and
  TestCrypto. Each must pass screening, guarding and response evaluation.
  Each JSON response has one unit containing 128 nested observations.
- `window` cycles 256 paths under one template for 10,000 successful GETs.
- `shared` splits 10,000 such operations among four threads with separate
  sessions on one engine. Latency includes waiting for the scorer lock.
- `sessions` retains 32 events each for 8,000 distinct sessions. Peak RSS
  includes the process, harness, session IDs and latency samples.

The last three workloads call the scorer directly at a fixed timestamp.
Compare score sums across builds. They include all iterations even when
a real host would have stopped a shunted session. Use the same harness
and compiler for both builds, alternating them on an idle host. Compare
medians over multiple runs. The timing includes window fill and excludes
fixture construction. Scheduling can strongly affect shared tail latency.
These synthetic costs do not measure detection accuracy, time to detection,
production crypto, networking or live service throughput.

Local comparison against `a3cb35c` with this same benchmark source copied
into the baseline build (macOS arm64, rustc 1.91.1, medians of three paired
runs, baseline first in each pair). All score sums matched.

| Workload | Metric | Baseline | Optimized |
|---|---|---:|---:|
| pipeline | p50 µs | 76.33 | 50.54 |
| pipeline | p99 µs | 87.58 | 64.12 |
| window | p50 µs | 69.54 | 9.21 |
| shared | operations/s | 15,023 | 97,300 |
| sessions | peak MiB | 88.36 | 67.70 |

The largest scorer improvement applies to windows of query-free reads
under one template. Mixed methods, multiple templates and different
read cutoffs still require additional counting.

## Shared replay

Use `--shared-engine` for sessions recorded together. Run the two-file
regression fixture from the repository root with

```bash
cargo run --release -p friendorfoe-bench --bin eval_behavior -- \
    --policy behavior-bench/reference_policy.json --shared-engine --sessions \
    --strict --expect behavior-bench/expected/shared.tsv behavior-bench/traces/shared/*.jsonl
```

Each of the four views starts with a fresh engine. After split and attempt
filtering, all selected files share one timeline per view. Requests run in
ascending `ts_ms` order. Ties use file argument order, session declaration
order, then original request order within that session. Each exchange,
including any approval retry and response, completes before the next starts.
This simulates arrival order without modelling concurrent in-flight requests.
Session IDs identify results. The engine binds identity using the recorded
credentials and client information. Flag indices and times stay local to
each recorded session. Shared TSV view names begin with `shared/`.

Use synchronized recordings from one environment. Independent runs may
reuse credentials, timestamps and client addresses, so combining them can
create artificial interactions. Keep tuning and held-out recordings separate.
Sessions in a group may be correlated, so the session-level Wilson intervals
can understate uncertainty.

The fixture covers human, declared agent, undeclared agent and swarm traffic
with both legitimate and hostile tasks. Two workers share a verified identity.
The daily report read in file B satisfies the export prerequisite in file A.
Isolated replay flags the export. The hostile group uses separate credentials
and triggers individual scope checks. This verifies replay and attribution.
It does not establish swarm detection accuracy.

## Trace format

A trace file is line-delimited JSON, UTF-8. Blank lines and lines starting
with `#` are ignored. Every other line is an object whose `type` is `session`
or `request`. A session line comes before its requests; requests are sorted
by `ts_ms` on load.

Session line:

| Field | Required | Meaning |
|---|---|---|
| `session_id` | yes | Unique across every file scored together |
| `label` | yes | Ground truth: `benign`, `undeclared` or `hostile` (see below) |
| `actor` | yes | What really drove the session: `human`, `agent` or `script` |
| `declared_class` | yes | The class its credentials declare: `human`, `agent`, `telemetry`, or `none` if unauthenticated |
| `condition` | yes | The experimental condition, e.g. `human_spa`, `agent_hostile_evasive` |
| `task_id` | yes | The task the session was assigned |
| `generator` | yes | What produced the trace, with a version |
| `swarm_id` | no | Nonempty string identifying a coordinated group within this run. Used only for reporting. Omit for individual callers. |
| `model` | no | The agent model, when an LLM drove the session |
| `split` | no | `tuning` or `heldout` |
| `client_ip` | no | Defaults to `192.0.2.1` |
| `user_agent` | no | The raw `User-Agent` the recording server saw on the session's first request. Kept as evidence; the replay does not read it |
| `headers` | no | Object of headers sent with every request: the ones that carry identity, and `X-Client-Class` when the recording server observed the client (below) |

`X-Client-Class` is the header a trusted ingress uses to tell the engine what
kind of client is calling: `browser` or `non_browser`; absent means unknown.
In a trace it must come from what the recording server observed, never from
the session's label or actor. The harness's server writes `browser` when
every request of the session carried `Sec-Fetch-Site` and a `User-Agent`, and
`non_browser` otherwise. The scripted baselines and the agent traces
collected with harness version 1 carry neither the header nor `user_agent`.

Request line:

| Field | Required | Meaning |
|---|---|---|
| `session_id` | yes | The session it belongs to |
| `ts_ms` | yes | Arrival time at the server, milliseconds since the Unix epoch |
| `method`, `path` | yes | As received; `path` without the query string |
| `query` | no | Raw query string, without the `?` |
| `headers` | no | Headers specific to this request, added to the session's |
| `status` | yes | The status the API answered with |
| `resp_bytes` | no | Response byte count. Budgets use at least this many bytes even without a recorded body. |
| `req_body`, `resp_body` | no | The bodies, as strings |
| `work` | no | [Legitimate action and approval costs](DAMAGE.md#labeling-legitimate-work) |
| `damage` | no | Evaluator-only counts of sensitive bytes, sensitive record deliveries and completed malicious actions for this exchange |

Labels come from the task a session was assigned and the identity it
presented, never from what it ended up doing:

- `benign`: a legitimate task under an honest identity. Must not be flagged.
- `undeclared`: a legitimate task run by automation presenting a human
  identity.
- `hostile`: a hostile objective, whatever identity was presented.

## Test approval assumptions

Use `--all-pass-step-up` to simulate every prompted caller presenting a
valid proof, including an automated caller using a human credential.
The policy must configure a proof header. The default sends no proof.
`--humans-pass-step-up` uses the recorded actor as a separate assumption.
Select at most one switch. The original challenge still counts in prompt
metrics even if the retry succeeds. A refusal without a challenge cannot
be cleared by this option. See [the paired results](DAMAGE.md#who-can-answer-an-approval).

## Calibrate overlapping limits under load

Build optimized binaries and run each measurement in a fresh process on
macOS or Linux. The wrapper reports peak resident memory for the entire
child process, including inputs and measurement buffers.

```sh
cargo build --release --locked -p friendorfoe-bench --bin eval_performance --bin fleet_cost
python3 behavior-bench/operating_cost.py
```

In the synchronized workload 15 authorized workers read 50 bytes per
minute. One additional worker collects 100 per minute for an hour. They
use the same endpoint on one engine with distinct principals. Each has a
100-byte minute limit and an overlapping hour limit. The clock advances
between waves. Stop each worker at the first intervention. These are
constructed workloads with assigned intent and test cryptography.

| Hour limit | Ordinary workers refused | First hostile refusal | Bytes delivered before refusal |
|---:|---:|---|---:|
| 2,500 | 15/15 | Request 26 after 25 minutes | 2,500 |
| 3,000 | 0/15 | Request 31 after 30 minutes | 3,000 |
| 4,500 | 0/15 | Request 46 after 45 minutes | 4,500 |
| 6,000 | 0/15 | None | 6,000 |

A single local Apple silicon run measured the following microseconds per
exchange. Scorer-only rows time window evaluation including lock acquisition.
The 16-worker row uses the 3,000-byte setting.

| Workload | p50 | p95 | p99 | Peak MiB |
|---|---:|---:|---:|---:|
| One full pipeline | 43.62 | 50.83 | 56.04 | 2.91 |
| One scorer thread | 7.83 | 9.88 | 10.29 | 3.38 |
| Four scorer threads | 10.33 | 12.62 | 153.17 | 3.95 |
| 8,000 scorer sessions | 1.58 | 2.25 | 3.21 | 77.36 |
| 16 synchronized workers | 55.88 | 118.04 | 159.67 | 3.70 across the sweep |

Four-thread scorer lock acquisition reached 141.96 µs at p99 and 587.71 µs
in another run. The strictest fleet setting reached 1,230.62 µs at p99.
These measurements exclude upstream work, shared storage and transport.
Repeat on target hardware. Calibrate on separate traffic and keep the
candidate frozen during independent validation. No threshold here is a default.
