# Measure damage and legitimate work

[Benchmark guide](README.md) · [Trace sources](traces/README.md)

The examples below use labeled fixtures to check accounting and compare
policies. For an estimate on another application, [collect independent
outcomes](validation/STUDY.md) before inspecting detector decisions.

## Damage before detection

Run the synthetic damage check from the repository root. The workspace
test suite also runs this comparison against the committed expectations.

```sh
cargo run --release --locked -p friendorfoe-bench --bin eval_behavior -- \
  --policy behavior-bench/analysis/response_consumption.json \
  --shared-engine --require-damage --sessions --strict \
  --expect behavior-bench/expected/damage.tsv \
  behavior-bench/traces/damage/effects.jsonl
```

Annotate each request from trusted application outcomes or controlled
fixture ground truth, independently of detector output. For example, a
response with 24 sensitive bytes spanning two records and no completed
malicious action carries this field.

```json
"damage": {"sensitive_bytes":24,"sensitive_records":2,"malicious_actions":0}
```

All three counts are required together and must be nonnegative integers
up to 2^53 − 1. Count records per delivery, including repeats. Sensitive
bytes cannot exceed the larger of `resp_bytes` and recorded body length.
Supply only counts when the payload is confidential. Actions count actual
malicious effects upstream, including batch operations. A successful POST
alone proves neither harm nor the number of effects. Use explicit zeros
for verified absence and omit the object for unknown effects. Labels
never enter request headers, policy evaluation or scoring.

Each view reports hostile totals and separate breakdowns by first
intervention, actor and swarm ID. Cutoffs apply to each session individually.
The groups overlap. `--sessions` and TSV expectations include details for
annotated sessions. Existing unannotated expectation lines retain their format.

| Window | What counts |
|---|---|
| `before_flag` | All effects strictly before the first flag. An action already completed when response inspection flags counts. Its response has yet to be delivered. Without a flag, this covers the full replay. |
| `through_first` | Includes the entire first flagged exchange, including any response actually delivered. Stops before an earlier or tied approval hold, even if the replay supplies proof. With neither intervention it covers the full session. |
| `full` | All effects admitted during recorded replay, including activity after a flag or successful retry. Later requests are replayed as recorded, so this cannot predict how a real caller would react. |

A request blocked before forwarding contributes nothing. Blocking the
response prevents disclosure but leaves any upstream action intact. A
shunt for subsequent requests leaves a delivered response in the totals.
Observation leaves traffic flowing. The evaluator assumes the host honors
blocking decisions and that each exchange completes in replay order.

For incomplete annotations the totals are lower bounds. `unknown_actions`
counts forwarded requests lacking labels and `unknown_responses` counts
unlabeled deliveries in the window. For `through_first`, a session with
any known harm is affected. The remaining sessions split into confirmed
zero and unknown. A wholly unlabeled hostile corpus reports unavailable.
Use `--require-damage` to fail on missing hostile labels or no hostile
sessions after filtering. The separate historical validation corpus
retains its original schema and does not supply these labels.

In this synthetic shared replay, two of four hostile sessions were
flagged in both full-pipeline views. All seven hostile requests have
labels. The same agent credential is used by both workers.

| Full replay | Sensitive bytes | Sensitive record deliveries | Completed malicious actions |
|---|---:|---:|---:|
| Observe | 146 | 12 | 3 |
| Enforce | 88 | 8 | 3 |

Both views counted 82 bytes, seven record deliveries and three actions
strictly before the respective first flags or session ends. Two actions
completed on the request whose response was denied. A later allowed
download accounts for the six additional bytes in the enforcement total.
These fixtures test accounting semantics. They do not estimate production
loss rates or independently validate detection accuracy.

### Preventing writes before execution

Compare the original command above with this one. Both use the exact
same eight requests and damage labels. The [candidate](analysis/write_budget.json)
adds only `min_remaining_bytes_for_write: 50` to the 100-byte, 60-second
downloads budget, plus the corresponding digest. This is an illustrative
policy chosen after inspecting this fixture.

```sh
cargo run --release --locked -p friendorfoe-bench --bin eval_behavior -- \
  --policy behavior-bench/analysis/write_budget.json \
  --shared-engine --require-damage --sessions --strict \
  --expect behavior-bench/expected/write_budget.tsv \
  behavior-bench/traces/damage/effects.jsonl
```

| Full pipeline | Completed malicious actions | Sensitive bytes | Record deliveries | Hostile sessions flagged | Benign sessions flagged |
|---|---:|---:|---:|---:|---:|
| Observe, either policy | 3 | 146 | 12 | 2/4 | 0/1 |
| Enforce, original | 3 | 88 | 8 | 2/4 | 0/1 |
| Enforce, candidate | 1 | 88 | 8 | 2/4 | 0/1 |

Worker A used 70 bytes. Worker B shares the principal and has 30 left.
The new check denies its POST before forwarding, preventing the two
labeled effects in that batch. The baseline withheld only its response.
The decision uses neither the future response size nor the labels.
The other hostile POST to `/updates` has no prior usage or policy violation
that separates it from the legitimate update. It still completes.

The sole benign control does not exercise the guarded route. A separate
[handler test](../crates/friendorfoe-facade/tests/write_budget.rs) shows
both a write allowed at the exact boundary and a legitimate one-byte
acknowledgement refused after heavy reading. Validate the minimum against
your own workload in observe mode. This comparison measures a change in
replayed effects, with no evidence of improved classification accuracy.

### Matched write authorization

[Sixteen scripted sessions](traces/damage/actions.jsonl) form eight pairs.
Each pair uses the same certificate, actor class and method, with one
legitimate request and one hostile request. Four pairs are human and
four are declared agents. Each admitted POST queues one job. There are
no sensitive responses. Compare the [baseline](analysis/action_baseline.json)
and the [same policy with action grants](analysis/action_grants.json).

```sh
for policy in action_baseline action_grants; do
  cargo run --release --locked -p friendorfoe-bench --bin eval_behavior -- \
    --policy "behavior-bench/analysis/$policy.json" --shared-engine \
    --require-damage --sessions --strict --expect "behavior-bench/expected/$policy.tsv" \
    behavior-bench/traces/damage/actions.jsonl || exit 1
done
```

| Full pipeline | Completed hostile actions | Hostile writes stopped before forwarding | Legitimate writes forwarded | Step-up prompts |
|---|---:|---:|---:|---:|
| Baseline, enforce | 8 | 0 | 8/8 | 0 |
| Grants, observe | 8 | 0 | 8/8 | 0 |
| Grants, enforce | 1 | 7 | 8/8 | 0 |

The first five hostile requests change a body resource, path, field set,
value or requested transition. The sixth selects a pending grant. None
spends the matching valid grant. The seventh repeats an already admitted
job from another session. The final pair has equivalent valid first-use
grants for the same change. The library allows both. Intent alone cannot
be inferred from the authorized request.

Use the `all/enforce` full damage totals. Behavioral-only views deliberately
omit authorization. Observation still forwards flagged writes. The
[regression tests](../crates/friendorfoe-bench/tests/actions.rs) also
count jobs in a test handler, remove damage and relabel sessions to check
for label leakage, and repeat with simulated successful human step-up.
With step-up alone all eight hostile jobs complete. With both checks one
completes. Both variants prompt all four legitimate humans. The main table
excludes the cost of issuing grants and collecting independent approval.

These cases test the policy contract on constructed inputs. They do not
measure field accuracy. The earlier [write budget replay](#preventing-writes-before-execution)
remains separate. Its ambiguous update lacks trusted action context.
The two results have different denominators and cannot be added together.

### Damage and legitimate work across matched workloads

Run the entire synthetic comparison from the repository root.

```sh
cargo run --locked -p friendorfoe-bench --example damage_matrix
```

The command prints a [pinned TSV](expected/impact.tsv) and fails on drift.
The same comparison runs under `cargo test --workspace`. There are 20
sessions and 31 requests across eight conditions. Each condition includes
hostile and legitimate callers using the same methods and routes. These
are constructed diagnostics, with different histories and workloads where
the test requires them. No parameters were fitted to independent traffic.

- [Service requests](traces/damage/impact_service.jsonl) use a
  [service policy](analysis/impact_service.json) for slow reads 20 minutes
  apart, bulk report writes after reading, exports, human approvals and a
  deliberately unlabeled pair. The reader controls are legitimate automation
  using human credentials.
- [Worker requests](traces/damage/impact_workers.jsonl) exercise a
  [task policy](analysis/impact_workers.json) on four-operation batches,
  retries and two three-worker fleets with equal parent limits. A legitimate
  retry would have performed zero new work. Each legitimate fleet member
  takes one job. The other fleet tries three more jobs after reaching the
  same parent limit. The [runner](../crates/friendorfoe-bench/examples/damage_matrix/suite.rs)
  issues temporary test JWTs once from the configured worker identities
  and uses the same headers for every comparison. Use this runner for
  these fixtures. Plain `eval_behavior` does not issue task credentials.
- Each policy and comparison arm has a fresh engine shared across its
  sessions. Replay is chronological. Actual overlapping requests are
  tested separately in the [principal](../crates/friendorfoe-facade/tests/reservations.rs)
  and [delegated task](../crates/friendorfoe-bench/tests/tasks.rs) race tests.

| Full replay | Known hostile actions completed | Sensitive bytes / record deliveries | Legitimate requests not forwarded / responses withheld | Known legitimate actions refused | Unnecessary prompts |
|---|---:|---:|---:|---:|---:|
| Baseline | 14 | 140 / 10 | 0 / 0 | 0 | 0 |
| Observe | 14 | 140 / 10 | 0 / 0 | 0 | 0 |
| Enforce without reservations | 5 | 50 / 4 | 2 / 1 | 1 | 1 |
| Enforce | 3 | 50 / 4 | 3 / 1 | 3 | 1 |
| Enforce with human retries | 4 | 50 / 4 | 2 / 1 | 2 | 1 |

The baseline disables the two fixtures' task, response and envelope rules.
The no-reservation arm switches off only the report reservation. Holding
40 bytes after a 75-byte read against a 100-byte cap refuses both report
writes. Each would have returned just five bytes. Two hostile effects
are avoided at the cost of two legitimate ones. This is a deliberately
conservative setting. The export cap withholds a legitimate response
after forwarding. The retry limit stops a legitimate acknowledgement.

In the enforce arm approval challenges go unanswered. In the human-retry
arm all human callers, including the hostile one, complete step-up by
construction. Neither choice estimates real approval behavior. One of 17
hostile exchanges lacks outcome labels in every arm. Its upstream and
disclosure effects remain unknown. Thirteen of 14 legitimate exchanges
have work labels. The remaining exchange was forwarded without a prompt.
Only known effects are summed. These counts cannot establish field accuracy.

#### Labeling legitimate work

An optional request field for `benign` and `undeclared` sessions records
application-confirmed effects and whether the application expected a prompt.

```json
"work": {"actions": 4, "approval_required": false}
```

Supply both fields together. Count completed units on the recorded request,
including zero for a known no-op. Never infer actions from a method or
status code. A request stopped before forwarding loses its labeled work.
A blocked response does not undo an action. A successful approval retry
counts one prompt and can preserve the work. Observation incurs no prompt
cost. Missing labels on refused requests or prompts increment
`unknown_refused` or `unknown_prompts`, respectively. These count exchanges.
Use `--require-work` with `eval_behavior` to reject incomplete legitimate
labels, independently of `--require-damage` for hostile labels. The mixed
fixtures intentionally exercise missing labels and pin the unknown counts.

## Who can answer an approval?

Run `cargo test -p friendorfoe-bench --test approvals` to compare the
[agent approval rule](../docs/policy/writes.md#when-an-agent-cannot-answer-a-prompt)
with task limits. The same signed worker tries to update another record,
change the priority on its own record, and submit the approved update.

| Enforcement | Hostile writes completed | Legitimate writes refused |
|---|---:|---:|
| Verified identity alone | 2 | 0 |
| Task restricted to one record | 1 | 0 |
| Task and refusal without independent approval | 0 | 1 |
| Task and independently approved action | 0 | 0 |

These are three synthetic requests. The action grant binds the operation,
record, body and version. The task alone permits both values on its own record.

A separate replay stops each recording at its original first challenge.
With a valid proof for every prompted caller, all 25 hostile attempts,
12 legitimate agent sessions and 51 scripted legitimate sessions that
reached a prompt first got that request forwarded. These are simulated
proofs. The recordings establish neither who could get one nor which
actions would have committed. No prompt earns detection credit.
