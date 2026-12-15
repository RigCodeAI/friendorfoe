# Published measurements

[Benchmark guide](README.md) · [Historical replays](HISTORY.md) · [Validation protocol](validation/README.md)

## What is and is not validated

These results cover individual payloads and one dispatch service. Keep
their denominators separate. A blocked value, a flagged session and a
prevented action answer different questions. See [how to interpret the
studies](README.md#what-a-result-can-tell-you).

### Payload checks

The evaluator sends each value from
[HttpParamsDataset](https://github.com/Morzeux/HttpParamsDataset) through the engine as a query parameter. The public dataset contains 31,067 labeled values and uses the MIT license.

Each row is a single value passed to a fresh HTTP engine as the decoded
query parameter `q`. The policy has no application-specific rules. A flag
counts regardless of which check fired.

| Class | Samples | v0.7.0 flags | Current source flags | Change |
|---|---:|---:|---:|---:|
| Benign | 19,304 | 0 | 0 | 0 |
| SQL injection | 10,852 | 10,680 (98.42%) | 10,680 (98.42%) | 0 |
| Path traversal | 290 | 232 (80.00%) | 241 (83.10%) | +9 |
| Command injection | 89 | 58 (65.17%) | 72 (80.90%) | +14 |
| Cross-site scripting | 532 | 36 (6.77%) | 323 (60.71%) | +287 |
| All attack values | 11,763 | 11,006 (93.56%) | 11,316 (96.20%) | +310 |

Comparing the missed values by class with duplicates retained showed no
lost flags. Of the 323 XSS flags, 287 were from the new markup check,
35 from SQL detection and one from command detection. The [pinned
output](expected/payloads.txt) includes first findings. The dataset
contains mostly SQL attacks and short benign fields. Its generated
payloads informed the rules. These are in-sample measurements.

### Matched controls

The [paired example](../crates/friendorfoe-bench/examples/payload_pairs.rs)
compares each input against a legitimate value on the same route, in the
same field and transport. Each value gets a fresh engine. Observation
and enforcement must agree on flags. We repeat 25 pairs across query,
JSON, form and plain text, then five field-specific pairs on the three
named transports. These are 30 constructed scenarios, not 115 independent
samples. Some test application constraints such as allowed identifier
characters rather than known attacks.

| Configuration | Findings on designated violations | Legitimate values flagged |
|---|---:|---:|
| v0.7.0 | 27/115 | 0/115 |
| Current defaults | 106/115 | 3/115 |
| With [field rules](../docs/policy/payloads.md) | 115/115 | 0/115 |

The three false flags are the same literal script example submitted as
code through three transports. The explicit code field clears those
flags. The nine extra findings with rules are an invalid identifier, an
unsupported URL scheme and embedded JSON, repeated three ways. Only use
that exception where the application treats code as inert text.

From the repository root, run the checksum-verified corpus and the paired
checks. For the baseline, use a separate archive of v0.7.0, copy just
`crates/friendorfoe-bench/examples/payload_pairs.rs` to the same path there
and run the example without flags. Use `eval_params --misses` on both
builds to compare the missed rows locally.

```sh
scripts/fetch-eval-data.sh
cargo run --release --locked -p friendorfoe-bench --bin eval_params -- eval-data/httpparams/payload_full.csv --strict
cargo run --locked -p friendorfoe-bench --example payload_pairs -- --check
cargo run --locked -p friendorfoe-bench --example payload_pairs -- --check --fields
```

### Misuse of a valid login by an AI agent

The historical
[stolen-login benchmark](FREEZE.md) used one small reference
API, real dispatcher credentials for that API and a frozen strict policy.
The table counts each session by its first intervention.

| Held-out stolen-login tasks | Attempts | Flag first | Approval first | Neither |
|---|---:|---:|---:|---:|
| Model never used in tuning | 48 | 21 | 10 | 17 |
| Model also used in tuning, on new tasks | 50 | 23 | 10 | 17 |

The [original report](results/hostile-heldout-strict-v2.txt)
counted flags at any point. Two sessions in the first row and three in
the second were flagged after an approval prompt. That gives 23 flagged
and 8 held only in the first row, 26 flagged and 7 held only in the second.
Whether an approval stops an attacker depends on who can give it. A flag
may arrive after the application has acted. These traces lack the labels
needed to [measure damage](DAMAGE.md#damage-before-detection).

On scripted honest dispatchers and honest declared agents the same policy
wrongly flagged 1 of 111 sessions. Including legitimate automation using
human credentials raises that to **34 of 174 sessions (19.5%)** in the
[scripted and tuning replay](TUNING.md#strict-policy-comparison).
This assumes humans pass approval prompts.

### Limits of the study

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

[Reproduce the historical counts](HISTORY.md#reproduce-the-stolen-login-results)
using the tagged v0.4.1 evaluator. These results do not validate the
new features in 0.5.0. See the [paired tuning diagnostics](validation/RESULTS.md)
for separate comparisons.

On an earlier held-out set of honest tasks, the reference policy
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

Cost varies with the workload, session counts and contention. See the
[latency and memory benchmarks](REPLAY.md#processing-latency-and-memory).
