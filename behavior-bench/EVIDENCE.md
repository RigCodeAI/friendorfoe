# Published measurements

[Benchmark guide](README.md) · [Historical replays](HISTORY.md) · [Validation protocol](validation/README.md)

## What is and is not validated

### Payload checks

The evaluator sends each value from
[HttpParamsDataset](https://github.com/Morzeux/HttpParamsDataset) through the engine as a query parameter. The public dataset contains 31,067 labeled values and uses the MIT license.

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
