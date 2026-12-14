# Evaluate FriendOrFoe

Start with the [published measurements](EVIDENCE.md) for accuracy and timing.
The historical studies cover one dispatch API. The current regression tests
answer narrower questions about specific controls on recorded or scripted inputs.

## See what a policy costs

From the repository root, run the [matched workload comparison](DAMAGE.md#damage-and-legitimate-work-across-matched-workloads).

```sh
cargo run --locked -p friendorfoe-bench --example damage_matrix
```

## Current regression results

These are the [expected totals](expected/impact.tsv) across 31 synthetic
requests in 20 sessions. The two enforcement rows assume callers leave
approval prompts unanswered.

| Configuration | Hostile actions completed | Sensitive records delivered | Legitimate actions refused |
|---|---:|---:|---:|
| Baseline | 14 | 10 | 0 |
| Enforce without reservations | 5 | 4 | 1 |
| Enforce with reservations | 3 | 4 | 3 |

The sample reserves 40 bytes for a receipt that takes five. That stops
two more hostile actions and costs two legitimate ones. One request on
each side has incomplete labels. See [all five runs](DAMAGE.md#damage-and-legitimate-work-across-matched-workloads)
for the effects of approvals, withheld responses and missing labels.

## Choose a study

| Question | Start here |
|---|---|
| How do I record and replay my own traffic? | [Trace format, commands and shared sessions](REPLAY.md) |
| What did the handler do before the detector intervened? | [Damage and legitimate work](DAMAGE.md) |
| How do I measure overhead? | [Latency and memory](REPLAY.md#processing-latency-and-memory) |
| What should each feature catch? | [Regression fixtures](FIXTURES.md) |
| How were the scenarios labeled? | [Methodology](METHODOLOGY.md) and [recording inventory](traces/README.md) |

## Historical research

- [Frozen studies and reproduction commands](HISTORY.md)
- [Policy tuning and failed calibration trials](TUNING.md)
- [Comparison across seven revisions](validation/RESULTS.md)

Independent results are pending. [Run a local comparison](validation/STUDY.md). The [historical evaluator](validation/README.md)
ends at `4fa599c` and scores first interventions. It cannot validate current
damage or refusal metrics. Keep fresh evaluation data separate from tuning.
