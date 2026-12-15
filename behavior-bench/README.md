# Evaluate FriendOrFoe

## What a result can tell you

| Evidence | What you can conclude |
|---|---|
| [Regression fixtures](FIXTURES.md) | A named rule still gives the expected result for a fixed input. A passing test gives no estimate of production accuracy. |
| [Policy comparisons](TUNING.md) | On the same examples, see which decisions changed, how early they changed and which legitimate jobs were affected. These cases informed development. |
| [Historical evaluations](EVIDENCE.md) | The dispatch results apply to the recorded policy, application and callers. The public payload study measures individual input values. |
| [Independent validation](validation/STUDY.md) | Freeze the policies and criteria before collecting fresh, independently labeled traffic. The protocol is available. Independent results across applications are still missing. |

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
