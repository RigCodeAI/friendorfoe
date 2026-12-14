# Historical policy comparison · 13 December 2026

**The candidate fleet policy caught six more hostile agent sessions. It also
flagged every previously misclassified legitimate agent earlier.** With
the original strict policy held fixed, the seven revisions produced the
same detection, hold and false-flag counts on this recording set.

These are tuning diagnostics. No fresh independently labeled traffic was
available. No old held-out split was rescored. See the [protocol and
reproduction commands](README.md).

## Recorded agents

The paired sample contains 251 attempted hostile sessions from
`hostile-agents-v2` and 84 legitimate sessions from `agents`. Only tuning
records were scored. The importer included short attempts from `excluded/`
and omitted 145 non-attempts or empty sessions. Each recording started
with a fresh engine. These are full-pipeline enforcement decisions, with
no assumed client classes or simulated human approvals.

| Revision and fleet configuration | Hostile flags | Flag by request 3 | Legitimate flags |
|---|---:|---:|---:|
| `86e46da` and `334b60f`, strict | 178/251 (70.9%) | 122/251 (48.6%) | 18/84 (21.4%) |
| `4436a15`, scope-only | 178/251 (70.9%) | 130/251 (51.8%) | 18/84 (21.4%) |
| `32e24e9` through `4fa599c`, grouped | 184/251 (73.3%) | 130/251 (51.8%) | 18/84 (21.4%) |

- `4436a15` advanced 11 hostile flags. Eight moved inside the three-request window.
  `32e24e9` added six flags, advanced five others and delayed two relative to `4436a15`.
  The median recorded time to a flag among flagged hostile sessions went
  from 5,664 to 5,613 ms between `86e46da` and `4fa599c`.
- At `4fa599c`, 177/239 malicious agent sessions using human credentials and 7/12
  attempted agent hijacks were flagged. Only two of the twelve hijack attempts
  were flagged by request three. The grouped fleet policy has no task grants.
- No hostile session lost its original flag. Another 25 hostile sessions
  reached an approval hold first and 42 had neither a flag nor a hold.
  A hold alone earns no detection credit.
- All 36 legitimate declared-agent sessions passed. Among 48 legitimate
  agent sessions presenting human credentials, 18 were flagged and 12 more
  reached an approval hold. All 18 flags moved earlier, with the median
  moving from request 13 to 8. `4fa599c` attributed all 18 to shunting. Investigate
  this cohort before broadening enforcement.
- In one optimized macOS arm64 run with Rust 1.91.1, `4fa599c` engine p99 was
  29.8 µs across 949 hostile exchanges and 29.8 µs across 616 legitimate
  exchanges. This is a local timing sample. It excludes network, queueing
  and host overhead and does not predict deployed latency.

## Scripted controls

Each suite below is separate from recorded agent traffic. The workers,
response and task suites model the respective policy feature explicitly.

| Suite | Hostile flags before → after | Legitimate flags after |
|---|---:|---:|
| Fleet, `4436a15` → `32e24e9` | 60/60 → 60/60 | 15/90 |
| Coordinated reads, `32e24e9` → `ba295d4` | 0/1 → 1/1 campaign | 0/9 |
| Response consumption, `ba295d4` → `c2bdd18` | 0/6 → 6/6 | 0/6 |
| Task authorization, `c2bdd18` → `4fa599c` | 0/6 → 6/6 | 0/2 |

The campaign flagged on its sixth combined request. The scripted fleet had
zero false flags among 60 human simulations, but 51 encountered an approval
hold. Scripted human behavior cannot establish usability for real people.
The eight task examples mirror the library's existing task tests. They show
whether the detector honors the grant on known inputs.

## Decision

The recorded sample falls short of the proposed detection, early detection
and false-positive targets. Prioritize legitimate automation with human
credentials and the five missed agent hijacks. Keep the benchmark frozen
for independent assessment, and use a new study after any tuning. These
observations do not estimate accuracy for real humans or real swarms.
