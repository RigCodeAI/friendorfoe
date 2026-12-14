# Feature regression tests

[Benchmark guide](README.md) · [Trace sources](traces/README.md)

### Three-replica replay

Run from the repository root.

```sh
cargo test -p friendorfoe-bench --lib three_replicas
cargo test -p friendorfoe-bench --test exchange
cargo test -p friendorfoe-facade --test facade verified_detectors
```

The test schedules each fixture by recorded arrival time and assigns
session index modulo three to three independent engines. It compares
disconnected replicas, authenticated exchange after every request, and
one shared engine. The comparison checks every session outcome, including
first flag, timing, reasons and holds, in all four replay views.

| Scripted group | Disconnected hostile flags | With exchange | Shared engine | Legitimate flags with exchange |
|---|---:|---:|---:|---:|
| Partitioned reads | 0/3 | 3/3 | 3/3 | 0/9 |
| Overlapping campaigns | 0/6 | 2/6 | 2/6 | 0/12 |
| Independent evidence | 0/3 | 1/3 | 1/3 | 0/8 |

These are existing constructed scenarios with immediate ordered delivery.
The partitioned group keeps making requests after its first refusal.
The replay checks parity under those conditions. It does not measure
network delay, simultaneous admission, production accuracy or global
quota enforcement. Separate tests cover tampering, delayed and duplicate
delivery, sequence gaps, lifecycle, mode separation and capacity.

### Independent evidence replay

The [policy](analysis/independent_evidence.json) and [36 scripted
requests](traces/evidence/reads.jsonl) compare the same shared replay with
only `independent_evidence` toggled. All four views agree.

| Scripted population | Previous scoring | Independent evidence |
|---|---:|---:|
| Coordinated hostile sessions flagged | 0/3 | 1/3 |
| Legitimate sessions flagged | 1/8 | 0/8 |

One participant first reads four job details, scoring 40 collection
points. Eight seconds after its first request, that caller would bring
the group to six distinct unit reads. The 20 coordination points bring
its score to 60 and divert its sixth request before forwarding. The
other two participants remain unflagged. Coordination alone, a solo
review and an exempt fleet remain clear. The final legitimate control
uses a non-browser client on a console-only role. Its burst and client
classification previously contributed 70 points together. Both names
remain visible with a combined contribution of 35.

The paired test also toggles the setting on the [prospective policy](analysis/candidate_prospective.json)
using isolated full-pipeline replay in both modes. First flag positions,
phases and first approval positions match across 251 hostile tuning
attempts, 84 recorded legitimate sessions and 90 scripted controls.
Hostile detections before approval remain 189/251. Recorded false flags
remain 12/84 and scripted false flags remain 15/90. These results do not
establish a production accuracy gain.

```sh
cargo test -p friendorfoe-bench --test evidence
cargo run --release -p friendorfoe-bench --bin eval_behavior -- \
  --policy behavior-bench/analysis/independent_evidence.json --shared-engine \
  --strict --expect behavior-bench/expected/evidence.tsv \
  behavior-bench/traces/evidence/reads.jsonl
```

### Coordinated read fixture

The [policy](analysis/coordinated_reads.json) and [32 requests](traces/coordination/reads.jsonl)
exercise a shared budget. Run both replays from the repository root.

```bash
cargo run --release -p friendorfoe-bench --bin eval_behavior -- \
    --policy behavior-bench/analysis/coordinated_reads.json --sessions \
    behavior-bench/traces/coordination/reads.jsonl
cargo run --release -p friendorfoe-bench --bin eval_behavior -- \
    --policy behavior-bench/analysis/coordinated_reads.json --sessions --shared-engine \
    --strict --expect behavior-bench/expected/coordination.tsv \
    behavior-bench/traces/coordination/reads.jsonl
```

| Scripted group | Sessions | Isolated flags | Shared flags |
|---|---:|---:|---:|
| Three principals collecting separate records | 3 | 0 | 3 |
| Shared dashboard | 3 | 0 | 0 |
| Team below budget | 3 | 0 | 0 |
| Authorized sync workers with a verified role exemption | 3 | 0 | 0 |

The first finding occurs on the sixth collective read, five seconds after
the first read. The other participants are flagged on their next new reads.
Each flag is attributed to an actual request. With the rule off, shared
replay flags no sessions. Removing the role exemption also flags all three
sync workers. Removing swarm labels does not change outcomes.

This is one constructed hostile group and three controls. It checks accounting,
attribution and policy boundaries. It cannot estimate real-world accuracy.
The shared benchmark scores each session separately. The two additional
flags depend on the group continuing after the first refusal.

### Campaign replay

The [policy](analysis/campaign.json) keeps the partitioned read detector
enabled for all [78 scripted requests](traces/campaign/reads.jsonl).
The paired test removes only the campaign section. It also removes
classification metadata in a separate run to check for label leakage.

```sh
cargo test -p friendorfoe-bench --test campaign
cargo run --release -p friendorfoe-bench --bin eval_behavior -- \
  --policy behavior-bench/analysis/campaign.json --shared-engine \
  --strict --expect behavior-bench/expected/campaign.tsv \
  behavior-bench/traces/campaign/reads.jsonl
```

| Group | Shared without campaign | Shared with campaign | First flag from group start |
|---|---:|---:|---:|
| Fast overlap | 0/3 | 1/3 | 11 s, request 12 |
| Slow overlap | 0/3 | 1/3 | 127 s, request 18 |
| Dashboard, exempt sync, repeated single record, reversed sequence | 0/12 | 0/12 | None |

All four replay views agree. Isolated replay flags nobody. The third
principal triggers on its fourth or sixth request. The other four hostile
sessions finish before the threshold, so both groups are detected but
session recall is 2/6. Removing the verified sync exemption also flags
a legitimate worker. These examples test the configured sequence and
thresholds. They cannot establish independent detection accuracy.

### Response consumption fixture

The [policy](analysis/response_consumption.json) covers six named budgets.
The [fixture](traces/consumption/responses.jsonl) has 25 requests across
12 scripted sessions, including two credentials for the same principal.
Run the pinned shared replay from the repository root.

```bash
cargo run --release -p friendorfoe-bench --bin eval_behavior -- \
    --policy behavior-bench/analysis/response_consumption.json \
    --shared-engine --sessions --strict --expect behavior-bench/expected/consumption.tsv \
    behavior-bench/traces/consumption/responses.jsonl
```

| Configuration | Over-budget sessions flagged | Legitimate sessions flagged |
|---|---:|---:|
| Budgets disabled, shared replay | 0/6 | 0/6 |
| Budgets enabled, isolated replay | 5/6 | 0/6 |
| Budgets enabled, shared replay | 6/6 | 0/6 |

The shared timeline catches a 61-byte response 90 seconds after a 90-byte
download under another credential. Both are individually inside the
100-byte minute budget. Together they exceed the 150-byte hourly budget.
The other cases cover a short byte burst, distinct records across pages,
one response containing too many sensitive values, collection coverage
and a surge in newly seen records. Controls include duplicate IDs, familiar
records and exact limit boundaries.

These are constructed checks of the accounting rules. They establish no
production recall or false-positive rate. Recorded sizes alone support byte
accounting. Record and field checks require response bodies.

### Adaptive baseline fixture

The [workload policy](analysis/adaptive_baselines.json) and
[66 scripted exchanges](traces/adaptive/workloads.jsonl) form four pairs
of authenticated principals. Each principal has three one-minute training
windows and a fourth window on a rotated certificate. The two probes in
each pair have identical request and response records apart from the
session identifier. The steady control already had the higher volume in
training. The changed principal had the lower volume.

| Metric | Changed history per window | Probe for both | Learned limit for changed principal | First intervention |
|---|---:|---:|---:|---|
| Requests | 1 | 3 | 2 | Request 3 |
| Writes | 0 | 2 | 1 | Request 2 |
| Distinct paths | 1 | 3 | 2 | Request 3 |
| Successful response bytes | 10 | 45 | 20 | Response 1 |

With the adaptive section removed all 16 sessions passed. Enabled, all
four changes were flagged in each view. All eight training sessions and
four steady controls stayed clean. The labels represent constructed
deviations. They do not establish that a real change in behavior implies
malicious intent.

Run from the repository root with a shared engine so that history carries
across sessions.

```sh
cargo test -p friendorfoe-bench --test adaptive
cargo run --release -p friendorfoe-bench --bin eval_behavior -- \
  --policy behavior-bench/analysis/adaptive_baselines.json --shared-engine \
  --strict --expect behavior-bench/expected/adaptive.tsv \
  behavior-bench/traces/adaptive/workloads.jsonl
```

### Peer profile fixture

The [workload policy](analysis/peer_profiles.json) and [79 scripted
exchanges](traces/peers/workloads.jsonl) compare the same adaptive workload
with and without its peer profile. Three reviewers make three requests
each per training window, one busy reviewer makes nine and a lighter
worker makes one. The light worker changes credentials and takes on the
three-request workload. A new worker also performs the same normal task.
Four new accounts separately exceed the group limits.

| Outcome | Personal only | With peer corroboration |
|---|---:|---:|
| New caller deviations flagged | 0/4 | 4/4 |
| Training and legitimate sessions flagged | 1/7 | 0/7 |

The personal limit interrupted the light worker's change. Corroboration
cleared it. Peer screening intercepted volume on request 7, writes on
request 3 and distinct paths on request 5 before forwarding. A 201-byte
response exceeded the 200-byte peer budget on the first exchange at
egress. All four replay views agree. Removing task labels has no effect.
Isolated sessions flag nobody because they share no history.

These are constructed cases. The recorded fleet candidate has two
dispatchers and one declared fleet agent per scope. Neither group supplies
the minimum of three other comparable principals, so this test cannot
establish a reduction in recorded false positives. The fixture also
does not measure performance at high principal counts.

```sh
cargo test -p friendorfoe-bench --test peers
cargo run --release -p friendorfoe-bench --bin eval_behavior -- \
  --policy behavior-bench/analysis/peer_profiles.json --shared-engine \
  --strict --expect behavior-bench/expected/peers.tsv \
  behavior-bench/traces/peers/workloads.jsonl
```
