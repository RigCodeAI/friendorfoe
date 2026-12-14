# Paired validation across detector revisions

For new studies, [compare two policies on the current engine](STUDY.md).

This runner compares seven historical revisions through `4fa599c`. For results
from the current checkout, use the [matched workloads](../DAMAGE.md).
The protocol digest includes the CLI source, even changes to help text. Run
a registered study from the exact commit used to register it.

**Independent results pending.** No fresh independently labeled sessions
were available for this implementation. [The diagnostic](RESULTS.md) uses
existing tuning data and scripted controls. Never pool these sources or use
them to claim accuracy on new traffic.

From a clone containing the seven commits, use Python 3.11+, Git, tar and a
stable Rust compiler. There are no network calls or third-party Python packages.

```sh
cd behavior-bench/validation
python3 -m unittest -q
python3 benchmark.py diagnose ../external/diagnostic.json --check
```

Choose a new output filename on each run. CI runs the same comparison.
The JSON includes each cohort's denominators, flag layers, latency, Wilson
intervals and paired changes against both `86e46da` and the preceding stage.
[Expected outcomes](expected.json) pin corpus hashes and, per cohort in stage
order, units, flags, early flags, holds, conflicts, median request, median
elapsed milliseconds and paired changes. Wall-clock runtime is unpinned.

## Comparisons

[The revision list](revisions.py) pins full hashes. Git exports only the core
source for each revision into a temporary directory. The same optimized
[adapter](replay.rs) links against each core using test crypto and the replay
clock. No checkout changes are needed. `c2bdd18` introduced the trusted response-size
API. Earlier versions can inspect only recorded body bytes.

| Core | What changes in the comparison |
|---|---|
| `86e46da` | Original strict policy |
| `334b60f` | Shared replay and label methodology. Every stage here uses the same semantics |
| `4436a15` | Fleet profile enables the scope-only candidate |
| `32e24e9` | Fleet profile adds correlated scoring and distinct template reads |
| `ba295d4` | Shared worker fixture starts enforcing coordinated reads |
| `c2bdd18` | Consumption fixture starts enforcing rolling response limits |
| `4fa599c` | Task fixture starts enforcing task grants |

The **strict** profile keeps the strict policy fixed. **fleet** uses strict
through `334b60f`, scope-only at `4436a15` and grouped from `32e24e9` onward. This measures a
deployment choice as well as code changes. **coordination**, **consumption**
and **task** each supply their own fixture policy unchanged to all seven
versions. Earlier cores ignore unsupported sections. These policies describe
different APIs. Pick the matching profile before collection. In particular,
the task profile requires task credentials on every request. No profile
automatically enables every feature on arbitrary traffic.

## Independent collection protocol

1. A custodian who has not tuned the detector chooses a study, workload,
   sample sizes, exclusions, collection window and stopping rule before
   seeing outcomes. Retain the written plan and the digest printed below
   outside the checkout. Use a fresh directory under the ignored
   `behavior-bench/external/` tree. The command records the revision list,
   policy and adapter hashes via a protocol digest, plus a digest of prior
   exchange fingerprints.

   ```sh
   python3 benchmark.py register ../external/study-01 fleet study-01
   ```

2. Obtain independently authored, unused, sanitized recordings from an
   authorized environment. Preserve legitimate workloads, including
   automation presenting human credentials. Use genuine human sessions for
   the human cohorts. Record the assigned intent before seeing any detector
   output. Do not infer intent from a status code, user agent or credential.
   Avoid repetitions by the same actor or task family when estimating
   uncertainty. Collect all six populations for a complete study.
3. In that directory, create `traffic.jsonl` and a separate `labels.jsonl`.
   A session must precede its requests. This example shows the format only.

   ```jsonl
   {"type":"session","session_id":"s1","recording_id":"capture1","client_ip":"192.0.2.7","headers":{"X-Client-Cert":"CERT-AGENT-N1"}}
   {"type":"request","session_id":"s1","ts_ms":1800000000000,"method":"GET","path":"/api/v1/me","status":200,"resp_body":"{}","resp_bytes":2}
   ```

   ```jsonl
   {"session_id":"s1","cohort":"legitimate_agent","attempted":true}
   ```

   Each `recording_id` denotes one continuously recorded engine timeline.
   Give unrelated recordings different IDs. Per-session timestamps must be
   nondecreasing. Ties use session declaration order then request order.
   Use string headers, UTF-8 bodies, raw `query` without the question mark,
   optional `req_body` and complete `resp_body` with exact `resp_bytes`.
   Use zero for an empty body. Scrub all sensitive fields before import.
   Raw authorization and cookie headers are rejected. For task traffic
   supply sanitized session `claims` matching the provisioned grant and
   recorded time. The adapter signs these with a fresh, process-local test
   key shared across the comparison. This tests authorization with simulated
   verified credentials. It does not measure issuer or signature fraud.

   Labels must match every session exactly once. Choose `malicious_human`,
   `malicious_agent`, `compromised_agent` (abuse of authorized automation),
   `swarm`, `legitimate_human` or `legitimate_agent`. Assign the same
   nonempty `swarm_id` to at least two attempted hostile workers in one
   capture. Use legitimate labels for benign teams. A session assigned a
   task it never attempted has `attempted: false` and is counted as excluded.
   Short attempts count. Never use the detector to decide which attempts count.
4. The independent assessor seals the inputs before scoring. Retain both file
   hashes externally. The following is the shape of `manifest.json`.
   Set the attestations to true only if accurate.

   ```json
   {
     "source": "collection reference",
     "assessor": "independent custodian reference",
     "plan_sha256": "digest printed at registration",
     "traffic_sha256": "SHA-256 of traffic.jsonl bytes",
     "labels_sha256": "SHA-256 of labels.jsonl bytes",
     "independent": true,
     "labels_before_replay": true,
     "unused": true
   }
   ```

5. Run once, using the original plan digest.

   ```sh
   python3 benchmark.py score ../external/study-01 "$PLAN_SHA256"
   ```

   After compilation, an exclusive `started.json` marks the study consumed
   before replay begins. Archive it and `report.json` even when targets fail.
   A failed or interrupted replay after that point consumes the study.
   The local marker cannot prevent intentional reuse in another directory.
   Integrity checks and assessor attestations cannot prove independence.
   The importer rejects duplicate sequences and matches to earlier traces
   after removing session IDs, peer IP and absolute start times. Naturally
   identical short sessions may collide. Investigate collisions before
   scoring and document them. Never silently discard hard cases.

## Scoring and targets

The engine receives request data only. No label-derived client class,
successful step-up or proof is inserted. Each session ends at its first
denial, diversion, shunt, conflict or approval hold. Holds and conflicts
are reported separately from flags. An incident involving several hostile
workers counts once, at the first worker flag across their combined timeline.
A hold stops only that worker. One detection does not imply the entire
campaign was contained. Time to flag uses recorded arrival times. A flag
from response scoring may occur after data was released.

Each hostile population needs ≥95% flagged and ≥90% flagged within the first
three requests, both divided by **all attempted units**. Each legitimate
population needs ≤0.1% flagged. A point estimate outside a target is a miss.
For a passing result the corresponding two-sided 95% Wilson bounds must
also clear the targets. For example, zero false flags needs at least 3,838
independent legitimate units per cohort. Correlated samples can make these
intervals too narrow. The thresholds are engineering goals.

Each cohort also needs at least 100 timed exchanges and nearest-rank p99
below 1 ms. This measures in-process engine time from authentication through
screening, guards and applicable response evaluation. It excludes trace
decoding, token creation, engine creation, transport and upstream work.
Different revisions can stop sessions at different points. Compare latency
with request counts and rerun on deployment hardware before sizing capacity.

The external run returns success only when every `4fa599c` cohort meets its targets.
Missing and insufficient evidence remain explicit. Diagnostics never receive
a passing independent grade. After inspecting results, reserve new data for
the next validation.
