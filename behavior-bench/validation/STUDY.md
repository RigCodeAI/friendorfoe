# Run an independent comparison locally

[Volunteer for a pilot](https://github.com/RigCodeAI/friendorfoe/issues/35).
Use a private machine with Python 3.11+, Git and stable Rust. Nothing in
this workflow uploads data. Do not post recordings or hidden tasks.
Run commands from `behavior-bench/validation`. Start with
`python3 -m unittest -q` for a disposable synthetic study.

## Freeze before collection

An independent custodian writes a design covering the application, permitted
actions, sampling window, exclusions, stopping rule, expected prevalence and
who labels outcomes. Set aside setup tasks permanently. Include real people,
ordinary scheduled jobs, legitimate fleets and independently assigned misuse
in staging. Obtain permission and agree on retention before collecting data.

Use the same core and two sealed policy JSON files. Use test identities and
test policies, with no production secrets. Replace the example paths and
0.001 prevalence assumption. Save the printed plan digest independently.

```sh
python3 study.py register ../external/pilot baseline.json candidate.json design.md 0.001
```

## Prepare local traffic

Export authorized events from an isolated shadow path in chronological order.
For each session emit its session line first. A recording groups sessions on
one shared engine. Use unrelated aliases for different actors and a stable
policy alias for a principal. This example shows one exchange.

```jsonl
{"type":"session","session_id":"s","recording_id":"run","client_ip":"192.0.2.1","principal_alias":"worker-a"}
{"type":"request","session_id":"s","ts_ms":1800000000000,"method":"GET","safe_path":"/orders/A","status":200,"safe_response":"[]","original_response_bytes":2}
```

```sh
python3 collect.py projected.jsonl ../external/pilot/traffic.jsonl
```

The collector replaces session, peer and recording identifiers with fresh
keyed pseudonyms and drops raw headers. It copies the application-projected
`safe_path`, optional `safe_query`, optional `safe_request`, `safe_response`
and `principal_alias` verbatim. **Sanitize these fields at the source.** Keep
method, identity relationships, relevant semantics and UTF-8 response size
intact. Check projected output locally before sealing. If projection changes
the behavior being tested, exclude that workload under the agreed rule.
For sanitized claims or custom headers use the [direct input format](README.md#independent-collection-protocol)
instead. Never supply live credentials. Recorded task claims use a temporary
test issuer in replay.

## Seal the answer key

Keep labels separate. Use [the six cohorts and swarm rules](README.md#independent-collection-protocol).
Set `declared_class` to `human` or `agent` for legitimate automation.
The custodian records intent before execution and uses application audit
records to supply one effect per request in order. Copy the pseudonymous
session ID from the prepared file. An example legitimate label follows.

```jsonl
{"session_id":"replace-me","cohort":"legitimate_agent","declared_class":"agent","attempted":true,"effects":[{"actions":0,"approval_required":false}]}
```

For hostile sessions each effect instead contains `malicious_actions`,
`sensitive_records` and `sensitive_bytes`. All counts must be confirmed.
Unknown effects fail intake. Never convert missing data to zero. Include
short attempts. Keep non-attempts marked as such.

Place `labels.jsonl` and [the signed-off manifest](README.md#independent-collection-protocol)
next to the traffic file. Use the printed plan hash and the SHA-256 hashes of
the exact traffic and labels files. Retain copies of the hashes independently.
Only attest to independence for a real blind study.

```sh
python3 study.py preflight ../external/pilot "$PLAN_SHA256"
```

Preflight checks the frozen inputs, compiles the adapter and verifies both policies
without sending any exchanges to the detector. It creates no receipt. It counts
a campaign once, reports missing cohorts and checks whether even perfect
outcomes could clear the confidence and request-count gates. `possible` is
only a sample-size check. Repeated operators, workers and correlated tasks
can invalidate independence. Never select cases based on detector output.

When the preregistered stopping rule is met, score once.

```sh
python3 study.py score ../external/pilot "$PLAN_SHA256"
```

The exclusive receipt consumes the study before replay. A changed core,
adapter, corpus, design, input or policy invalidates the run. Preserve the
checkout used to register it. The digest and local marker cannot prove
independence or prevent intentional reuse elsewhere.

## Read report.json

Compare both policies on identical sessions. Each worker stops at its first
intervention. The report counts actions on forwarded requests even if the
reply is withheld. A late diversion can still deliver data. A rewritten
body has unknown disclosure. The totals cover the observed prefix only.
Do not infer that every later recorded action would have been prevented.
The evaluator uses test cryptography and unanswered approvals.

Read the [cohort targets](README.md#scoring-and-targets), confidence bounds,
paired changes, p50/p95/p99 engine timing, legitimate refusals and prompt counts together.
Projected precision assumes the registered hostile fraction of scoring
units (one hostile swarm counts once). Empty groups stay unmeasured.
The current report also gates automation using agent and human credentials separately.
A successful scoring command means the report was written. Inspect each target
before drawing conclusions. Report failures and preserve new cases for
a future study after changing a policy.
