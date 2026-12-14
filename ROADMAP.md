# Roadmap

## Can an ordinary workload trigger a false alarm?

We need recordings from real users and automated jobs on a second API.
The [existing studies](behavior-bench/EVIDENCE.md) use one dispatch service
and scripted humans. The [local study runner](behavior-bench/validation/STUDY.md)
compares two frozen policies on the current engine. [Pilot recruitment](https://github.com/RigCodeAI/friendorfoe/issues/35) is open.
Include [damage and lost work](behavior-bench/DAMAGE.md), detection time,
errors by caller type and the assumed frequency of abuse. Keep all tuning
data separate, including cases that informed `candidate_strict_v3.json`.

For compromised agents, compare ordinary tool use with independently assigned
misuse attempts. Record when an agent declined an instruction before making a
request. Compare task grants, separate approval and refusal on routes where
the caller cannot answer a human prompt.

## What happens when a service scales?

- **Shared authorization.** [Replica exchange](docs/policy/replicas.md)
  shares evidence. Spent grants and reservations still live on each engine.
  Add a host-managed atomic store and test concurrent use, duplicate delivery,
  expiry, revocation, outages, rotation and restarts. Keep I/O outside the core.
- **Operating cost.** Measure slow collection and legitimate fleets under
  realistic concurrency. Report false alarms, detection delay, p50/p95/p99
  overhead, lock contention and memory at high session counts. Retest
  threshold changes on untouched traffic.

## What needs to stabilize before 1.0?

Turn the Python and Node examples into reusable middleware and build a
gateway for agent tools. Test identity propagation, response buffering,
cancellation, policy refresh, action issuance and end-to-end version checks.

Review the Rust API, bindings, policy schema, finding names and defaults.
Publish compatibility tests, migration instructions, operating limits
and independent measurements for recommended policies.

## Where help is most useful

Each of these can be contributed without touching the detection core. See
[CONTRIBUTING.md](CONTRIBUTING.md).

- **Traces.** Recorded sessions, from people or from agents, in the format
  described in [the trace format](behavior-bench/REPLAY.md#trace-format).
- **Hostile tasks** for the reference API, sent privately so they can be used
  as a held-out set.
- **Bypasses.** A way past a policy, reported as [SECURITY.md](SECURITY.md)
  describes.
- **Example policies** for common frameworks and API shapes.
