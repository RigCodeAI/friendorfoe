# Roadmap

There are no dates here. friendorfoe is at 0.x and the order below can change.
Most of the list comes from what the benchmark does not yet show; see
[What is and is not validated](README.md#what-is-and-is-not-validated).

## Proposed remaining priorities

The [paired write checks](behavior-bench/README.md#matched-write-authorization)
measure how many actions reached a simulated handler. These are regression
tests. We still need independent traffic to estimate production performance.
Start collecting evidence for 22 while working on 20 and 21.

| Priority | Work | What would close it |
|---|---|---|
| 20 | Reserve shared budgets before concurrent work | Competing workers cannot overspend a parent task or principal budget. Test simultaneous admissions, retries, failures, cancellations, exact limits and recovery. Reconcile reserved and actual consumption. |
| 21 | Broaden the damage benchmark | Pair legitimate and malicious traffic on the same routes, including bulk writes, delegated jobs, retries, slow collection and legitimate fleets. Report completed actions, sensitive deliveries, legitimate work refused, unnecessary holds and unknown effects. |
| 22 | Independently validate a frozen policy | Run the [blind protocol](behavior-bench/validation/README.md) once on fresh labeled sessions. Include recorded humans, legitimate automation, a second application and independently authored tasks unseen during tuning. Publish per-class errors, timing, damage and prevalence assumptions. |
| 23 | Preserve authorization across replicas and restarts | Provide a host-managed atomic store for spent grants and shared reservations. Test duplicate delivery, expiry, revocation, outages, policy rotation and restarts without adding I/O to the core. |
| 24 | Evaluate compromised agents and delegation | Get enough independently labeled prompt-injection attempts and matched ordinary tool use to measure damage. Compare trusted task grants, independent approvals and refusal on high-impact routes for agents that cannot answer a human prompt. |
| 25 | Calibrate behavior and measure operating cost | Validate slow collection, legitimate swarms and overlapping windows on realistic workloads. Report detection delay, false alarms, p50/p95/p99 overhead, lock contention and memory at high cardinality. Retest changes on untouched data. |
| 26 | Ship production integration paths | Turn the Python and Node examples into reusable middleware and add an agent tool gateway. Test identity propagation, buffered responses, cancellation, policy refresh, action issuance and end-to-end version checks. |
| 27 | Stabilize the 1.0 contract | Review the public Rust API, bindings, policy schema, finding names and defaults. Publish compatibility and migration tests, operational limits and independent evidence for the recommended policies. |

### Evidence still needed

- The later strict policy in `behavior-bench/analysis/candidate_strict_v3.json`
  was informed by earlier results. Freeze the candidate and baseline before
  scoring new cases. Keep any policy selected on those cases out of their
  held-out comparison.
- The existing human benchmark sessions are scripted. Gather recordings
  with the necessary permission, remove private data and establish intent
  independently of the detector. A second application should have different
  resource and workflow semantics.
- The earlier prompt-injection sample was too small to rate. Separate agents
  that declined an instruction from attempts the library actually stopped.

## Where help is most useful

Each of these can be contributed without touching the detection core. See
[CONTRIBUTING.md](CONTRIBUTING.md).

- **Traces.** Recorded sessions, from people or from agents, in the format
  described in [`behavior-bench/README.md`](behavior-bench/README.md).
- **Hostile tasks** for the reference API, sent privately so they can be used
  as a held-out set.
- **Bypasses.** A way past a policy, reported as [SECURITY.md](SECURITY.md)
  describes.
- **Example policies** for common frameworks and API shapes.
