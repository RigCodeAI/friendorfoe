# Compatibility and operating limits

These checks cover compatibility with 0.8.0. They do not establish
detection accuracy on your workload.

## Upgrading from 0.7.0

- Replay representative requests in observe mode first. The new active
  markup finding (`cross_site_scripting`) and changes to decoding, traversal
  and command checks can affect existing policies. Test legitimate code
  samples and documentation with the [payload guide](policy/payloads.md).
- [Catalog read evidence](policy/catalog.md#check-successive-reads-against-a-closed-catalog)
  and [session changes](policy/baselines.md#detect-a-change-within-a-verified-session)
  are opt-in. Upgrade all workers before enabling either. Test stale links
  and legitimate changes of assignment.
- Rust callers initializing `PolicyConfig` explicitly can use
  `payload_fields: Default::default()` and `session_changes: None`.
  Review any code that matches findings by layer or reason.

## Upgrading from 0.6.0

- Retain the exact bytes of existing sealed policies. The release fixtures
  load with their original digests. New optional fields are absent from
  canonical output when unused. Older versions can ignore settings they
  do not understand. Upgrade all workers before deploying new rules and
  check both an allowed and a prohibited operation on each deployment.
- Rust users should start with `PolicyConfig::empty()` and
  `ResponseBudget::default()`. For exhaustive struct literals see
  [the changelog](../CHANGELOG.md). Recompile the application and test
  policy loads, typed finding handling and response replacement.
- Use the [Rust facade](../crates/friendorfoe-facade/src/lib.rs) for owned
  HTTP requests. Low-level selectors, testing hooks, replays and exchange
  internals remain version-specific. The public Rust minimum is 1.85 for
  the core and 1.88 for the facade. Rebuild native bindings with the
  matching language package. Mixed native and wrapper versions are unsupported.
- Python uses snake case. Node uses camel case. The policy JSON, layer,
  reason and disposition values stay in snake case on all three surfaces.
  The [shared fixture](../crates/friendorfoe/fixtures/contract-v060.json)
  pins a released digest, verified principal, both phases, default enforcement
  and the difference between an optional missing field and a foreign value.
  Check `required_scope_query` explicitly for mandatory filters.
- Build one detector per long-lived policy context. Authenticate policies
  and identity at the boundary. Start a pilot in observe mode. Enforcement
  is the facade default. Refuse a blocking finding before forwarding or
  sending the response. Replace response bytes and update representation
  headers when instructed. Release checks on cancellation and exceptions.

## Decisions

| Disposition | Host action |
|---|---|
| `deny` | Refuse the request or withhold the reply |
| `divert` | Refuse or isolate the caller outside the real service |
| `conflict` | Return a conflict and retry only after reconciling application state |
| `step_up` | Pause before forwarding and use a trusted verifier, or refuse |

Use the disposition for control flow. Allow additional reason strings
and detail fields. Unknown blocking decisions must still stop delivery.
A step-up is not proof of malicious intent. A late response finding cannot
undo upstream work. A policy refresh must never be treated as an atomic
application version check. Use conditional updates in the same transaction
as the actual change.

## Capacity and failure boundaries

| Component | Limit or lifecycle |
|---|---|
| Session scorer | 10,000 tracked sessions, up to 256 retained successful requests per session |
| Task authorization | 64 operations, 1,024 grants, 1,024 resource IDs per grant and eight levels including the root |
| Action grants | 1,024 provisioned grants, 4,096 live local spends per mode |
| Response budgets | 32 rules, 4,096 tracked accounts, 256 retained events and 4,096 tracked IDs per account |
| HTTP adapters | 64 KiB default in each direction, buffered JSON only |
| Shared SQLite | One local durable volume, serialized writers, retained delivery IDs and spend history |

Prefer bounded pages. Treat missing required evidence, a capacity refusal
and an unavailable authority as operational events. Do not infer hostile
intent from them. Use [shared authorization](../integrations/shared/README.md)
for durable admission. [Replica exchange](policy/replicas.md) shares
observations. It cannot replace transactional admission.

## Release evidence

Run the [contribution checks](../CONTRIBUTING.md), including the separate
binding and adapter suites, and the [load experiment](../behavior-bench/REPLAY.md#calibrate-overlapping-limits-under-load).
Run the [independent study](../behavior-bench/validation/STUDY.md) on a
second service under a new frozen plan. Review every cohort including
automation with human credentials. Publish approved aggregate results,
uncertainty, lost work, disclosure, latency and known exclusions before
recommending a policy for broad enforcement. Synthetic fixtures cannot
satisfy that requirement.
