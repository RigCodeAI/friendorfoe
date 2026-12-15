# Configure a policy

## Choose a starting policy

Pick one workflow. Start in [observe mode](README.md#connect-your-application)
and check the outcome on both sides of the limit. We tested all three with
`friendorfoe-detect==0.7.0` for Python.

| Workflow | Start with | Check the boundary |
|---|---|---|
| [Orders API](docs/policy/access.md#resource-ids-in-urls) | Verified identity, resource scope and a per-response row cap | Jane can read order A. Order B belongs to another region. A two-row reply for C exceeds her cap. |
| [Delegated customer updates](examples/shared_budget.py) | Signed task identity, allowed operations and resources, and a shared mutation limit | Alice and Bob can make three updates together. The fourth stops before the handler. |
| [Paginated export](docs/policy/budgets.md#limit-a-paginated-export) | Verified identity, per-page row cap and a rolling distinct-record limit | Repeating a page is fine. Withhold the page that would disclose a fourth distinct record. |

The limits are small so you can exercise them locally. Replace the example
identities and limits with values from your application. For a delegated job,
keep [task traffic on a dedicated detector](docs/policy/tasks.md).

## Version compatibility

**Source only after 0.7.0.** The 0.7.0 release rejects `payload_fields`,
`catalog_workflows[].read_evidence` and `session_changes`. Use the
[0.7.0 guide](https://github.com/RigCodeAI/friendorfoe/blob/v0.7.0/POLICY.md)
for a released deployment, or build the detector and bindings from the
same revision as these docs. Run validation with that build.

Assigned reviews, required scope queries, per-operation
resource limits, agent approval routes, single-use action grants, minimum
remaining bytes for writes and in-flight reservations require 0.7.0 or later.
For 0.6.0, use the [versioned reference](https://github.com/RigCodeAI/friendorfoe/blob/v0.6.0/POLICY.md).

## Policy reference

Examples are JSON fragments for a named policy unless marked as complete files.

| What do you need to control? | Guide |
|---|---|
| How to inspect code, prose, URLs and identifiers | [Request payloads](docs/policy/payloads.md) |
| Which records a caller can access | [Identity, required filters and decoys](docs/policy/access.md) |
| Which jobs an agent may delegate | [Task grants and shared limits](docs/policy/tasks.md) |
| Whether a write has explicit approval | [Single-use action grants](docs/policy/writes.md) |
| How much data a caller can receive | [Consumption and reservations](docs/policy/budgets.md) |
| What counts as a normal review of a known list | [Catalog workflows](docs/policy/catalog.md) |
| Which signals can trigger a decision | [Scoring and preflight checks](docs/policy/scoring.md) |
| How to set thresholds from past traffic | [Baselines and calibration](docs/policy/baselines.md) |
| When a verified session abruptly changes jobs | [Session changes](docs/policy/baselines.md#detect-a-change-within-a-verified-session) |
| When multiple callers are acting together | [Coordinated reads and workflows](docs/policy/coordination.md) |
| What other instances can see | [Replica exchange](docs/policy/replicas.md) |

## Validate and deploy

1. Write a JSON object with a nonempty `policy_name`. Start with a single
   application rule. For example, this draft limits the number of rows in
   a top-level response array or a collection under `units`, `items`,
   `manifests`, `shipments`, `records`, `results` or `depots`.

   ```json
   {"policy_name":"inventory","default_max_rows":50}
   ```

2. Check the draft from a source checkout. Replace the sample path with
   your file or use `-` to read standard input.

   ```sh
   cargo run --locked -p friendorfoe-facade --bin check_policy -- integrations/envoy/example/starter-policy.json
   ```

   Review the control counts. Unknown or duplicate policy fields and invalid
   types fail validation. A valid shape does not guarantee that the configured
   routes match your application. Exercise an allowed and a denied request.
   For a sealed file this command also checks its digest. It does not verify
   signatures, test identity handling or predict false alarms.

3. Seal trusted source at authoring time with `seal_policy` in Rust or
   Python, or `sealPolicy` in Node. A digest detects edits. It cannot
   authenticate the author. For external bundles configure HMAC verification
   with the same shared secret on the host, or use an Ed25519 signature and
   a trusted public key. Keep JWT and approval keys separate.
4. Run in observe mode. Collect findings from both stages and compare them
   with known legitimate traffic. Test retries, changes of identity and
   writes. Enforce only after deciding how to handle each disposition.

### Upgrading from 0.5.0

Before upgrading to 0.6.0, review your policy. In 0.5.0 responses inherited
a three-row cap and callers without session inputs could share history.

- To retain the old fallback, set `"default_max_rows": 3` and reseal your
  policy before upgrading. Without a fallback or explicit limit, row counts
  alone no longer block responses. An explicit principal or verified token
  `max_rows` takes precedence. Policy row limits must be positive integers. For compatibility, a JWT
  claim of zero is still treated as one row.
  In Rust, zero on a principal or JWT claims struct means inherit.
- Supply a trusted client address or authenticated identity. Without any
  distinguishing inputs a check gets a temporary session and cannot build
  cross-request evidence. Inspect `ephemeral_session` in Rust or Python
  and `ephemeralSession` in Node. Shared proxy addresses can still group
  anonymous users. Resolve the address at a trusted ingress. A serialized
  route still uses one shared lock for unkeyed writes.
- Run the validator on existing policies. Correct misspellings or move
  unrelated metadata outside the policy and reseal. Older loaders may
  ignore new fields. Check all deployed versions before relying on a rule.
