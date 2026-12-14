# Require approval for a specific write

[Policy guide](../../POLICY.md) · [Validate a policy](../../POLICY.md#validate-and-deploy)

This feature requires a source checkout newer than 0.6.0.

Use `action_authorization` when knowing a caller's identity or task is
insufficient to approve a particular change. A trusted service records the
approved write in a policy bundle. The caller supplies only a grant ID and
the proposed request. This is opt-in and applies to **every write** on
the engine, including verified agents. Use a dedicated engine if only some
routes need grants. Select it at trusted ingress, never by the presence
of a client header. Keep normal application permissions in place.

Here is a draft for closing order 42. The issuer inspected revision r1
while it was open and obtained approval from a separate reviewer.

```json
{
  "policy_name": "dispatch",
  "principals": {"CERT-A": {"principal_id": "alice", "scope": "north"}},
  "action_authorization": {
    "approvers": ["reviewer"],
    "grants": {
      "change-42": {
        "principal_id": "alice", "scope": "north", "approved_by": "reviewer",
        "expires_at": 2000000000, "method": "PATCH", "path": "/orders/42",
        "version": "r1", "body": {"change": {"from": "open", "to": "closed"}}
      }
    }
  }
}
```

1. Generate a fresh, unique grant ID per intended write and a short expiry
   in Unix seconds. Authenticate the issuer and reviewer upstream. Load
   the bundle over a trusted channel or verify its HMAC or Ed25519 signature.
   The policy attests to who approved the exact change. The library does
   not contact the approver. Do not let a caller supply or seal grants.
   The bundle contains the approved data, so restrict access to it.
2. Resolve the principal from a verified token or trusted ingress. For
   the example, strip external certificate headers and set the authenticated
   certificate identity to `CERT-A`. Check this request before execution.

   ```http
   PATCH /orders/42 HTTP/1.1
   X-FoF-Action: change-42
   If-Match: "r1"
   Content-Type: application/json

   {"change":{"from":"open","to":"closed"}}
   ```

3. Honor a blocking result before calling the handler. A refusal on the
   `action` layer does not shunt the session. Observe mode records the
   finding and forwards. A successful check consumes the grant at the end
   of screening, after any human step-up, task and behavior checks. A
   later guard refusal, cancellation or failed response does not refund it.
4. **Check the current version and state atomically with the update** in
   the application. For example, update only when the tenant, order ID,
   revision and current status still match, and advance the revision.
   Reject a stale version with 412. The library can match the approved
   `If-Match` value but has no access to your database. See the
   [handler test](../../crates/friendorfoe-facade/tests/actions.rs).

## Grant limits and trust boundaries

- The `approvers` array is required. An empty list explicitly disables
  independent approval. Otherwise a grant without `approved_by` stays
  pending and cannot be used. The approver must be listed, distinct from
  the principal and outside the worker's task delegation chain. Use
  canonical, stable identity IDs. Approval headers from the caller have
  no authority. A human presence proof cannot substitute for a grant.
- When using [task authorization](tasks.md),
  also set `task_id` to the leaf grant ID. The verified JWT must select
  it. The task must independently allow the operation, IDs and budget.
  Omit `task_id` when not using tasks.
- POST, PUT, PATCH and DELETE use exact uppercase methods and literal
  case-sensitive ASCII paths with unreserved segments. Supply one strong
  quoted version tag and one grant header. No query parameters or encoded
  bodies. Omit `body` for an empty request. Otherwise send complete UTF-8
  JSON with `Content-Type: application/json` (optional `; charset=utf-8`).
  Match every key and value regardless of object order. Use nonempty
  objects up to eight levels deep, at most 32 fields per object, and
  strings or booleans as leaves. Use strings for exact decimal amounts.
  Other types, extra or duplicate keys and missing fields fail closed.
- GET, HEAD and OPTIONS remain outside this check. Keep them read-only.
  WebSocket upgrades are refused. Disable method overrides and strip
  any other routing or mutation inputs the host interprets. Forward
  exactly the request that was screened, including the version check.
- One engine can hold 1,024 grants and retains up to 4,096 live spent IDs
  per mode. The engine checks and spends IDs atomically across threads.
  Reloading policy preserves spent IDs. Never recycle IDs. At capacity,
  new writes fail closed until expired entries can be reclaimed. Restarts
  and separate replicas have independent histories. Use persistent
  application idempotency for cross-process guarantees. Replacing a full
  policy also resets some behavioral histories, so avoid reloading per request.

Run the [matched write replay](../../behavior-bench/DAMAGE.md#matched-write-authorization)
to compare completed actions and legitimate requests on the same traffic.

## When an agent cannot answer a prompt

Verified agents skip human presence checks. For high-impact operations
you can require a separate action approval for an agent or refuse that
agent's write outright. Available from source.

```json
{"agent_approval_routes":["/updates","/reports/export"]}
```

Use 1–256 literal paths. Match on the normalized, case-insensitive path.
Route the resolved application path to the detector and disable method
overrides at ingress. The action layer denies agent writes on a listed route
with `action_approval_required` if no grant policy with named approvers is
configured. A trusted issuer must provide an exact action grant with a
distinct authorized approver. Task participants cannot approve their own
delegated write. Changing a body value requires a new approval.

This list adds a requirement. Enabling `action_authorization` still checks
**all writes** on that engine. Keep unrelated writes separate at trusted
ingress. Keep your own authentication, permissions, and atomic application
version checks. Automation using a human account needs protection on the
human route as well. The [approval comparison](../../behavior-bench/DAMAGE.md#who-can-answer-an-approval)
shows why a successful presence check alone can be insufficient.
