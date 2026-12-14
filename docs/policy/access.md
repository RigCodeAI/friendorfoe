# Identify callers and check resource access

[Policy guide](../../POLICY.md) · [Validate a policy](../../POLICY.md#validate-and-deploy)

## Checking resource scope before forwarding

### Resource IDs in URLs

Jane can read orders in the east region. This complete policy extracts the
order ID between `/orders/` and `/details` and looks up its region.

```json
{
  "policy_name": "orders",
  "principals": {
    "demo": {"principal_id": "jane", "scope": "east", "max_rows": 1}
  },
  "scope_route_prefix": "/orders/",
  "scope_route_suffix": "/details",
  "resource_scopes": {"A": "east", "B": "west", "C": "east"}
}
```

After authentication, the trusted ingress sets `X-Client-Cert: demo`.
The value `demo` selects the entry in `principals`. Strip any copy supplied by
the client. The application still checks permission for each order, including
IDs missing from the map.

| Request | Upstream result | Enforce mode |
|---|---|---|
| `GET /orders/A/details` | One row | Return it |
| `GET /orders/B/details` | Handler skipped | Refuse with `resource_scope_violation` |
| `GET /orders/C/details` | Two rows | Withhold the response with `row_cap_exceeded` |

In observe mode all three requests reach the handler. The second and third
still produce findings. See the [FastAPI example](../../integrations/fastapi/README.md)
for a complete request and response check.

### Query parameters and request bodies

For a known principal, a resource ID is checked against the policy's
`resource_scopes` map. A scope value is compared directly with the
principal's scope. Configure only routes where this boundary applies.
For example, a policy can include these entries.

```json
{
  "scope_resource_fields": {"/api/v1/dispatch/assign": ["unit_id"]},
  "scope_value_fields": {"/api/v1/units/search": ["sector"]},
  "scope_resource_paths": {"/api/v1/batch": ["assignments.unit_id"]},
  "scope_value_paths": {"/api/v1/batch": ["filters.sector"]}
}
```

The field maps check query parameters and top-level body fields by literal
name. The path maps follow named fields in the parsed body. Arrays at any
level are traversed automatically, including a top-level batch or a list of
IDs. For example, `assignments.unit_id` checks every unit in
`{"assignments":[{"unit_id":"AMBER-1"},{"unit_id":"BIRCH-1"}]}`. A matching
out-of-scope string anywhere in the batch yields `resource_scope_violation`
for the whole request. Observe mode reports it and enforce mode denies it.

Routes match exactly after canonicalization, on any HTTP method. Route and
field names ignore ASCII case. Values compare exactly. Paths use dots between
names and support neither indexes nor wildcards. Missing fields, non-string
leaves and unknown resource IDs for authenticated callers do not trigger
this rule. A caller without a principal is denied on any matched string.
Keep application validation and authorization in place. Start with observe
mode and check the [paired benchmark](../../behavior-bench/TUNING.md#scope-only-comparison)
before enforcing.

## Canaries and decoys

Planting a decoy record in a list response, then watching for its identifier
to come back, is one of the strongest signals the library has. It also
rewrites response bodies, so it is off until you turn it on:

- the policy must opt in (`per_session_canaries`, or declared breadcrumb routes);
- for per-session canaries the host must also supply a key and a prefix with
  `Engine::enable_session_canaries`. Identifiers are an HMAC under that key,
  so they cannot be predicted or recognised by recomputing them.

By default a decoy mirrors a neighbouring record and changes only its
identifiers, with no marker field. Implement `DecoyFactory` to build your own.

## Caller identity

Which headers carry a caller's verified certificate identity is declared by
the policy (`identity_headers`), defaulting to `X-Client-Cert` and
`X-Principal-Cert`. Only list headers your ingress sets and strips itself.

The verified token's `act` claim or the policy principal supplies the actor
class. The default is `human`. Never let an untrusted header assign this
class. Verified agents skip human tempo, dwell and approval checks. Their
scope, operation, task, workflow and collection limits still matter.
Undeclared automation may be legitimate. Evaluate it separately when
reviewing false alarms.

[Python](../../bindings/python/README.md#step-up) and
[Node](../../bindings/node/README.md#step-up) describe the step-up proof format.
Use a separate signing key, bind high-impact approvals to the exact action,
and test expired and missing proofs before enforcing the policy.

### Require an explicit query scope

Available from source. If a search without a tenant filter would return
every tenant, require the filter before the handler runs.

```json
{"required_scope_query":{"/api/v1/units/search":["sector"]}}
```

All methods on the named route require exactly one occurrence of each
configured key in the query. Key spelling must match. Case variants and
duplicates fail. The nonblank value must equal the verified principal’s
scope. A body field cannot substitute for the query. Configure this only
where the handler uses the same decoded parameters. Other filters remain
the application’s responsibility. The older `scope_value_fields` still
checks supplied values without requiring them.
