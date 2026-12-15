# Limit response data and reserve capacity

[Policy guide](../../POLICY.md) · [Validate a policy](../../POLICY.md#validate-and-deploy)

## Limit a paginated export

This complete 0.7.0 policy allows two rows per page and three distinct
records across pages in ten minutes. The trusted ingress maps the verified
reader to `X-Client-Cert: demo`. Strip client-supplied copies first.

```json
{
  "policy_name": "export",
  "principals": {
    "demo": {"principal_id": "sam", "scope": "east", "max_rows": 2}
  },
  "response_budgets": [{
    "name": "contacts",
    "routes": ["/contacts"],
    "window_seconds": 600,
    "record_id_paths": ["items.id"],
    "max_distinct_records": 3
  }]
}
```

On one detector, return `{"items":[{"id":1},{"id":2}]}` twice from
`GET /contacts`. Both responses fit. A page with IDs 2 and 3 also fits.
A page with IDs 3 and 4 triggers `response_record_budget`. In enforce mode
withhold that entire page. The handler has already run.

The application must authorize each record. This budget needs a complete
JSON body with the configured IDs. Add a byte limit if the format varies.

## Reserving capacity before forwarding

Reservations and minimum remaining bytes for writes require 0.7.0 or later.

When two workers start together, both can see the same remaining allowance.
Opt in to reservations by setting the expected cost per matching request in
the trusted policy. The default is zero. Apply a bound the handler can honor,
such as its page size or maximum receipt size. Do not use a client estimate.

```json
{
  "response_budgets": [{
    "name": "roster", "routes": ["/people"], "window_seconds": 60,
    "max_bytes": 8192, "reserve_bytes": 4096,
    "record_id_paths": ["items.id"], "max_distinct_records": 20, "reserve_records": 10,
    "sensitive_paths": ["items.email"], "max_sensitive_values": 20,
    "reserve_sensitive_values": 10
  }]
}
```

A fresh principal can now start two pages. A third receives a retryable
`response_budget_busy` conflict until a worker finishes. On a rolling
budget, `reserve_records` assumes every reserved ID is new for distinct,
novelty and coverage limits. The response replaces this estimate with actual
IDs. Repeated IDs may therefore require more room at screening than at
completion. If a write floor is configured, the larger of the floor and
reservation must fit, and only the reservation is held.

For task grants, put `reserve_bytes` and/or `reserve_records` on an operation
with a `response_id`. For example, add `"reserve_records": 1` to the
`read` operation in the [task fixture](../../behavior-bench/analysis/task_authorization.json).
Every call holds that many returned records, including repeats, at the leaf
and **every parent**. A competing worker can get `task_budget_busy`.
Both busy reasons return `conflict` and carry no score penalty. If committed
usage alone rules out a request, expect the usual budget denial instead.

- Hold the request check across the upstream call. Evaluate the actual
  response once. Successful admission charges actual usage, even above the
  estimate if spare capacity remains. An overrun cannot consume another
  worker's reservation. An oversized reply can still be withheld after a
  write executes. Keep application limits and authorization in place.
- Refusals, failed responses, and cancellation release outstanding data
  reservations. Call `release` in bindings on cancellation. In Rust drop
  the check or the last request context clone. Enforce a host deadline.
  A live hold survives a window boundary until settled or dropped. A retry
  starts a fresh check. Attempt counters and spent action grants retain
  their existing semantics.
- Reservations are local to one engine, with separate observation state.
  Replacing the policy clears rolling history and invalidates pending
  rolling reservations. Drain before reload. See the [concurrency tests](../../crates/friendorfoe-facade/tests/reservations.rs).

## Measuring data consumption

A single response can include most of a collection. Use `response_budgets`
to check the projected total before releasing a successful response. These
opt-in limits complement per-response egress checks and long-horizon request
and row counts. Here are two overlapping windows for one collection.

```json
{
  "response_budgets": [
    {
      "name": "contact-reads",
      "routes": ["/contacts", "/contacts/{id}"],
      "roles": ["operator"],
      "window_seconds": 600,
      "history_seconds": 86400,
      "record_id_paths": ["items.id", "id"],
      "sensitive_paths": ["items.email", "email"],
      "max_distinct_records": 100,
      "max_new_records": 30,
      "max_sensitive_values": 60,
      "collection_size": 500,
      "max_coverage_percent": 15
    },
    {
      "name": "contact-volume",
      "routes": ["/contacts", "/contacts/{id}"],
      "window_seconds": 3600,
      "max_bytes": 1048576
    }
  ]
}
```

Each rule pools its routes across sessions of the same authenticated
principal and scope. A route matches an exact canonical path or the
engine's normalized route template, regardless of HTTP method. Omit
`roles` to cover all verified roles. Use separate rules for different
workloads. Every matching rule must allow a response. Limits are inclusive.

| Limit | What counts |
|---|---|
| `max_bytes` | Original upstream body bytes, including repeated downloads |
| `max_distinct_records` | Different IDs returned during this window |
| `max_new_records` | IDs first seen during this window after no sighting for `history_seconds` |
| `max_sensitive_values` | Every non-null scalar at a named path, including repeats |
| `max_coverage_percent` | Distinct IDs as a percentage of the configured collection size, rounded up |

**Checking a write before forwarding.** Set `min_remaining_bytes_for_write`
on a rule with `max_bytes` when the application requires a minimum amount
of unused budget before a mutation. For example, a service with 1 KiB
receipts could require 1 KiB remaining in a 64 KiB window.

```json
{
  "response_budgets": [{
    "name": "file-operations", "routes": ["/files/{id}"],
    "window_seconds": 60, "max_bytes": 65536,
    "min_remaining_bytes_for_write": 1024
  }]
}
```

During request screening, POST, PUT, PATCH and DELETE must have at least
that many bytes available in **each** applicable window. Equality passes.
Omitting this field or setting it to zero preserves response-only checks.
The minimum cannot exceed `max_bytes`. A denial reports
`write_insufficient_response_budget` on the consumption layer. The
projected value is prior admitted bytes plus the configured minimum.
Honor the denial before calling the handler. Observe mode logs the finding
and still forwards. Unauthenticated requests have no principal budget.

The check counts completed admissions across sessions on this engine.
It neither predicts the response nor reserves bytes for concurrent requests.
Keep evaluating the real response. If strict ordering matters, serialize
access for the principal and scope across screening and response admission.
Use a floor only where the application can justify it. A large floor
can refuse a legitimate small write, and an unexpectedly large response
can still be withheld after a write completes. See the
[paired replay](../../behavior-bench/DAMAGE.md#preventing-writes-before-execution).

Paths use dots and traverse arrays automatically. Field names ignore ASCII
case. String IDs retain case. Integers within the exact JSON safe integer
range match their decimal string form. Use one ID namespace per rule and
supply the size of the accessible collection when limiting coverage.
History defaults to the window. Start in observe mode because the first
sighting of every ID is new on a cold engine.

Call `Engine::evaluate_response` once, before writing the body downstream.
For matching 2xx responses that pass egress, the engine checks and charges all
windows atomically. In enforce mode a violation returns a blocking
`Layer::Consumption` denial with the budget name, window, projected value
and limit. Withhold that response. No overlapping window is charged and
the session stays usable. Observe mode uses a separate ledger and reports
what would have been denied. Non-2xx responses and earlier refusals are
excluded. The engine measures admissions, so a later transport failure
cannot undo a charge.

For a size-only recording or partial buffer, pass a trusted body size to
`Engine::evaluate_response_with_size` or the facade's `finish_with_size`.
Byte accounting uses the greater of that size and the supplied body length.
Field checks require parseable JSON and matching paths. Missing fields and
unparseable bodies cannot contribute record or sensitive-value counts.
Use a byte limit as well when the response format varies.

For off-path review, `Engine::response_usage(principal_id, scope, mode)`
returns each active budget's totals, peer count and peer totals. Divide a
peer total by the nonzero count to compare with the mean of other active
principals in that scope, role, mode and budget. Peer comparisons are
informational. Only configured limits trigger denials. The facade's
`Detector::response_usage` uses the detector's mode.

### Accounting limits

- Up to 32 named budgets, each with a window of 1 second to 7 days.
  History must cover at least the window and may span up to 7 days.
- Each engine keeps up to 4,096 active principal/scope/budget/mode entries
  and 4,096 record fingerprints per entry. The tracker stores no response
  bodies, raw IDs or sensitive field values. A new entry or record beyond
  capacity produces `response_account_capacity` or `response_record_capacity`.
  These are capacity refusals, not evidence of hostile intent.
- Byte and sensitive-value counts use up to 256 time slices. They can
  remain charged for up to 1/255 of the window beyond exact expiry.
  Record timestamps are tracked individually.
- Policy replacement and process restarts clear the history. Separate
  engines maintain independent totals. Use consistent routing for a
  principal and monitor capacity before enforcing.

See the [response replay](../../behavior-bench/FIXTURES.md#response-consumption-fixture)
for examples of each check and the effect of a credential change.
