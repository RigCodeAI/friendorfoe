# Delegate work to agents

[Policy guide](../../POLICY.md) · [Validate a policy](../../POLICY.md#validate-and-deploy)

Run the [shared write example](../../README.md#quick-start) to see a parent task limit two workers.

A support agent may have access to a whole tenant while its current job
covers just one record. Enable `task_authorization` on a dedicated engine
for that traffic. **Every request on that engine needs a task**, including
requests with a trusted client certificate. Route ordinary traffic separately
using trusted ingress configuration. Never choose the unrestricted engine
based on a missing token or a caller-supplied actor label.

Start with the [example policy](../../behavior-bench/analysis/task_authorization.json).
The fixture uses a digest for replay. In production authenticate the bundle
with the existing HMAC or Ed25519 option, or provision it through a trusted
channel. Set the JWT verification secret separately. A trusted issuer supplies
one HS256 bearer token per caller. For example, the verified payload below
selects worker A's grant.

```json
{"sub":"worker-a","principal_scope":"north","act":"agent","fof_task_id":"a","exp":2000000000}
```

The subject and scope must match the grant and any authenticated certificate.
The earlier of JWT `exp` and grant `expires_at` applies, in Unix seconds.
Other layers, including existing token restrictions, continue to apply.
An agent label alone confers no access.

- Each named operation matches one exact uppercase method and one case-sensitive
  path. A whole `{id}` segment captures a resource ID. Use literal ASCII
  unreserved path segments. Ambiguous matches and encoded routes are denied.
- List every query key in `query_ids`. All listed keys must be present and
  every occurrence must be an allowed ID. With no `body_ids`, the request
  body must be empty. Otherwise supply required dotted paths such as
  `changes.id`. Arrays are traversed before the final string field. Form
  bodies support top-level fields. Validate other fields against the
  application schema and declare every field that can select a resource.
- Set `response_id` to a dotted path such as `items.id` for a complete JSON
  response. Each returned ID must be authorized. Repeats count each time.
  An empty collection costs zero records. Omitting the selector requires
  an empty successful body. Nonempty error and redirect bodies, incomplete
  responses and WebSocket upgrades are denied. Supply the complete request
  and call the response check before releasing data to the client.
- A grant lists `operations` and `resource_ids`. Its `max_calls` and
  `max_mutations` count attempts admitted at screening even if a later guard
  or upstream call fails. GET and HEAD count as reads. A batch write costs
  one mutation. `max_records` and `max_bytes` count successful responses
  admitted by both the task and rolling response checks. Zero means no
  allowance. Only an admitted 2xx response satisfies an operation's
  `requires` prerequisites for later steps. Completion applies across that
  task's resources. Use a separate task per resource for per-record sequencing.
- Provision children in the bundle using `parent_task_id` and list authorized
  worker principals in the parent's `delegate_to`. Children must stay within
  the parent's scope, operation set, resources, delegation list, expiry and
  limits. Each action is checked and charged up through every ancestor.
  Workflow completion propagates up, never sideways to another worker.
  A worker cannot create grants by adding claims to a token.
- The engine supports 64 operations, 1,024 grants, 1,024 resource IDs per
  grant and eight levels including the root. Accounting is in memory per
  engine with separate observe and enforce totals. Route the entire tree
  to one long-lived engine. Token refresh and policy reloads retaining an
  ID preserve spending. Changes to the task section clear workflow credit.
  Replacing the task configuration invalidates pending responses. Use fresh
  IDs for new jobs. Restarts and independent replicas have separate budgets.

Run `cargo test -p friendorfoe-bench --test tasks` for the paired synthetic
checks, concurrent worker limits and policy validation. These checks measure
enforcement of explicit grants. They cannot distinguish intent when an
agent's actions stay within its grant.

## Different resources for each operation

Available from source. A worker might need summaries of orders A and B
while only order A is assigned for editing. Within the task grant, list
the narrower sets by operation name.

```json
{
  "operations": ["summary", "details", "lookup", "edit"],
  "resource_ids": ["A", "B"],
  "operation_resources": {"details": ["A"], "lookup": ["A"], "edit": ["A"]}
}
```

The task resource list, JWT constraints and every ancestor’s operation
limits all apply. An omitted entry inherits existing limits. Explicit lists
must be nonempty subsets. Configure ID selectors for all fields that choose
records. A write needs a request selector. A read may rely on a response
selector alone, in which case the handler runs before the check.

[Run the delegated examples](../../crates/friendorfoe-bench/tests/operation_scope.rs)
with `cargo test -p friendorfoe-bench --test operation_scope`.
