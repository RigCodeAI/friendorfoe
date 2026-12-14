# Recognize a catalog review

[Policy guide](../../POLICY.md) · [Validate a policy](../../POLICY.md#validate-and-deploy)

An operator may use automation to review every item in a known catalog.
A dedicated agent may be allowed to read the same items but have no reason
to switch to another job during a review. The optional top-level
`catalog_workflows` policy lets deployments express these two expectations
separately. Start in observe mode. For example, a three-item catalog could use
the following rule.

```json
{
  "catalog_workflows": [{
    "collection": "/jobs",
    "member_ids": ["J-1", "J-2", "J-3"],
    "group_roles": ["reviewer"],
    "restricted_roles": ["digest-worker"],
    "restriction_seconds": 60,
    "allowed_actions": ["GET /me", "POST /heartbeat"]
  }]
}
```

**Grouping** applies only to verified roles listed in `group_roles` with
`group_correlated_signals` enabled. The entire successful request window
must start with an exact, query-free GET of the collection, followed only
by query-free GETs of known members. Requests must have empty bodies.
The number of detail requests, including repeats, cannot exceed the number
of configured IDs. If both `max_distinct_reads_per_template` and the machine
tempo threshold fire, the engine records `catalog_read_burst` in the fanout
group alongside `read_template_fanout`. Both signals remain visible. Normal
timing can score independently again as soon as the pattern breaks. Resource
counts, longer budgets, canaries, approvals and scope checks remain active.
Only use grouping where reading the whole catalog is expected. A hostile
caller performing exactly that review can look legitimate too.

**Restriction** applies to verified `restricted_roles`. An admitted 2xx
GET of a known detail starts or renews a restriction for 1 to 3,600 seconds.
During that time, the engine accepts only exact, bodyless GETs of the
collection and known members, plus explicitly listed method/path pairs.
No query strings are allowed in this period. Listed actions can have bodies
and remain subject to all other policies. Identity checks or heartbeats
do not end the restriction. A switch produces a `catalog` denial with
`catalog_workflow_violation`. The response gate checks again before
releasing a concurrent successful response. It cannot undo upstream writes
already in flight.

Use separate principals for concurrent jobs. A legitimate switch during
the window will also be refused. This rule follows the authenticated
principal, scope, role and catalog configuration across credential changes
on one engine. A changed catalog section or process restart starts a new
history. Observe and enforce have separate trackers with 4,096 entries each.
At capacity a new binding is refused with `catalog_tracking_capacity`.
This is a capacity limit, not a judgment of intent.

Configure up to 32 rules, each with 1 to 128 literal, case-sensitive IDs.
Name each lowercase role once. Lists, when present, must be nonempty and
unique. Use unreserved ASCII path segments. Allowed actions support GET,
HEAD and POST. Omit the duration and actions for grouping alone. The
[fleet example](../../behavior-bench/analysis/candidate_catalog.json) and
[paired results](../../behavior-bench/TUNING.md#catalog-workflows) illustrate the
tradeoff. Use task authorization for explicit per-task grants and budgets.
