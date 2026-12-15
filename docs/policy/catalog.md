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

## Assigned reads

Available from source. A trusted application can identify a short, ordered
review and assign it to a certificate alias. For example, a worker must
collect the position and status of each unit in turn.

```json
{
  "catalog_workflows": [{
    "assigned_review": {
      "credential": "review-17", "principal_id": "sam", "scope": "north",
      "starts_at": 1800000000, "expires_at": 1800000300,
      "reads": ["/units?sector=north", "/units/A/position", "/units/A/status",
                "/units/B/position", "/units/B/status"]
    }
  }]
}
```

Configure the same principal and scope under `principals.review-17`. Strip
all client identity headers and set the alias only for the verified assignment.
Use 1–128 distinct GET targets, literal paths and ordered query pairs with
ASCII unreserved names and values. The interval is half-open in Unix seconds
and lasts at most an hour. A credential selects one review.

With grouped or independent scoring, an exact prefix in the successful
request window groups timing and collection evidence. An extra, changed,
reordered or expired step restores ordinary timing. Other checks still apply.
This rule grants no access, spends no task budget of its own and cannot
distinguish a compromised worker performing exactly its assigned reads.
Prefer [task grants](tasks.md) for mandatory limits.

Run `cargo test -p friendorfoe-bench --test reviews`. The diagnostic simulates
a five-minute assignment on every matching dispatcher credential in both
classes. Alternating position and status per unit reduced legitimate tuning
flags from 12/84 to 10/84 with 189/251 hostile flags at unchanged positions.
Grouping all positions first reduced legitimate flags to 8/84 but lost two
hostile flags. The scripted controls remained at 15/90. These assignments
were added for analysis and were absent from the original recordings.
Do not give every dispatcher an exemption.

## Check successive reads against a closed catalog

Available from source after 0.7.0. Use this optional check only when the
listed IDs cover the entire set the role normally reads. Start in observe
mode. Two independent stale links can look like someone guessing IDs.

```json
{
  "policy_name": "job-review",
  "catalog_workflows": [{
    "collection": "/jobs",
    "member_ids": ["A", "B"],
    "group_roles": ["operator"],
    "read_evidence": {"window_seconds": 30}
  }]
}
```

Add the authenticated operator principals to the policy before deploying.
With this setting, a GET of an unlisted job is initially inconclusive.
If the service replies 404, another unlisted ID in the same window
produces `catalog_distinct_miss` before forwarding. Retrying the same
ID does not trigger the rule or restart the clock.

If operators always choose from a fresh, exhaustive list, replace
`read_evidence` with the following object.

```json
{"window_seconds": 30, "items": "jobs", "id_field": "id"}
```

A successful GET of `/jobs` returning
`{"jobs":[{"id":"A"},{"id":"B"}]}` now confirms the configured set.
During the window, a request for `/jobs/X` produces
`catalog_unlisted_after_snapshot` before it reaches the handler.
This option also checks distinct misses. Both findings use the catalog
layer and deny that request in enforce mode. They do not establish intent.
A legitimate stale bookmark can trigger the snapshot rule. Avoid snapshot
mode for mutable, filtered or paginated lists.

- Rules apply to verified `group_roles` and exact, bodyless, query-free
  GETs of the collection or one literal member. The session follows the
  verified principal. Do not share a principal across unrelated workflows.
- Only an unmodified, complete UTF-8 HTTP 200 reply with exactly one
  occurrence of every configured ID confirms the list. Both names are
  case-sensitive top-level keys in their respective objects. An incomplete
  list, a listed ID returning 404 or a successful unlisted read clears
  earlier evidence. A denied or mirrored request cannot establish a list.
- The window is 1–300 whole seconds from screening, including time in
  flight. A response must arrive before expiry to count. Concurrent
  requests can precede that response. New evidence applies to later
  requests only. Keep using authorization checks for protected resources.
- Each mode tracks up to 4,096 bindings per engine. At capacity the
  check skips new bindings without evicting active ones. A restart or
  policy replacement clears this history. The engine retains hashes and
  timestamps. It does not retain copies of the returned records here.

See the [paired comparison and stale-link control](../../behavior-bench/TUNING.md#early-catalog-decisions).
