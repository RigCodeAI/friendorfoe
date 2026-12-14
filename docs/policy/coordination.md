# Detect coordinated activity

[Policy guide](../../POLICY.md) · [Validate a policy](../../POLICY.md#validate-and-deploy)

## Detecting coordinated reads

One dispatcher reading two units may be routine. Three dispatchers dividing
up six units in 30 seconds may exceed the shared budget for their sector.
To check this at request time, set a top-level `coordinated_reads` rule
alongside `scope_route_prefix`, the applicable suffixes and
`resource_scopes`. The [example policy](../../behavior-bench/analysis/coordinated_reads.json)
uses these settings.

```json
{
  "coordinated_reads": {
    "window_seconds": 30,
    "min_principals": 3,
    "min_resources_per_principal": 2,
    "max_distinct_resources": 5,
    "exempt_roles": ["sync-worker"]
  }
}
```

The rule is off when absent. `Engine::screen` counts eligible GET attempts
before forwarding, including requests that may subsequently fail. It uses
verified principal IDs and known resources belonging to the same scope.
A new session for the same principal adds no participant. Different suffixes
and query options for a single resource share one entry. Repeats refresh
the time. A record read by multiple principals counts toward nobody's
individual contribution.

The proposed read must take the total above the limit, meet both participation
minimums and belong to a qualifying principal. When this happens, the layer
reports `coordinated_read_budget` with aggregate counts, window and limit.
Enforcement denies that request. The first group crossing the budget also
has new reads limited until its oldest supporting read expires. Previously
admitted reads remain available. A denial never extends the interval or adds
a session score. Observe mode reports the same decision without blocking.
Both modes maintain separate histories.

Choose a budget for each application and use observe mode first. Humans and
agents follow the same rule. A legitimate team dividing up work can look
identical. Only exempt a role when its identity is verified and the role
is authorized for that workload. Exempt reads are excluded from accounting.

Each engine tracks up to 1,024 scope/mode windows and 512 principal-resource
pairs per window. At capacity the oldest inserted entry is evicted. Use a
shared engine for traffic in one scope. Separate replicas can opt into
[state exchange](replicas.md). Policy replacement clears coordination history. This layer covers
known scoped GET resources. Anonymous traffic, searches returning multiple
records and other forms of coordination need their own controls.

## Correlating workflows across identities

A shared dashboard may show the same records to many people. When a
particular sequence of reads on those records is unusual, add a top-level
`campaign` rule to a policy with scoped routes and known resource IDs.
The [example policy](../../behavior-bench/analysis/campaign.json) uses this rule
alongside the partitioned read budget.

```json
{
  "campaign": {
    "steps": ["/status", "/position"],
    "windows": [
      {"seconds": 15, "min_principals": 3, "min_shared_resources": 2},
      {"seconds": 180, "min_principals": 3, "min_shared_resources": 3}
    ],
    "exempt_roles": ["sync-worker"]
  }
}
```

Each verified principal can use several sessions. On each known record in
that principal's scope, the engine looks for the configured GET steps in
order. Other reads may intervene. The entire sequence must fit within the
window. Repeating the last step alone cannot refresh an expired sequence.

In this example, when a caller reads a position after checking status,
the engine looks for two other identities that each followed the same
sequence on that record and at least one other record in common with
the caller within 15 seconds. Each peer may share a different second
record. The longer window requires three shared records per peer.
The shortest matching window supplies the evidence.

The `campaign` layer reports `campaign_overlap` on the crossing request.
It gives the principal count including the caller, the smallest qualifying
pairwise overlap and the window length. Enforcement refuses that request
before forwarding. Earlier callers receive no retrospective findings.
Campaign denials do not enter history. The layer counts attempts after
task authorization, even if a later limit or upstream error prevents delivery.

Configure 2–8 distinct canonical suffixes from the scoped routes and 1–4
distinct windows of 1–86,400 seconds. Each minimum must be at least two
and their product at most 512. Start in observe mode. Legitimate agents
can follow an identical workflow, so exempt only verified roles explicitly
authorized to do so. Exempt identities contribute no evidence.

Each mode keeps separate keyed fingerprints for up to 128 scopes per
engine and 512 principal-record pairs per scope. At capacity the earliest
inserted scope or least recently started pair is evicted, which can miss
a campaign. Policy replacement and restarts clear history. Replicas can opt
into [state exchange](replicas.md). See the [scripted comparison](../../behavior-bench/FIXTURES.md#campaign-replay).
