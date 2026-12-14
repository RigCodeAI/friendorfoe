# Decide when to flag a session

[Policy guide](../../POLICY.md) · [Validate a policy](../../POLICY.md#validate-and-deploy)

## Checking a proposed action before forwarding

Ordinarily the behavioral envelope scores a request after a successful
response. On sensitive routes you can ask the engine to evaluate the
proposed action against the session's recent successful steps during
request screening. Add this top-level section alongside an enabled envelope.

```json
{
  "prospective_scoring": {
    "routes": ["/api/v1/units/{id}/status", "/api/v1/units/{id}/position"],
    "defer_reads_after": ["/api/v1/units/search"],
    "direct_read_burst_count": 5
  }
}
```

The [complete example](../../behavior-bench/analysis/candidate_prospective.json)
allows three distinct reads per template. A dispatcher who visits their
profile then rapidly reads four different unit statuses can cross the
threshold on request five. A recent successful search leaves those reads
on the usual response-side scoring path. Searches grant no authority and
do not bypass scope, task, campaign or response limits.

- `routes` takes 1–32 canonical paths or templates from the scorer's
  `normalize_route_template`. Matching ignores ASCII case and query strings.
  Each selected path applies to all HTTP methods.
- Optional `defer_reads_after` takes 1–32 exact paths. A successful GET
  there in the same session's envelope window defers prospective GET
  scoring. Writes are still checked.
- Optional `direct_read_burst_count` (3–256) can shorten the machine-tempo
  sample when a new GET path exceeds its template's distinct read limit.
  The sample includes distinct steps across the session. The normal
  timing threshold, authorized agent exemptions, catalog grouping and
  correlated-signal caps still apply. Omit it to keep the usual sample.

Only verified callers with an enabled effective envelope qualify. A
crossing returns a `prospective` diversion with the contributing signal
names and score. Observe mode records the projected diversion in shadow.
A preview below threshold adds no points or visits. The normal response
path still scores successful calls and checks response-dependent evidence.

Start in observe mode. A projected request might have failed upstream,
and an ordinary review can resemble collection. Concurrent requests can
arrive before earlier responses enter history. This check uses the existing
bounded history and adds a scan on selected requests. The
[paired replay](../../behavior-bench/TUNING.md#prospective-scoring) measures
intervention timing. It does not measure added processing cost.

## Combining independent evidence across layers

Set `"independent_evidence": true` at the top level of a policy to group
built-in signals across layers. This also enables timing and fanout grouping
in every effective envelope. Omit the field to retain existing behavior.
The [example policy](../../behavior-bench/analysis/independent_evidence.json)
shows how to combine this option with a shared read budget.

Within a session's scoring window the strongest active contribution in
each category counts. Contributions from different categories add together.
A second observation in one category can extend its lifetime. An existing
denial, forced diversion or mandatory approval still applies even if the
score is below the usual diversion threshold of 60.

| Category | Contributions |
|---|---|
| Automation | Timing, bursts, dwell and a non-browser client using a console-only role |
| Collection | Resource, route and template fanout, catalog bursts, long-window budgets and enumeration review. Response, call and adaptive volume limits contribute 35 points. |
| Mutations | Abnormal write ratio, adaptive write deviations and task mutation limits, 35 points |
| Authorization | Scope, ownership, mass assignment, JWT restrictions and task identity or operation violations, 40 points |
| Workflow | Missing prerequisites or illegal transitions, 60 points. Catalog restrictions and task prerequisites contribute 35. |
| Coordination | Campaign or partitioned read denials, 30 points. Reaching the shared limit contributes up to 20. |
| Deception | Canary and breadcrumb hits, 100 points |

Payload, error and custom scores stay additive. Tracker capacity failures,
stale tickets and expired credentials add no new category points. The
categories are scoring choices. They do not prove statistical independence.

For example, a 40-point template sweep followed by a 35-point response
budget denial still counts as 40 collection points. A separate 40-point
ownership denial then takes the session to 80. Repeated scope violations
remain denied but cannot stack to 80 by themselves in this mode. This can
change later score-based approvals and sticky diversions.

When `coordinated_reads` reaches exactly its limit with the configured
participation and unique records, the caller receives 20 coordination
points, capped below the shunt threshold. The read proceeds unless the
combined score warrants diversion. A `coordinated_read_corroborated`
diversion applies to the caller before forwarding, without admitting the
read or treating the group as over budget. Exceeding the limit still
produces `coordinated_read_budget`. Verified role exemptions still apply.

Use `Engine::session_evidence(session, mode)` or the Rust facade's
`Detector::session_evidence(&check.session)` for the active category
scores and `total()`. Observation combines real and shadow evidence
without writing to enforcement. A sticky diversion can outlast its score.
Policy replacement retains previously recorded scores until they expire.
Start in observe mode and compare [paired results](../../behavior-bench/FIXTURES.md#independent-evidence-replay)
before changing enforcement.

## Grouping correlated behavior signals

A single burst can trigger several timing rules. To prevent that burst from
being counted multiple times, enable grouping in the applicable
`behavioral_envelope` or role envelope. Both settings below are optional.
An explicit role envelope uses its own settings.

```json
{
  "behavioral_envelope": {
    "enabled": true,
    "group_correlated_signals": true,
    "max_distinct_reads_per_template": 3
  }
}
```

With grouping on, the scorer takes the strongest active signal in each row
and adds the rows together.

| Group | Signals |
|---|---|
| Timing | `machine_tempo_burst`, `llm_cadence_chain`, `oversized_request_burst`, `write_without_dwell` |
| Fanout | `valid_cred_resource_fanout`, `valid_cred_route_fanout`, `read_template_fanout` |

For example, a 35-point burst followed by a 40-point cadence signal
contributes 40 points. A separate 40-point fanout then brings the total to
80, above the default diversion threshold of 60. If the strongest event
expires, the next strongest active event still counts. A diversion already
in force keeps its usual lifetime. The same calculation applies to observed
scores. All newly fired names remain visible, even with a zero increment.

Other evidence stays additive, including explicit long-window budgets,
write ratios, error patterns and calls to `record_signal`. Direct denials,
workflow rules and mandatory approvals retain their semantics. A lower
aggregate score can change score-based step-up decisions.

`max_distinct_reads_per_template` independently enables a 40-point fanout
signal. With the example setting, a fourth distinct successful GET path
under the same dynamic template (for example, `/orders/{id}`) triggers it.
The reads must fit inside both the behavioral window and the scorer's
route-sweep window (10 seconds by default). Repeated reads and query changes
on the same canonical path count once. The limit counts paths, so it does
not estimate the number of records in a list response. Zero disables it.

Start in observe mode. The [paired tuning comparison](../../behavior-bench/TUNING.md#correlated-scoring)
shows the effect on legitimate automation as well as hostile sessions.
