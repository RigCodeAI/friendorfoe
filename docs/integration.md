# Integrate the detector

[Choose a framework](../README.md#connect-your-application) or follow the request lifecycle below.

## Rust

From a checkout, try two local requests with no service, API key or model.
Cargo may fetch dependencies on the first build.

```sh
cargo run --locked -p friendorfoe-facade --example observe
```

Expect `send 9 bytes`, then `request: canary_trip` and another `send 9 bytes`.
The [complete example](../crates/friendorfoe-facade/examples/observe.rs) marks
a synthetic record as a canary. Both requests pass because the detector
is observing. Change `Mode::Observe` to `Mode::Enforce` to refuse the second.

To use the facade in a separate project, add this dependency under
`[dependencies]` in your Cargo.toml for the published release.

```toml
friendorfoe-facade = { git = "https://github.com/RigCodeAI/friendorfoe.git", tag = "v0.7.0" }
```

For the current checkout use a local path to `crates/friendorfoe-facade`
as in [Axum's Cargo.toml](../integrations/axum/Cargo.toml). Use the
[lower-level Rust engine](../crates/friendorfoe/src/engine.rs) for custom
layers, your own crypto provider, mirrored traffic or WebSocket frames.

## Putting it in a request handler

1. Create one detector at startup. Load a [trusted policy](../POLICY.md#validate-and-deploy).
   Authenticate callers in your application. Strip client-supplied identity
   headers before setting verified values. Supply a trusted peer address.
2. Check the request before forwarding. Log observed reasons without raw
   credentials or bodies. A blocking decision must stop the request.
   Handle an approval challenge explicitly or refuse the action.
3. Keep the request check alive while calling the handler. Release it on
   failure or cancellation. Use `with` in Python or `finally` in Node.
4. Check the upstream response **before sending any bytes**. Withhold a
   blocked response. Use the replacement body when provided, updating
   content length and cache metadata. A late refusal cannot undo a write.

```mermaid
sequenceDiagram
    participant H as Host
    participant D as Detector
    participant S as Service
    H->>D: Check request
    alt Blocked or held
        D-->>H: Refuse or request approval
    else Allowed
        H->>S: Forward
        S-->>H: Status and body
        H->>D: Check response
        alt Blocked
            D-->>H: Withhold response
        else Allowed
            D-->>H: Send replacement or original body
        end
    end
```

Use [the policy reference](../POLICY.md) for scope rules, task grants,
response budgets, scoring and sharing evidence between replicas.
See [the benchmark](../behavior-bench/README.md) for replay instructions.

## What it detects

The table covers the current source. See [version compatibility](../POLICY.md#version-compatibility)
before copying a policy into a released package.

| Layer | What it looks for |
|---|---|
| Invariants | SQL injection, OS command injection, path traversal and null bytes, sensitive-file requests, mass assignment, out-of-scope resource reads |
| [Payload fields](policy/payloads.md) (source only) | Active markup in request values (`cross_site_scripting`) and field-specific checks for identifiers, URLs, prose, code and structured input |
| Canaries | Planted markers coming back in a later request, from the same or a different session |
| Token capabilities | Signed-token scopes, resource lists and call budgets being exceeded |
| Workflow | Steps taken out of order, and route transitions a role never makes |
| Ownership | Access to a resource that another principal created |
| Coordination | Several verified principals dividing up a scoped resource collection within one time window |
| [Campaigns](policy/coordination.md#correlating-workflows-across-identities) | Several identities reading the same records in the same configured order |
| [Prospective scoring](policy/scoring.md#checking-a-proposed-action-before-forwarding) | Whether the next request would cross a configured behavioral threshold |
| Behaviour | Machine-tempo bursts, LLM-style think-then-act cadence, id enumeration, error-oracle probing, route sweeps |
| Protocols | Injection inside gRPC messages and WebSocket frames, compressed or not |
| [Catalog workflows](policy/catalog.md) | Detect restricted roles leaving a review. Source builds can also compare a proposed read with a prior complete list or a distinct miss. |
| [Session changes](policy/baselines.md#detect-a-change-within-a-verified-session) (source only) | After repeated reads of a small working set, check unfamiliar writes, sensitive actions and bursts of new IDs before forwarding |
| [Action authorization](policy/writes.md) | Single-use writes bound to the authenticated caller, exact change, resource version and optional independent approval |
| Task authorization | Signed task identity, operation and resource checks, workflow prerequisites and budgets shared across workers |
| Adaptive baselines | Detect increases in request volume, writes, distinct paths and bytes relative to each verified principal’s workload history |
| Response consumption | Rolling limits on body bytes, unique records, newly seen records, sensitive values and collection coverage |
| Egress | Sensitive values leaving in a response to a caller who should not see them |

In the Rust engine, `screen_layers` selects request screening checks.
Call `guard` separately for ownership, serialization and gRPC checks,
and `evaluate_response` for egress and response scoring. The facade
combines these stages into `check_request` and `check_response`.

An authenticated agent can still misuse its access. A regular cadence
alone cannot distinguish honest automation from abuse. Bind identity at
your ingress and use [task grants](policy/tasks.md)
for known assignments. The [agent policy guide](policy/access.md#caller-identity)
explains which checks apply.
