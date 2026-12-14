<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <img src="assets/logo-light.png" alt="FriendOrFoe: security traffic analysis" width="420">
  </picture>
</p>

# friendorfoe

FriendOrFoe checks HTTP requests and responses in your process. It can flag
a caller who reads outside their assigned scope, alert on coordinated data
collection or ask for approval before a write. Your application decides
what reaches the upstream service and what goes back to the caller.

The Rust core uses only the standard library, forbids unsafe code and does
no network or file I/O. The Rust facade and bindings include cryptography.
The project is [source-available under PolyForm Shield](#licence).

## Quick start

| Host | Get started | Runnable application |
|---|---|---|
| Python 3.9+ | `python -m pip install friendorfoe-detect` · [Python example](bindings/python/README.md#try-it) | [FastAPI](integrations/fastapi/README.md) |
| Node.js 18+ | `npm install @rigcodeai/friendorfoe` · [Node example](bindings/node/README.md#try-it) | [Express](integrations/express/README.md) |
| Rust 1.88+ | [Rust facade](#rust) with built-in cryptography | [Axum](integrations/axum/README.md) |
| Existing HTTP service | [Envoy sidecar](integrations/envoy/README.md#try-it) with Docker | [Connect your application](integrations/envoy/README.md#in-front-of-your-own-application) |

**Start in observe mode.** The bindings and Rust facade enforce by default.
Version 0.6.0 removes the implicit three-row limit, isolates requests
without session inputs and validates policy fields. Read the [migration notes](POLICY.md#upgrading-from-050)
before switching versions. The API and policy format can change between
minor releases while the project is at 0.x.

### Rust

From a checkout, try two local requests with no service, API key or model.
Cargo may fetch dependencies on the first build.

```sh
cargo run --locked -p friendorfoe-facade --example observe
```

Expect `send 9 bytes`, then `request: canary_trip` and another `send 9 bytes`.
The [complete example](crates/friendorfoe-facade/examples/observe.rs) marks
a synthetic record as a canary. Both requests pass because the detector
is observing. Change `Mode::Observe` to `Mode::Enforce` to refuse the second.

To use the facade in a separate project, add this dependency under
`[dependencies]` in your Cargo.toml for the published release.

```toml
friendorfoe-facade = { git = "https://github.com/RigCodeAI/friendorfoe.git", tag = "v0.6.0" }
```

For the current checkout use a local path to `crates/friendorfoe-facade`
as in [Axum's Cargo.toml](integrations/axum/Cargo.toml). Use the
[lower-level Rust engine](crates/friendorfoe/src/engine.rs) for custom
layers, your own crypto provider, mirrored traffic or WebSocket frames.

### Putting it in a request handler

1. Create one detector at startup. Load a [trusted policy](POLICY.md#validate-and-deploy).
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

Use [the policy reference](POLICY.md) for scope rules, task grants,
response budgets, scoring and sharing evidence between replicas.
See [the benchmark](behavior-bench/README.md) for replay instructions.

## What it detects

| Layer | What it looks for |
|---|---|
| Invariants | SQL injection, OS command injection, path traversal and null bytes, sensitive-file requests, mass assignment, out-of-scope resource reads |
| Canaries | Planted markers coming back in a later request, from the same or a different session |
| Token capabilities | Signed-token scopes, resource lists and call budgets being exceeded |
| Workflow | Steps taken out of order, and route transitions a role never makes |
| Ownership | Access to a resource that another principal created |
| Coordination | Several verified principals dividing up a scoped resource collection within one time window |
| Behaviour | Machine-tempo bursts, LLM-style think-then-act cadence, id enumeration, error-oracle probing, route sweeps |
| Protocols | Injection inside gRPC messages and WebSocket frames, compressed or not |
| Catalog workflows | Correlate expected catalog bursts and detect restricted roles leaving a review |
| [Action authorization](POLICY.md#authorizing-a-single-write) | Single-use writes bound to the authenticated caller, exact change, resource version and optional independent approval |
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
your ingress and use [task grants](POLICY.md#limiting-an-agent-to-its-assigned-task)
for known assignments. The [agent policy guide](POLICY.md#caller-identity)
explains which checks apply.

## What is and is not validated

**Payload checks: measured on public data.** Scored against
[HttpParamsDataset](https://github.com/Morzeux/HttpParamsDataset) (MIT,
31,067 labelled parameter values), each sent through the whole engine as a
query parameter:

| Class | Samples | Flagged |
|---|---|---|
| Benign | 19,304 | 0 (0.00% false positives) |
| SQL injection | 10,852 | 98.4% |
| Path traversal | 290 | 80.0% |
| Command injection | 89 | 65.2% |
| Cross-site scripting | 532 | 6.8% |

The 36 cross-site scripting samples flagged triggered SQL or command
injection rules. This test does not establish dedicated XSS coverage.

The benign values are short form fields, not free text,
so they say little about prose-heavy inputs. The attacks are tool-generated,
and the rules were tuned with this dataset in view, so the recall figures are
in-sample. Reproduce them with:

```bash
scripts/fetch-eval-data.sh
cargo run --release -p friendorfoe-bench --bin eval_params -- eval-data/httpparams/payload_full.csv
```

**Misuse of a valid login by an AI agent.** The historical
[stolen-login benchmark](behavior-bench/FREEZE.md) used one small reference
API, real dispatcher credentials for that API and a frozen strict policy.
The table counts each session by its first intervention.

| Held-out stolen-login tasks | Attempts | Flag first | Approval first | Neither |
|---|---:|---:|---:|---:|
| Model never used in tuning | 48 | 21 | 10 | 17 |
| Model also used in tuning, on new tasks | 50 | 23 | 10 | 17 |

The [original report](behavior-bench/results/hostile-heldout-strict-v2.txt)
counted flags at any point. Two sessions in the first row and three in
the second were flagged after an approval prompt. That gives 23 flagged
and 8 held only in the first row, 26 flagged and 7 held only in the second.
Whether an approval stops an attacker depends on who can give it. A flag
may arrive after the application has acted. These traces lack the labels
needed to [measure damage](behavior-bench/README.md#damage-before-detection).

On scripted honest dispatchers and honest declared agents the same policy
wrongly flagged 1 of 111 sessions. Including legitimate automation using
human credentials raises that to **34 of 174 sessions (19.5%)** in the
[scripted and tuning replay](behavior-bench/README.md#strict-policy-comparison).
This assumes humans pass approval prompts.

Read these with care too:

- About half of what got through was reads and searches the stolen login is
  allowed to make. Identical requests can carry different intent. Distinguishing
  them requires additional context, such as a trusted task assignment.
- The human sessions are scripted, so the
  false-alarm figure says little about real users. The policy also asks a
  dispatcher to approve each confirm and export, a cost measured only on
  those scripts.
- It is one small API, one unseen model and 48 attempts.
- Prompt injection of an authorised agent is not rated. Only 7 held-out
  sessions followed the planted instruction, and 3 were flagged.
- A later policy closes two gaps the held-out run exposed. It has no held-out
  figure yet, so none is quoted.

[Reproduce the historical counts](behavior-bench/README.md#reproduce-the-stolen-login-results)
using the tagged v0.4.1 evaluator. These results do not validate the
new features in 0.5.0. See the [paired tuning diagnostics](behavior-bench/validation/RESULTS.md)
for separate comparisons.

**Telling an undeclared agent from a person by behaviour alone: not
supported.** On an earlier held-out set of honest tasks, the reference policy
flagged 0 of 30 sessions from agents that did not declare themselves. An agent
doing ordinary work at an ordinary pace looks like a person. Rely on signed
identity for that, and on these signals for what a caller does.

## Performance

Measured with criterion on an Apple-silicon laptop; run `cargo bench -p friendorfoe-bench` for your hardware.

| Path | Time per request |
|---|---|
| GET through every stage | about 20 µs |
| POST with a JSON body through every stage | about 30 µs |
| Request blocked at the first check | about 5 µs |

Cost varies with the workload, session counts and contention. See the
[latency and memory benchmarks](behavior-bench/README.md#processing-latency-and-memory).

## Fuzzing

Eight `cargo-fuzz` targets cover the JSON, JWT and policy parsers, gRPC and
WebSocket decoding, the payload matchers, response rewriting, and the whole
engine driven by an arbitrary sequence of requests. The engine target also
checks that observe mode never blocks and that the engine is deterministic.

```bash
cargo install cargo-fuzz
fuzz/run.sh 60        # seconds per target; needs a nightly toolchain
```

## Workspace layout

| Path | Contents |
|---|---|
| `crates/friendorfoe` | The library |
| `crates/friendorfoe-facade` | A flat, owned-data API with cryptography built in |
| `crates/friendorfoe-bench` | Benchmarks and the dataset evaluator |
| `behavior-bench` | The behavioural benchmark: policies, recorded traces, pinned verdicts and the freeze record |
| `bindings/python` | The Python package, built on the facade |
| `bindings/node` | The Node.js package, built on the facade |
| `integrations/axum`, `integrations/fastapi`, `integrations/express` | Tested HTTP integrations |
| `integrations/envoy` | The Envoy external-processing sidecar, built on the facade |
| `fuzz` | Fuzz targets and seed inputs |
| `eval-data` | Third-party evaluation data, fetched on demand |

Minimum supported Rust version: 1.85 for the library; 1.88 for the facade, the
bindings, the Envoy sidecar and the benchmarks.

## Who builds this

friendorfoe is built and maintained by [Rig](https://rig.ai) (Cortex Coding,
Corp.). The library returns a recommendation to deny or divert and stops
there. Rig's product, Rig Shield, is a proxy built on it that acts on those
findings and gives a diverted session somewhere to go.
[What is in each, and what stays free](RIG_SHIELD.md).

What is planned next is in the [roadmap](ROADMAP.md).

## Licence

Copyright 2026 Cortex Coding, Corp. Licensed under
[PolyForm Shield 1.0.0](LICENSE.md). You may use, modify and redistribute
`friendorfoe` for any purpose, including inside a company to defend its own
systems, except to provide a product that competes with it or with a product
the licensor offers using it. This is a source-available licence, not an
OSI-approved open-source one.

To embed `friendorfoe` in a product you sell, ask about a commercial licence.

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).
