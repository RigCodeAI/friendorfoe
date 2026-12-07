<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <img src="assets/logo-light.png" alt="FriendOrFoe: security traffic analysis" width="420">
  </picture>
</p>

# friendorfoe

Tell good actors from bad ones, whether human or agent.

`friendorfoe` is a detection library for HTTP, gRPC and WebSocket traffic. You
hand it a request, and later the response, and it returns findings: what it
saw, which layer saw it, and whether it recommends denying or diverting the
caller. It performs no I/O. It never opens a socket, reads the environment or
touches the filesystem, so it embeds in a proxy, a gateway, a sidecar or a
service's own middleware, and what a finding means on the wire is your
decision.

- **Zero dependencies.** The library crate uses the Rust standard library only.
- **No unsafe code.** `unsafe_code = "forbid"` across the workspace.
- **Bring your own crypto.** HMAC and Ed25519 go through a `CryptoProvider`
  trait you implement over an audited crate or an HSM.
- **Source-available.** Free to use for defending your own systems under
  [PolyForm Shield](#licence).
- **Observe before you enforce.** `Mode::Observe` records what would have been
  blocked without blocking anything.

> **Status: pre-release.** The API and the policy wire format will change
> before 0.1 is tagged. See [What is and is not validated](#what-is-and-is-not-validated).

## Quick start

```rust
use std::sync::Arc;
use friendorfoe::engine::{Engine, Mode, RequestView};

let engine = Engine::new(policy, Arc::new(my_crypto));

let req = RequestView { method, path, query_params, headers, body, client_ip };

// 1. Resolve who is calling and bind the session.
let mut ctx = engine.begin(&req, jwt_secret, Mode::Enforce);

// 2. Checks that need only the request.
if let Some(finding) = engine.screen(&ctx, &req).blocking {
    return refuse(finding);
}

// 3. Stateful guards: ownership, protocol inspection, serialization.
let guarding = engine.guard(&mut ctx, &req);
if let Some(finding) = guarding.blocking {
    return refuse(finding);
}

// 4. Forward the request yourself, then hand back the response.
let evaluation = engine.evaluate_response(&ctx, &req, status, &upstream_body);
```

A complete, runnable version is in
[`examples/screen_requests.rs`](crates/friendorfoe/examples/screen_requests.rs):

```bash
cargo run -p friendorfoe --example screen_requests --features test-util
```

## What it detects

| Layer | What it looks for |
|---|---|
| Invariants | SQL injection, OS command injection, path traversal and null bytes, sensitive-file requests, mass assignment, out-of-scope resource reads |
| Canaries | Planted markers coming back in a later request, from the same or a different session |
| Token capabilities | Signed-token scopes, resource lists and call budgets being exceeded |
| Workflow | Steps taken out of order, and route transitions a role never makes |
| Ownership | Access to a resource that another principal created |
| Behaviour | Machine-tempo bursts, LLM-style think-then-act cadence, id enumeration, error-oracle probing, route sweeps |
| Protocols | Injection inside gRPC messages and WebSocket frames, compressed or not |
| Egress | Sensitive values leaving in a response to a caller who should not see them |

Each layer can be run on its own with `Engine::screen_layers`, and you can add
your own by implementing `CustomLayer`.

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

## Identity

Which headers carry a caller's verified certificate identity is declared by
the policy (`identity_headers`), defaulting to `X-Client-Cert` and
`X-Principal-Cert`. Only list headers your ingress sets and strips itself.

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

Read these with care. The benign values are short form fields, not free text,
so they say little about prose-heavy inputs. The attacks are tool-generated,
and the rules were tuned with this dataset in view, so the recall figures are
in-sample. Reproduce them with:

```bash
scripts/fetch-eval-data.sh
cargo run --release -p friendorfoe-bench --bin eval_params -- eval-data/httpparams/payload_full.csv
```

**Agent-versus-human classification: not yet validated on public data.** No
public dataset has what this needs: real API traffic with session identity,
sub-second timing and verified labels for current LLM agents. Until one
exists or we publish our own, treat the behavioural layers as signals to
observe, not verdicts to enforce.

## Performance

Measured with criterion on an Apple-silicon laptop; run `cargo bench -p friendorfoe-bench` for your hardware.

| Path | Time per request |
|---|---|
| GET through every stage | about 20 µs |
| POST with a JSON body through every stage | about 30 µs |
| Request blocked at the first check | about 5 µs |

Per-request cost does not grow with the number of sessions being tracked, and
per-session state is capped.

## Fuzzing

Eight `cargo-fuzz` targets cover the JSON, JWT and policy parsers, gRPC and
WebSocket decoding, the payload matchers, response rewriting, and the whole
engine driven by an arbitrary sequence of requests. The engine target also
checks that observe mode never blocks and that the engine is deterministic.

```bash
cargo install cargo-fuzz
fuzz/run.sh 60        # seconds per target; needs a nightly toolchain
```

## Other languages

The engine borrows its inputs and asks the host for cryptography, which suits
Rust and little else. `friendorfoe-facade` wraps it for everyone else: owned
data, two calls (`check_request`, then `check_response`), and HMAC and Ed25519
supplied from the RustCrypto and dalek crates. It trades away custom layers,
WebSocket frames, mirrored traffic and a replaceable clock; hosts that need
those use the engine directly.

Language bindings are thin layers over the facade. Python is the first:

```python
from friendorfoe import Detector

detector = Detector(policy_json, policy_hmac_secret=secret)
check = detector.check_request("GET", path, query=raw_query, headers=headers)
if check.allowed:
    response = check.check_response(upstream_status, upstream_body)
```

See [`bindings/python`](bindings/python/README.md). It is built from source
with maturin for now; nothing is published to PyPI.

## Workspace layout

| Path | Contents |
|---|---|
| `crates/friendorfoe` | The library |
| `crates/friendorfoe-facade` | A flat, owned-data API with cryptography built in |
| `crates/friendorfoe-bench` | Benchmarks and the dataset evaluator |
| `bindings/python` | The Python package, built on the facade |
| `fuzz` | Fuzz targets and seed inputs |
| `eval-data` | Third-party evaluation data, fetched on demand |

Minimum supported Rust version: 1.85 for the library; 1.88 for the facade, the
Python binding and the benchmarks.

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
