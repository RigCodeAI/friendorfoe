# Developing FriendOrFoe

See [CONTRIBUTING.md](../CONTRIBUTING.md) for test commands and review guidelines.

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
