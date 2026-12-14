# Contributing

## Before you open a pull request

```bash
cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
```

CI runs the same commands, plus the public-data evaluation and a short fuzz
run of every target.

## Finding the right module

Start in [the engine](crates/friendorfoe/src/engine.rs) for public request
types and shared state. Follow one exchange through
[screening](crates/friendorfoe/src/engine/screening.rs),
[guards](crates/friendorfoe/src/engine/guard.rs) and
[response evaluation](crates/friendorfoe/src/engine/response.rs).
The [facade](crates/friendorfoe-facade/src/lib.rs) adapts those calls for
hosts and language bindings.

- For policy changes, update the [schema](crates/friendorfoe/src/policy/schema.rs),
  [parser](crates/friendorfoe/src/policy/parse.rs),
  [serialization](crates/friendorfoe/src/policy/serialize.rs) and
  [validator summary](crates/friendorfoe-facade/src/bin/check_policy.rs).
  Test default omission and round trips with a signed policy.
- For session changes, check [identity binding](crates/friendorfoe/src/shunt/session.rs)
  and [window statistics](crates/friendorfoe/src/shunt/window.rs).
  [Signal scoring](crates/friendorfoe/src/shunt/evidence.rs) groups related findings.
  [Approvals](crates/friendorfoe/src/shunt/step_up.rs) track challenges and recent presence.
  [Identity headers](crates/friendorfoe/src/policy/identity.rs) select caller inputs.
  Test both observation and enforcement.
- For adapters, run the integration's README commands. Keep the examples
  executable and verify what gets delivered as well as what gets flagged.

## Ground rules

- **No dependencies in the library.** `crates/friendorfoe` uses the standard
  library only. The facade, bindings, benchmarks and fuzz targets may depend
  on what they need.
- **No unsafe code.** The workspace forbids it. Language bindings, whose
  frameworks generate it, live outside the workspace under `bindings/`. So do
  integrations such as the Envoy sidecar under `integrations/`, which bring
  an async runtime and a network stack the library must never need.
- **Bindings and integrations convert, they do not detect.** Detection
  behaviour belongs in the library; the facade, bindings and integrations
  only reshape data.
- **No I/O in the library.** No sockets, files, environment variables, clocks
  or logging. Time comes in through the `Clock` trait and cryptography through
  `CryptoProvider`.
- **Errors are typed.** Public functions return the enums in `error.rs`, not
  strings, and never panic on untrusted input.
- **Per-session state is bounded.** Anything that grows with traffic needs a
  cap and a test that proves it.

## Changing detection behaviour

A change to what is flagged needs evidence in both directions:

1. a test with the inputs that should now be caught;
2. a test with ordinary inputs that must stay clean;
3. the evaluator's before-and-after output in the pull request description:

```bash
scripts/fetch-eval-data.sh
cargo run --release -p friendorfoe-bench --bin eval_params -- eval-data/httpparams/payload_full.csv
```

False positives on the benign set must stay at zero.

## Parsers and decoders

Anything that reads untrusted bytes needs a fuzz target under `fuzz/`. If a
fuzzer finds a crash, add the input to `fuzz/seeds/<target>/` and a unit test
beside the fix.

## Releasing

Versions are chosen by a maintainer, never bumped automatically. Before 1.0 a
minor release (`0.2.0`) may break the Rust API, the policy format, finding
labels or what gets flagged; a patch release (`0.1.1`) may not.

1. Set `version` in five places: `[workspace.package]` in `Cargo.toml`,
   `[package]` in `bindings/python/Cargo.toml`, `bindings/node/Cargo.toml` and
   `integrations/envoy/Cargo.toml`, and `bindings/node/package.json`. Then run
   `cargo check` in the root, in both binding directories and in
   `integrations/envoy`, `integrations/axum` and `integrations/shared`. Refresh the core version
   in `fuzz/Cargo.lock`. Run `npm install --package-lock-only` in both
   `bindings/node` and `integrations/express`. Run `npm run build:debug` in
   `bindings/node` to refresh the native version checks in `index.js`.
2. In `CHANGELOG.md`, rename `## Unreleased` to `## [X.Y.Z] - YYYY-MM-DD` and
   add a fresh, empty `## Unreleased` above it.
3. Check everything agrees: `scripts/release-notes.sh vX.Y.Z` prints the notes.
4. Commit, wait for CI on `main`, then tag that commit and push the tag:
   `git tag vX.Y.Z && git push origin vX.Y.Z`.

The tag starts the release workflow. It reruns CI against the tag, builds the
Python and Node.js packages for Linux, macOS and Windows, uploads them to PyPI
and npm, and then publishes a GitHub release with that changelog section as
its notes and the wheels attached. Neither registry accepts the same version
twice, so a release that fails after an upload is fixed by releasing the next
patch version.

The npm upload runs only when the repository variable `NPM_PUBLISH` is `true`.
It stores no token: each npm package (`@rigcodeai/friendorfoe` and one per
platform, such as `@rigcodeai/friendorfoe-linux-x64-gnu`) must list this
repository, `release.yml` and the `npm` environment as a trusted publisher.
npm only allows that for packages that already exist, so a package's first
version is published by hand with `scripts/npm-first-publish.sh`. While
`NPM_PUBLISH` is off, the same script publishes a release's Node.js packages
by hand from the addons its release run built. A new trusted
publisher expires unless it is used within two days, so add them shortly
before the release that will use them.

To check packaging without releasing, run the Wheels or Node addons workflow
by hand from the Actions tab.
