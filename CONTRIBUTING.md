# Contributing

## Before you open a pull request

```bash
cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
```

CI runs the same commands, plus the public-data evaluation and a short fuzz
run of every target.

## Ground rules

- **No dependencies in the library.** `crates/friendorfoe` uses the standard
  library only. Benchmarks and fuzz targets may depend on what they need.
- **No unsafe code.** The workspace forbids it.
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
