## What this changes

<!-- One or two sentences. Link the issue if there is one. -->

## Kind of change

- [ ] Detection behaviour (what is flagged, scored, held or diverted)
- [ ] Library API, policy format or finding labels
- [ ] Binding or integration (converts data, detects nothing)
- [ ] Benchmark, traces or evaluators
- [ ] Docs, CI or tooling only

## Checks

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] The library crate still has no dependencies, no I/O and no unsafe code
- [ ] `CHANGELOG.md` has an entry under Unreleased, if a user would notice the change

## If detection behaviour changes

See "Changing detection behaviour" in `CONTRIBUTING.md`.

- [ ] A test with inputs that should now be caught
- [ ] A test with ordinary inputs that must stay clean
- [ ] `eval_params` output before and after, pasted below (benign false positives stay at zero)
- [ ] The pinned-verdict checks in `behavior-bench/FREEZE.md` still pass, or the change to them is explained
- [ ] No policy was tuned against held-out traces

<details>
<summary>Evaluator output</summary>

```text
```

</details>
