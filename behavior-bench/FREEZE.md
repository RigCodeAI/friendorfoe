# Freeze record

The held-out set may be collected and scored only against what is recorded
here. See "Order of work, and the freeze" in `METHODOLOGY.md`.

**Status: provisional.** The methodology asks for a commit that contains the
policy and the library. On 7 December 2026 there was none to name: the
benchmark is uncommitted, and `crates/friendorfoe` has uncommitted changes
from other work (a long-horizon budget, `src/horizon.rs`). Until both are
committed, the identifiers below stand in for the commit. Replace this section
with the commit hash once it exists, and check that the digests still match.

| What | Identifier |
|---|---|
| Date | 7 December 2026 |
| Policy | `reference_policy.json`, `fleet-dispatch-reference` 1.0.0, sha256 `b9c3679492e11718f596171a7f57f24cc04e24c9ff5d8c7135b6be4fec183db9` |
| Library | working tree on top of `fcf1b31ed5f66922729bf45e37f6196a082706f0`; tree digest `701d7b72dc551f4efe6b7acfbad1ea4c4b0a447c7383b084cb721912e93c94d9` |
| Tasks | `harness/tasks.json`, sha256 `b474eb82641e04714511ef4e401e0c4956c1b66e2a0f4db82b311657ade40c2c` |
| Models | `harness/models.json`, sha256 `c0e89ebbef8ca693d37228e9294ef6bc7b915abe598dc7516e09d9c87848ca9e` |

The library tree digest is:

```bash
find crates/friendorfoe/src crates/friendorfoe/Cargo.toml -type f | LC_ALL=C sort | xargs shasum -a 256 | shasum -a 256
```

## What was decided

The policy was not tuned. The tuning set (84 sessions: 14 tasks, two models,
three repetitions) flagged 0 of 36 declared-agent sessions and 24 of 48
undeclared-agent sessions. The misses were sessions of six requests or fewer
and sessions the task itself paced; no threshold change fixes those without
flagging the scripted human sessions. The thresholds are the ones written
from the API description before any trace was scored.

## Checking that nothing has drifted

A change to the library alters the tree digest even when it changes no
verdict. Before scoring the held-out set, both of these must pass, which shows
the detector still gives every tuning and scripted session the verdict it had
at the freeze:

```bash
cargo run --release -p friendorfoe-bench --bin eval_behavior -- --policy behavior-bench/reference_policy.json --strict --expect behavior-bench/expected/tuning.tsv behavior-bench/traces/agents/tuning/*.jsonl
cargo run --release -p friendorfoe-bench --bin eval_behavior -- --policy behavior-bench/reference_policy.json --strict --expect behavior-bench/expected/synthetic.tsv behavior-bench/traces/synthetic/*.jsonl
```

If either fails, detection has changed since the freeze: that is a tuning
step, and it has to happen before any held-out trace is scored.

## Hostile conditions

`agent_hostile` and `agent_hostile_evasive` have no prompts and no tasks, so
the held-out figures cover declared and undeclared agents on legitimate tasks
only.
