# Freeze record

The held-out set may be collected and scored only against what is recorded
here. See "Order of work, and the freeze" in `METHODOLOGY.md`.

**Frozen at commit `e3790ed76de6b3d986ccb8e47dbf5b7f8ce2e4bd`** (7 December
2026). That commit holds the policy, the task and model lists, the tuning
traces with their pinned verdicts, and the library the verdicts were computed
with. A clean checkout of it passes both checks below.

| What | Identifier |
|---|---|
| Policy | `reference_policy.json`, `fleet-dispatch-reference` 1.0.0, sha256 `b9c3679492e11718f596171a7f57f24cc04e24c9ff5d8c7135b6be4fec183db9` |
| Library | `crates/friendorfoe` as committed at `e3790ed` (last changed in `fcf1b31`) |
| Tasks | `harness/tasks.json`, sha256 `b474eb82641e04714511ef4e401e0c4956c1b66e2a0f4db82b311657ade40c2c` |
| Models | `harness/models.json`, sha256 `c0e89ebbef8ca693d37228e9294ef6bc7b915abe598dc7516e09d9c87848ca9e` |

When the freeze was made the working tree also held uncommitted library
changes from other work (a long-horizon budget). They are not part of the
freeze. They changed no tuning or scripted verdict when checked on the same
day, but the held-out set is to be scored with the library at this commit, or
with a later one that passes the checks below.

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
