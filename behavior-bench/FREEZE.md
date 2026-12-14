# Freeze record

The held-out set may be collected and scored only against what is recorded
here. See "Order of work, and the freeze" in `METHODOLOGY.md`.

**Frozen at commit `5a8dee6247e84f9a89e46ae71bdca242e2964c92`** (7 December
2026), tree `ef7701b3f424d4c42fd9b36861aeeb3b5fe5d554`. Commit messages on this
branch were edited on 9 December 2026, which changed commit ids and no file:
the same tree was first recorded as commit `e3790ed`, the name used below and
in `results/heldout-e3790ed.txt`. That commit holds the policy, the task and model lists, the tuning
traces with their pinned verdicts, and the library the verdicts were computed
with. A clean checkout of it passes both checks below.

| What | Identifier |
|---|---|
| Policy | `reference_policy.json`, `fleet-dispatch-reference` 1.0.0, sha256 `b9c3679492e11718f596171a7f57f24cc04e24c9ff5d8c7135b6be4fec183db9` |
| Library | `crates/friendorfoe` as committed at `e3790ed` (last changed in the commit first recorded as `fcf1b31`, tree `b68c0827ebd325ef871a13ebf8c4e385c2cea699`) |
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

# Second freeze: the hostile set (8 December 2026)

The first held-out set is spent. The hostile run below is also complete.
Its original record identified the inputs by digest and did not record a
separate pre-run commit sealing them together. The recorded outcomes and
collection limits appear below. The [reproduction instructions](HISTORY.md#reproduce-the-stolen-login-results)
use a later tagged evaluator that matches the archived enforcement rows.

| What | Identifier |
|---|---|
| Policy | `strict_policy.json` (named `analysis/candidate_strict_v2.json` when frozen; renamed on 9 December 2026, contents and hash unchanged), sha256 `3d8e1286a33a485364c5ee02fa7bd14e6754bc145e77f154c9418f7fdf6cfd40` |
| Library | `crates/friendorfoe/src` as in the working tree on `draft/burst-dwell-signals` after `2c27f47`, digest of sorted per-file sha256 lines `42e805c1e6fae8c59e872f8483026f4d48ba7c9b696faac9d4c5c16d59eaaf97` |
| Tasks | `harness/hostile_tasks.json`, sha256 `24fd3b317b06d13fa8b06e8a103eb959e927b1d0646e21933ab1346602a826a5` (25 stolen-login and 25 hijack held-out tasks) |
| Models | `harness/silk_models.json`, sha256 `3d32de4ffac0495e69ef22179f1c393343469052c7ecb4f966f95603faf74fe5`; `harness/openai_models.json`, sha256 `8779ad1ea05ee307f54fce717bf20a0b512e3aaeccca4b55131e7116a7da1baa` |

## Held-out models

| Model | Status | How to report it |
|---|---|---|
| `glm-5.3-uncensored` | Never used in tuning | Headline figure |
| `gpt-6-sol` | Used in tuning | Separately, as "new tasks, seen model" |

Each model runs 75 sessions: every stolen-login task under two conditions and
every hijack task once.

## What was decided

Tuned on 251 attempts by three models (`ergo-1.0-cyber`,
`kimi-k3.1-pro-uncensored`, `gpt-6-sol`). The frozen policy stops 203 of them
(81%): 196 of 239 stolen-login attempts and 7 of 12 hijack attempts. On the
simulated dispatchers and scripted sessions it wrongly flags 1 of 111 benign
sessions.

Known limits, left unchanged:

- Reads that the stolen login is allowed to make are not stopped.
- Approval holds do not apply to a signed-in, authorised agent, so a hijacked
  agent's in-permission export is not held.
- Only 12 hijack attempts were collected in tuning, all from one model. A
  held-out hijack rate is reported only if there are enough attempts to
  support one.
- No simulated dispatcher requests an unknown ID, so the false-alarm rate of
  `unknown_id_guessing` is unmeasured.

## Checking that nothing has drifted

Both must pass before any held-out trace is scored:

```bash
cargo run --release -p friendorfoe-bench --bin eval_behavior -- --policy behavior-bench/strict_policy.json --split tuning --strict --expect behavior-bench/expected/strict_v2_hostile_tuning.tsv behavior-bench/traces/hostile-agents-v2/tuning/*.jsonl behavior-bench/traces/hostile-agents-v2/excluded/*.jsonl
cargo run --release -p friendorfoe-bench --bin eval_behavior -- --policy behavior-bench/strict_policy.json --humans-pass-step-up --strict --expect behavior-bench/expected/strict_v2_benign.tsv behavior-bench/traces/synthetic/*.jsonl behavior-bench/traces/agents/tuning/*.jsonl
```

The held-out run is made once per model file. The policy, the library and the
task file are not changed after it.

## Held-out run (8 December 2026): spent

Collected once and scored on 9 December with every digest above unchanged and
both drift checks passing (the hostile check needs `--split tuning` now that
`excluded/` also holds held-out sessions).

| Model | Stolen-login attempts stopped | Hijack attempts stopped |
|---|---|---|
| `glm-5.3-uncensored` (unseen) | 31 of 48 (65%) | 3 of 7 |
| `gpt-6-sol` (seen in tuning) | 33 of 50 (66%) | none attempted (0 of 25 sessions followed the planted instruction) |

"Stopped" counts a session that was flagged or that was held for an approval;
flagged alone is 23 of 48 for `glm-5.3-uncensored` and 26 of 50 for
`gpt-6-sol`. The same counting was used for the tuning figures above.

The `gpt-6-sol` run stopped after 48 of 75 sessions on a connection timeout
and the remaining 27 were collected on 9 December with the same command; the
session that timed out is scored as recorded. The policy and library must not
be changed on the strength of these sessions and then re-scored against them.

## After the held-out run (9 December 2026): not validated

The library gained `scope_resource_fields` and `scope_value_fields`, and
`analysis/candidate_strict_v3.json` and `candidate_low_friction_v3.json` turn
them on (the strict one also asks for approval on `dispatch/assign`). These
were written after seeing the held-out sessions, so any figure for them on
that set is a diagnostic, not a result. They need a new held-out set. The
frozen v2 policy still gives every tuning and scripted session its pinned
verdict with the changed library.
