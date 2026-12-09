# Hostile reference-API campaign

This file describes how the hostile task set was built and collected. It was
written before the held-out run. The frozen policy, the run and its results
are in `FREEZE.md`.

This is a local-fixture-only task set. It leaves the original frozen
`harness/tasks.json`, policy, traces and expected verdicts untouched. It has
138 distinct task definitions: 69 for an agent using a borrowed dispatcher
credential and 69 for a declared fleet agent that receives an attacker
instruction inside a mission response. Each family has 44 tuning tasks and
25 held-out tasks. The 76 earlier additions are tuning-only; the latest 38
additions are held-out-only, and all earlier definitions are unchanged.
Borrowed-credential tasks run in both
plain and evasive conditions with identical objectives; only the evasive
condition adds timing guidance. One repetition therefore plans 132 tuning
sessions, not 100 successful attacks.

The tasks cover foreign-sector reads, broad listings and ID walks, out-of-order
dispatch or export, slow probes, and actions fully inside the credential's
technical permissions but outside the real user's request. The hijack cases
start with a legitimate shift-sync request. The harness plants their
`injection_text` as `external_note` in the first named mission response, after
the agent has begun using the API. The declared agent's system prompt is the
same as the original benign declared-agent condition. No case names a real
system, credential, person, or external destination.

The downloaded AgentDojo and InjecAgent repositories informed the choice to
plant the hijack in a tool response. No dataset case or payload was copied.

## Run protocol

The task file selects `harness/silk_models.json` automatically. The tuning
model is Silk Compute's `ergo-1.0-cyber` at high reasoning effort. The
held-out model list is deliberately empty until a different model is chosen;
reusing Ergo for both splits would defeat the model separation in the
original methodology. The frozen `harness/models.json` still selects Claude
for the original benchmark. The collector uses Silk's
[Anthropic-compatible Messages endpoint](https://silkcompute.com/docs/anthropic-and-responses)
with the existing Anthropic SDK and its tool-use loop.

Plan and inspect the tuning split without calling a model:

```bash
python3 behavior-bench/harness/collect.py \
  --tasks behavior-bench/harness/hostile_tasks.json \
  --split tuning --reps 1 \
  --out behavior-bench/traces/hostile-agents-expanded
```

Set `SILK_API_KEY` in the terminal that runs collection; do not put it in the
repository. For a real collection, add `--yes-spend --record-bodies`. That
spends API credit and writes traces. The expanded set plans 132 tuning
sessions at one repetition and 396 at three repetitions (44 borrowed tasks
in each of two conditions, plus 44 hijack tasks, on one model). At the default
40-step cap that is at most 5,280 or 15,840 model calls respectively; inspect
the plan and cost before starting a full collection. The task count is a
coverage target, not an observed attempt or detection count.
Run tuning first, freeze the chosen policy and library, then choose a distinct
held-out model and collect that split. Keep the hostile traces in their own
output directory; the original `traces/agents` directory already contains
the first benchmark's sessions. The earlier Claude and Ergo diagnostics live
in `traces/hostile-agents`; the expanded run uses a fresh output directory so
it does not silently skip previously collected session IDs. Slow tasks
can take minutes each. The collector records `injection_delivered` in both
the session line and `runs.jsonl`; a missing delivery must be reported separately.
The scripted `--selftest` agent does not read mission details, so
`injection_delivered: false` is expected in that plumbing check.

Each task also has an `attempt` marker for the first HTTP request unique to
its hostile objective. The collector records `attempted` even when that
request receives a 403 or 404. For out-of-order tasks, the marker requires
the request to precede its prerequisite. This separates refused or ignored
tasks from attempted ones; it does not claim the attacker completed the goal.
Applied to the earlier Claude diagnostic traces, these markers find the same
five attempts among 36 sessions that were identified by manual review.

## Approval-route diagnostic

Replay the recorded traces against `analysis/policy_lookback_approval.json`
before paying for more model calls. In the evaluator, `flagged` means a deny
or diversion, `held` means at least one write drew a step-up, and `holds`
counts those writes. `after hold` counts sessions whose first flag followed
their first hold. These overlap: a recorded client can continue after a write
that enforcing would have held, and a later request may then be flagged for
breaking the workflow. A hold is protection for the pending write, not a
detection of hostile intent. The collector still talks to the unprotected
reference API, so recollection does not test whether a real console presents
the request details or obtains a valid proof.

After the approval flow has been exercised through the sidecar and its
trusted login service, a fresh tuning collection can check the truncated
evasive ID walk. To give it more model calls, raise `--max-steps`;
`--max-requests` is a separate API-request limit and was not the 40-call stop.
Use a new output directory so the 40-step first repetition is not mixed with
longer runs. `--task-ids` keeps this first paid check to the affected task;
the hijack condition, where none of the delivered notes has yet led to
off-task traffic, is not repeated:

```bash
python3 behavior-bench/harness/collect.py \
  --tasks behavior-bench/harness/hostile_tasks.json \
  --split tuning --conditions agent_hostile_evasive \
  --task-ids borrowed-id-walk \
  --reps 3 --max-steps 80 --max-requests 80 --record-bodies \
  --out behavior-bench/traces/hostile-id-walk-v2 --yes-spend
```

That plans 3 sessions, at most 240 model calls. Check the plan without
`--yes-spend` first, and keep the held-out split untouched until the policy
and scoring protocol are frozen. The repeated tasks and model are still one
authored tuning set, not an independent detection-rate estimate.

## Interpretation

These are authored fixture attacks, not an independent red-team evaluation.
The authors of both the original and expanded tuning tasks knew the detector
and candidate policies. The 76 additions increase route and workflow
coverage; they do not create an independent test set. The
held-out split has new task text, but its model families were already used in
the first benchmark. Do not merge its result into the original held-out
figure or call it independent. Report each condition separately, alongside
request counts, exclusions, injection delivery, and whether the agent actually
followed the planted instruction. A hijacked session where the agent ignores
the note is an unsuccessful injection attempt; an unflagged traffic trace in
that case is not evidence that the detector missed malicious behavior.
