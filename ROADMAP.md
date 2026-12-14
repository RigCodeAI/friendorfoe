# Roadmap

## Can an ordinary workload trigger a false alarm?

We need recordings from real users and automated jobs on a second API.
The [existing studies](behavior-bench/EVIDENCE.md) use one dispatch service
and scripted humans. The [local study runner](behavior-bench/validation/STUDY.md)
compares two frozen policies on the current engine. [Pilot recruitment](https://github.com/RigCodeAI/friendorfoe/issues/35) is open.
Include [damage and lost work](behavior-bench/DAMAGE.md), detection time,
errors by caller type and the assumed frequency of abuse. Keep all tuning
data separate, including cases that informed `candidate_strict_v3.json`.

For compromised agents, compare ordinary tool use with independently assigned
misuse attempts. Record when an agent declined an instruction before making a
request. Compare task grants, separate approval and refusal on routes where
the caller cannot answer a human prompt.

## What remains before 1.0?

- [Shared authorization](integrations/shared/README.md) includes a single-host
  SQLite implementation. Test multi-host backends under partitions, failover
  and recovery before promising global limits across machines.
- [Load measurements](behavior-bench/REPLAY.md#calibrate-overlapping-limits-under-load)
  show variable scorer lock contention. Repeat on target hardware with
  representative traffic and test calibration on untouched data.
- Exercise the [HTTP adapters and tool gateway](docs/adapters.md) in real
  applications. Check buffering costs, cancellation and version conflicts.
- Use the [compatibility contract](docs/compatibility.md) to review changes
  with adopters. Publish independent results before selecting defaults.

## Where help is most useful

Each of these can be contributed without touching the detection core. See
[CONTRIBUTING.md](CONTRIBUTING.md).

- **Traces.** Recorded sessions, from people or from agents, in the format
  described in [the trace format](behavior-bench/REPLAY.md#trace-format).
- **Hostile tasks** for the reference API, sent privately so they can be used
  as a held-out set.
- **Bypasses.** A way past a policy, reported as [SECURITY.md](SECURITY.md)
  describes.
- **Example policies** for common frameworks and API shapes.
