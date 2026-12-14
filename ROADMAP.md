# Roadmap

There are no dates here. friendorfoe is at 0.x and the order below can change.
Most of the list comes from what the benchmark does not yet show; see
[What is and is not validated](README.md#what-is-and-is-not-validated).

## Measurement

These are the gaps in the evidence, in the order we mean to close them.

1. **A held-out result for the later policy.** Two gaps the last held-out run
   exposed are closed in `behavior-bench/analysis/candidate_strict_v3.json`.
   It needs a new held-out task set, written by someone who has not seen the
   policy, before any figure for it can be quoted.
2. **Recorded human sessions.** The honest sessions in the benchmark are
   scripted. The false-alarm rate on real people is not known.
3. **A second application.** The held-out agent results cover one small reference API.
4. **Prompt injection of an authorised agent.** Too few held-out sessions
   followed the planted instruction to rate this.
5. **Independent session traces.** Run a frozen policy once on new, independently
   labelled sessions using the [validation protocol](behavior-bench/validation/README.md).

## Library

- Decide whether an authorised agent should be exempt from approval holds, as
  it is today, or be refused on approval routes.
- Validate long-window budgets on slow collection across real workloads.
- Stable names for findings and policy fields, then 1.0.

## Integrations

- Middleware for a Python web framework.
- Middleware for Node.
- A gateway plugin for agent tool traffic.

## Where help is most useful

Each of these can be contributed without touching the detection core. See
[CONTRIBUTING.md](CONTRIBUTING.md).

- **Traces.** Recorded sessions, from people or from agents, in the format
  described in [`behavior-bench/README.md`](behavior-bench/README.md).
- **Hostile tasks** for the reference API, sent privately so they can be used
  as a held-out set.
- **Bypasses.** A way past a policy, reported as [SECURITY.md](SECURITY.md)
  describes.
- **Example policies** for common frameworks and API shapes.
