<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <img src="assets/logo-light.png" alt="FriendOrFoe: security traffic analysis" width="420">
  </picture>
</p>

# FriendOrFoe

FriendOrFoe checks what people and automated clients do with their API
access. It can catch an out-of-scope read, enforce a job limit across workers,
or flag several accounts collecting records together. The checks run inside
your service, before the handler runs and before you send the response.

## Quick start

Two workers have valid credentials to update customers. Their assignment
allows **three writes between them**. Here’s what happens on the fourth.

From a checkout with Python 3.9+ and a virtual environment, run
[the example](examples/shared_budget.py). It uses a temporary signing key,
a local policy and an in-memory list in place of a database.

```sh
python -m pip install friendorfoe-detect==0.6.0
python examples/shared_budget.py
```

```text
alice /customers/1 updated
bob /customers/2 updated
alice /customers/3 updated
bob /customers/4 task_mutations_exceeded
Customers updated: [1, 2, 3]
```

Alice and Bob present separate signed tokens. Both draw from the same
[parent task](docs/policy/tasks.md).
The detector refuses Bob’s second request before the handler runs.

Each admitted write costs one unit, even if it updates a batch of records.
Keep the whole task on one detector. A restart clears its counters.

## Connect your application

| Host | Get started | Runnable application |
|---|---|---|
| Python 3.9+ | `python -m pip install friendorfoe-detect` · [Python example](bindings/python/README.md#try-it) | [FastAPI](integrations/fastapi/README.md) |
| Node.js 18+ | `npm install @rigcodeai/friendorfoe` · [Node example](bindings/node/README.md#try-it) | [Express](integrations/express/README.md) |
| Rust 1.88+ | [Rust facade](docs/integration.md#rust) with built-in cryptography | [Axum](integrations/axum/README.md) |
| Existing HTTP service | [Envoy sidecar](integrations/envoy/README.md#try-it) with Docker | [Connect your application](integrations/envoy/README.md#in-front-of-your-own-application) |

The demo enforces its limit. **Choose observe mode explicitly for a live
pilot.** The bindings and Rust facade enforce by default. Start with one
route and check both an allowed request and one outside the caller's scope.

1. Authenticate the caller in your application. Strip untrusted identity
   headers and pass verified values to one long-lived detector.
2. Check the request before calling your handler. Honor refusals and
   approval challenges. Release the check on failure or cancellation.
3. Check the complete response before sending bytes. Apply any replacement
   body and update its headers. Withholding a response cannot undo a write.

For new source integrations see [ASGI, Express and agent tools](docs/adapters.md)
and [durable Rust authorization](integrations/shared/README.md).
See the [handler lifecycle](docs/integration.md), [policy guides](POLICY.md)
and [upgrade notes](POLICY.md#upgrading-from-050). The Rust core uses only
the standard library, forbids unsafe code and performs no I/O. The facade
and bindings supply cryptography.

## What it detects

| Question | What the application supplies |
|---|---|
| Is this caller allowed to touch this record? | [Verified identity and resource scope](docs/policy/access.md#checking-resource-scope-before-forwarding) |
| Is an agent still doing its assigned job? | [Operations, resource IDs and delegated limits](docs/policy/tasks.md) |
| Are several identities collecting the same data? | [Related routes, scopes and expected workloads](docs/policy/coordination.md#detecting-coordinated-reads) |
| How much data has this caller received? | [Response bodies and collection limits](docs/policy/budgets.md#measuring-data-consumption) |

The [layer reference](docs/integration.md#what-it-detects) also covers
payload checks, workflow rules, approvals and decoys. Check the
[changelog](CHANGELOG.md) for features only available from source.

## What is and is not validated

In a historical test on one dispatch API, the strict policy flagged
**21 of 48** stolen-login attempts by a model unseen in tuning.
Ten reached an approval first and 17 reached neither. In a separate
replay, that policy flagged **34 of 174** legitimate sessions when
automation using human credentials was included.

These results describe one policy. The human sessions were scripted.
We still need independent recordings from other applications. If two
callers make identical permitted requests, the detector needs additional
context to distinguish their intent.

- [Reproduce the results and see the limitations](behavior-bench/EVIDENCE.md)
- [Measure completed writes, disclosures and refused work](behavior-bench/DAMAGE.md)
- [Run the benchmark on your own traces](behavior-bench/README.md)

## Help validate FriendOrFoe

Can you run a local comparison on a different API? We’re looking for real
users, automated jobs and independently labeled tasks. Your recordings
stay with you. [Join a pilot](https://github.com/RigCodeAI/friendorfoe/issues/35)
or [review the local protocol](behavior-bench/validation/STUDY.md).

## Development

See [compatibility and limits](docs/compatibility.md), the [Rust setup](docs/integration.md#rust), [workspace and fuzzing guide](docs/development.md),
[contributing guide](CONTRIBUTING.md) and [roadmap](ROADMAP.md).

## Who builds this

[Rig](https://rig.ai) (Cortex Coding, Corp.) maintains FriendOrFoe.
Your application acts on the library’s findings. [Rig Shield](RIG_SHIELD.md)
is a paid proxy that can divert sessions to a decoy environment.

## Licence

Copyright 2026 Cortex Coding, Corp. Licensed under
[PolyForm Shield 1.0.0](LICENSE.md). You may use, modify and redistribute
`friendorfoe` for any purpose, including inside a company to defend its own
systems, except to provide a product that competes with it or with a product
the licensor offers using it. This is a source-available licence, not an
OSI-approved open-source one.

To embed `friendorfoe` in a product you sell, ask about a commercial licence.

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).
