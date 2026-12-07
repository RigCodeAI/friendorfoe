# friendorfoe for Python

Tell good actors from bad ones, whether human or agent. This package runs the
[friendorfoe](https://github.com/RigCodeAI/friendorfoe) detection engine inside
your Python process: you show it each request and the response that came back,
and it returns findings. It performs no I/O of its own.

```bash
pip install friendorfoe-detect
```

The PyPI package is named `friendorfoe-detect` (the plain name was too close
to an unrelated project); the module you import is `friendorfoe`. Wheels are
published for Linux, macOS and Windows on Python 3.9 and later. Elsewhere pip
builds from source, which needs a Rust toolchain (1.88 or newer).

## Use

```python
from friendorfoe import Detector

detector = Detector(policy_json, policy_hmac_secret=secret)

check = detector.check_request(
    "GET",
    "/api/v1/units/AMBER-1/position",
    query="verbose=1",                     # raw string, dict or pairs
    headers={"X-Client-Cert": "CERT-AMBER-1"},
    body=b"",
    client_ip="192.0.2.10",
)
if not check.allowed:
    finding = check.blocking               # layer, disposition, reason, cwe
    return refuse(finding.reason)

upstream = call_the_real_handler()

response = check.check_response(upstream.status_code, upstream.content)
if not response.allowed:
    return refuse(response.blocking.reason)
return response.body or upstream.content   # body is set when a decoy was added
```

`Detector(..., mode="observe")` blocks nothing and reports what it would have
blocked in `check.observed` and `response.observed`. Start there.

One detector is meant to be shared by every thread in the process: it holds
the sessions, scores and ownership the stateful layers rely on, and it
releases the interpreter lock while it works. State is per process, so with
several worker processes each one sees only its own share of the traffic.

A finding's `disposition` is a recommendation. `deny` means refuse, `divert`
means the engine considers the session hostile, and `conflict` means the same
caller already has this mutation in flight. What each becomes on the wire is
your decision.

### Policies

A detector needs a policy: who the principals are, which resources belong to
which scope, which values must not leave it. A policy is a JSON document
carrying a SHA-256 digest of its own contents, and loading fails if the digest
does not match. After writing or editing one, seal it:

```python
from friendorfoe import seal_policy

sealed = seal_policy(policy_json, hmac_secret)   # the secret is optional
```

Seal policies where they are authored, with a secret the serving hosts hold
only for verification, and pass the same secret as `policy_hmac_secret`. For
Ed25519-signed policies pass `policy_ed25519_public_key`.
`detector.replace_policy(new_json)` swaps policies without losing session
state.

### Serialized routes

For routes the policy lists under `serialized_routes`, an allowed request
holds the route for its caller until `check_response` is called. If the
upstream call can raise, use the check as a context manager so it is released
either way:

```python
with detector.check_request("POST", "/api/credits/redeem", headers=h) as check:
    if check.allowed:
        upstream = call_the_real_handler()
        response = check.check_response(upstream.status_code, upstream.content)
```

## What is not here yet

The binding covers request and response checking. Custom layers, WebSocket
frame inspection, mirrored traffic and a replaceable clock are available in
the Rust library but not from Python.

## Develop

```bash
python -m venv .venv && source .venv/bin/activate
pip install maturin pytest
maturin develop
pytest
```

## Licence

Copyright 2026 Cortex Coding, Corp. Licensed under
[PolyForm Shield 1.0.0](https://github.com/RigCodeAI/friendorfoe/blob/main/LICENSE.md).
