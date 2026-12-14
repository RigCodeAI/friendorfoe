# friendorfoe for Python

Judge callers by what they do, whether human or agent. This package runs the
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

## Try it

After installation the example runs locally with no account or key. A
name-only policy includes built-in request and response checks. The
detector **enforces by default**. Start in observe mode as shown here.
In the published 0.5.0 release even a name-only policy has a three-row
response cap. In this checkout, set `default_max_rows` for a policy-wide
fallback or `max_rows` for a specific principal. Test real response sizes
before enabling enforcement.

See the [runnable FastAPI app](https://github.com/RigCodeAI/friendorfoe/tree/main/integrations/fastapi)
for an application policy, test requests and expected findings.

```python
import json
from friendorfoe import Detector, seal_policy

policy = seal_policy(json.dumps({"policy_name": "quickstart"}))
detector = Detector(policy, mode="observe")   # reports, blocks nothing

check = detector.check_request("GET", "/search", query="q=1' OR '1'='1' --")
print(check.allowed)                                   # True: observing
print([(f.layer, f.reason) for f in check.observed])   # [('invariant', 'sql_injection')]

check = Detector(policy).check_request("GET", "/search", query="q=1' OR '1'='1' --")
print(check.allowed, check.blocking.reason)            # False sql_injection
```

## Use

Create one detector at startup. This wrapper takes a handler returning an
HTTP status and buffered bytes. Send the result after both checks succeed.

```python
from friendorfoe import Detector, seal_policy

detector = Detector(seal_policy('{"policy_name":"my-app"}'), mode="observe")


def protect(method, path, call_upstream, *, client_ip, headers, query="", body=b""):
    with detector.check_request(
        method, path, client_ip=client_ip, headers=headers, query=query, body=body
    ) as check:
        for finding in check.observed:
            print("request", finding.reason)
        if not check.allowed:
            return 403, b""

        status, content = call_upstream()
        response = check.check_response(status, content)
        for finding in response.observed:
            print("response", finding.reason)
        if not response.allowed:
            return 403, b""
        return status, response.body if response.body is not None else content


print(protect(
    "GET", "/items", lambda: (200, b"[]"),
    query="page=1",                        # raw string, dict or pairs
    headers={"Accept": "application/json"},
    client_ip="192.0.2.10",                # replace with a trusted peer address
))  # (200, b'[]')
```

Pass the path without its query string and use bytes for the request body.
For a signed policy, construct the detector with
`Detector(sealed, mode="observe", policy_hmac_secret=secret)`.
The wrapper maps every refusal to 403. Handle approval prompts separately
when using step-up.

One detector is meant to be shared by every thread in the process: it holds
the sessions, scores and ownership the stateful layers rely on, and it
releases the interpreter lock while it works. State is per process, so with
several worker processes each one sees only its own share of the traffic.

A finding's `disposition` is a recommendation. `deny` means refuse, `divert`
means the engine considers the session hostile, `conflict` means the same
caller already has this mutation in flight, and `step_up` means hold the write
until the person proves they are present. What each becomes on the wire is
your decision.

### Identity and response handling

Use a peer address supplied by your server or a trusted ingress. A proxy
address can group unrelated visitors. Strip caller-supplied identity headers
at ingress and populate them from verified authentication. A verified
principal keeps its own history across address changes. When there is no
identity, peer address or session information, `check.ephemeral_session`
marks a one-exchange session on the current branch. The 0.5.0 release
can group those empty identities together.

Response checks cannot undo a completed write. Inspect the complete body
before sending any bytes. When a replacement is returned, recompute the
content length and discard stale validators. Never send a blocked body.

### Step-up

A policy that sets `step_up_threshold` can answer a write from a session that
looks wrong, but not yet hostile, with `step_up`. Nothing is forwarded:
`check.allowed` is false, as for any other blocking finding.

**Code that refuses on every `not check.allowed` keeps working and keeps
failing closed, but the person only ever sees a refusal. To offer the prompt
you must handle `"step_up"` explicitly.**

```python
detector = Detector(policy_json, step_up_secret=login_service_key)

finding = check.blocking
if finding.disposition == "step_up":
    step_up = finding.step_up
    return json_response(401, {
        "error": "step_up_required",
        "challenge": step_up.challenge,          # None for a low-impact write
        "action": step_up.action,                # "POST /api/payments"
        "acr_values": step_up.acr_values,
        "max_age": step_up.max_age_seconds,
    })
```

The client shows the person the action, your login service verifies them (a
passkey or platform authenticator prompt) and signs a proof, and the client
retries the identical request with the proof in the header your policy names
in `identity_headers.step_up_proof`. The detector verifies it with
`step_up_secret`; there is no call by which your code can vouch for the person
instead. The proof is an HS256 JWT whose payload carries:

| Claim | Value |
| --- | --- |
| `fof_step_up` | `true`. Marks the token as a proof, so an access token signed with the same key cannot pass as one. |
| `sub` | The caller's principal id. |
| `iat`, `exp` | Unix seconds, no more than `step_up.max_age_seconds` apart. |
| `acr` | One of `step_up.acr_values`, when the policy lists any. |
| `fof_challenge` | `step_up.challenge`, when it is not `None`. Such a proof is good for that one action, once. |

A caller your ingress classes as `non_browser` cannot be prompted, so it gets
a `deny` with reason `step_up_unavailable` instead. Its `finding.step_up` says
what was wanted and has no challenge.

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
frame inspection, mirrored traffic, host-managed state exchange and a replaceable clock are available in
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
