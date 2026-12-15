# FriendOrFoe for Node.js

Check a request before calling your handler and the response before sending
it. [FriendOrFoe](https://github.com/RigCodeAI/friendorfoe) runs in your
Node.js process and performs no I/O.

```bash
npm install @rigcodeai/friendorfoe
```

Prebuilt binaries cover Linux (glibc and musl) and macOS on x64 and arm64, and
Windows on x64. Node.js 18 or later. TypeScript types are included.

## Try it

The same request below runs twice. Observe mode reports a finding and
allows the request. Enforce mode refuses it. **Enforce is the default.**
Select observe mode explicitly when connecting a live service.

Version 0.6.0 removes the implicit three-row response cap. Use
`default_max_rows` for a policy-wide limit or `max_rows` for a principal.

See the [runnable Express app](https://github.com/RigCodeAI/friendorfoe/tree/main/integrations/express)
for an application policy, test requests and expected findings.

```js
const { Detector, sealPolicy } = require('@rigcodeai/friendorfoe')

const policy = sealPolicy(JSON.stringify({ policy_name: 'quickstart' }))
const request = { method: 'GET', path: '/search', query: "q=1' OR '1'='1' --" }

const observing = new Detector(policy, { mode: 'observe' })   // reports, blocks nothing
let check = observing.checkRequest(request)
console.log(check.allowed)                                    // true: observing
console.log(check.observed.map((f) => [f.layer, f.reason]))   // [ [ 'invariant', 'sql_injection' ] ]

check = new Detector(policy).checkRequest(request)
console.log(check.allowed, check.blocking.reason)             // false sql_injection
```

## Use

Create one detector at startup. This wrapper is for buffered responses.
The handler returns an object with `status` and a `Buffer` body. Send
the returned body only after both checks succeed.

```js
const { Detector, sealPolicy } = require('@rigcodeai/friendorfoe')

const detector = new Detector(sealPolicy('{"policy_name":"my-app"}'), { mode: 'observe' })

async function protect(request, callUpstream) {
  const check = detector.checkRequest(request)
  try {
    for (const finding of check.observed) console.info('request', finding.reason)
    if (!check.allowed) return { status: 403, body: Buffer.alloc(0) }

    const upstream = await callUpstream()
    const response = check.checkResponse(upstream.status, upstream.body)
    for (const finding of response.observed) console.info('response', finding.reason)
    if (!response.allowed) return { status: 403, body: Buffer.alloc(0) }
    return { status: upstream.status, body: response.body ?? upstream.body }
  } finally {
    check.release()
  }
}

const request = {
  method: 'GET',
  path: '/items',                // without the query string
  query: 'page=1',               // raw string, pairs or an object
  headers: { accept: 'application/json' },
  clientIp: '192.0.2.10',        // replace with a trusted peer address
}
protect(request, async () => ({ status: 200, body: Buffer.from('[]') }))
  .then(result => console.log(result.status, result.body.toString()))  // 200 []
```

Pass the actual request body as a Buffer, Uint8Array or string in
`request.body`. For a signed policy, construct the detector with
`new Detector(sealed, { mode: 'observe', policyHmacSecret: secret })`.
The wrapper maps every refusal to 403. Handle approval prompts separately
when using step-up.

Create one detector per process and share it: it holds the sessions, scores
and ownership the stateful layers rely on. State is per process, so under
`cluster` or several replicas each one sees only its own share of the traffic.
Calls are synchronous. Measure their cost on your own workload.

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
identity, peer address or session information, `check.ephemeralSession`
marks a one-exchange session in 0.6.0. In 0.5.0 these requests could
share history.

Response checks cannot undo a completed write. Inspect the complete body
before sending any bytes. When a replacement is returned, recompute the
content length and discard stale validators. Never send a blocked body.

### Step-up

A policy that sets `step_up_threshold` can answer a write from a session that
looks wrong, but not yet hostile, with `step_up`. Nothing is forwarded:
`check.allowed` is false, as for any other blocking finding.

**Code that refuses on every `!check.allowed` keeps working and keeps failing
closed, but the person only ever sees a refusal. To offer the prompt you must
handle `'step_up'` explicitly.** In TypeScript, a `switch` over `disposition`
that was exhaustive before this value existed no longer compiles until you
add the case.

```js
const detector = new Detector(policyJson, { stepUpSecret: loginServiceKey })

const finding = check.blocking
if (finding.disposition === 'step_up') {
  const { challenge, action, acrValues, maxAgeSeconds } = finding.stepUp
  res.statusCode = 401
  return res.end(JSON.stringify({
    error: 'step_up_required',
    challenge: challenge ?? null,   // absent for a low-impact write
    action,                         // "POST /api/payments"
    acr_values: acrValues,
    max_age: maxAgeSeconds,
  }))
}
```

The client shows the person the action, your login service verifies them (a
passkey or platform authenticator prompt) and signs a proof, and the client
retries the identical request with the proof in the header your policy names
in `identity_headers.step_up_proof`. The detector verifies it with
`stepUpSecret`; there is no call by which your code can vouch for the person
instead. The proof is an HS256 JWT whose payload carries:

| Claim | Value |
| --- | --- |
| `fof_step_up` | `true`. Marks the token as a proof, so an access token signed with the same key cannot pass as one. |
| `sub` | The caller's principal id. |
| `iat`, `exp` | Unix seconds, no more than `stepUp.maxAgeSeconds` apart. |
| `acr` | One of `stepUp.acrValues`, when the policy lists any. |
| `fof_challenge` | `stepUp.challenge`, when present. Such a proof is good for that one action, once. |

A caller your ingress classes as `non_browser` cannot be prompted, so it gets
a `deny` with reason `step_up_unavailable` instead. Its `finding.stepUp` says
what was wanted and has no challenge.

### Policies

A detector needs a policy: who the principals are, which resources belong to
which scope, which values must not leave it. A policy is a JSON document
carrying a SHA-256 digest of its own contents, and loading fails if the digest
does not match. After writing or editing one, seal it:

```js
const { sealPolicy } = require('@rigcodeai/friendorfoe')

const sealed = sealPolicy(policyJson, hmacSecret)   // the secret is optional
```

Seal policies where they are authored, with a secret the serving hosts hold
only for verification, and pass the same secret as `policyHmacSecret`. For
Ed25519-signed policies pass `policyEd25519PublicKey`.
`detector.replacePolicy(newJson)` swaps policies without losing session state.

A policy that fails to parse or verify throws an `Error` whose message starts
with `FRIENDORFOE_POLICY:`.

### Serialized routes

For routes the policy lists under `serialized_routes`, an allowed request
holds the route for its caller until `checkResponse` or `release` is called.
Call `release` in a `finally` block, as above, so a failed upstream call does
not leave the route held.

## What is not here yet

The binding covers request and response checking. Custom layers, WebSocket
frame inspection, mirrored traffic, host-managed state exchange and a replaceable clock are available in
the Rust library but not from Node.js.

## Develop

Needs a Rust toolchain, 1.88 or newer.

```bash
npm install
npm run build:debug
npm test
npm run typecheck
```

`index.js` and `index.d.ts` are generated by the build and committed; CI
fails if they are out of date.

## Licence

Copyright 2026 Cortex Coding, Corp. Licensed under
[PolyForm Shield 1.0.0](https://github.com/RigCodeAI/friendorfoe/blob/main/LICENSE.md).

## Express middleware

The `@rigcodeai/friendorfoe/express` entry point requires 0.7.0 or later.
If npm installs 0.6.0, [build the local binding](https://github.com/RigCodeAI/friendorfoe/tree/main/integrations/express)
to use `checkedJson`. See [setup and limits](https://github.com/RigCodeAI/friendorfoe/blob/main/docs/adapters.md#express-5).
