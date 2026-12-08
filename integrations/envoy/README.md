# friendorfoe for Envoy

A sidecar that puts [friendorfoe](../../README.md) in front of any service
behind [Envoy](https://www.envoyproxy.io/), whatever language the service is
written in. Envoy's external-processing filter (`ext_proc`) shows the sidecar
each request and response; the sidecar answers "continue", "refuse", or "send
this body instead".

It works anywhere `ext_proc` can be configured: plain Envoy, and gateways and
meshes built on it such as Istio and Envoy Gateway.

## Try it

With Docker running, from the repository root:

```bash
integrations/envoy/example/smoke.sh
```

This builds the sidecar, starts it with Envoy and a stand-in application that
checks nothing itself, and sends seven requests through. To explore by hand,
start the same three containers and leave them up:

```bash
docker compose -f integrations/envoy/example/docker-compose.yaml up --build
```

```console
$ curl -i -H 'X-Client-Cert: CERT-AMBER-1' localhost:8080/api/v1/units/BIRCH-1/position
HTTP/1.1 403 Forbidden
x-friendorfoe-reason: resource_scope_violation

{"error":"forbidden"}
```

The sidecar's log names what it saw, one JSON object per line:

```json
{"ts_ms":1796696967818,"event":"finding","phase":"request","enforced":true,"layer":"invariant","disposition":"deny","reason":"resource_scope_violation","cwe":"CWE-732","score":40,"method":"GET","path":"/api/v1/units/BIRCH-1/position","client_ip":"192.168.65.1","principal":"AMBER-2","actor_class":"human","session":"1aff6b68…"}
```

## Add it to your Envoy

1. Run the sidecar next to Envoy. Build the image from the repository root:

   ```bash
   docker build -f integrations/envoy/Dockerfile -t friendorfoe-envoy .
   ```

   or build the binary with `cargo build --release` in this directory.

2. Give it a policy and settings (below).

3. Add the `ext_proc` filter before the router, and a cluster for the sidecar.
   [`example/envoy.yaml`](example/envoy.yaml) is a complete configuration; the
   parts that matter are:

   ```yaml
   http_filters:
     - name: envoy.filters.http.ext_proc
       typed_config:
         "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
         grpc_service:
           envoy_grpc: { cluster_name: friendorfoe }
         failure_mode_allow: false
         processing_mode:
           request_header_mode: SEND
           response_header_mode: SEND
           request_body_mode: BUFFERED
           response_body_mode: BUFFERED
   ```

Start in observe mode, which is the default. The sidecar then reports what it
would have refused and refuses nothing. Read the findings against your real
traffic, adjust the policy, and only then set `FRIENDORFOE_MODE=enforce`.

## Settings

All settings are environment variables. Only the policy is required.

| Variable | Default | Meaning |
| --- | --- | --- |
| `FRIENDORFOE_POLICY` | — | Path of the policy file. |
| `FRIENDORFOE_MODE` | `observe` | `observe` reports only. `enforce` refuses. |
| `FRIENDORFOE_LISTEN` | `0.0.0.0:9000` | Address of the gRPC server. |
| `FRIENDORFOE_POLICY_HMAC_SECRET` | unset | When set, the policy's `hmac_sig` must verify under it. |
| `FRIENDORFOE_POLICY_ED25519_PUBLIC_KEY` | unset | When set, the policy's `ed25519_sig` must verify under this key (64 hex characters). |
| `FRIENDORFOE_JWT_SECRET` | unset | Secret for HS256 bearer tokens. Without it, tokens are not trusted. |
| `FRIENDORFOE_STEP_UP_SECRET` | unset | Key your login service signs step-up proofs with (HS256). Without it no proof verifies, so a step-up can be asked for but never passed. See [Step-up](#step-up). |
| `FRIENDORFOE_SESSION_CANARY_KEY` | unset | Key for per-session decoys, at least 16 bytes. Decoys are planted only when this is set and the policy enables them. |
| `FRIENDORFOE_SESSION_CANARY_PREFIX` | `CANARY-SES-` | Prefix of decoy identifiers. Choose one that looks like your real identifiers. |
| `FRIENDORFOE_MAX_BODY_BYTES` | `1048576` | Bytes of each body inspected. The rest passes uninspected. |
| `FRIENDORFOE_CLIENT_IP_HEADER` | `x-envoy-external-address` | Header carrying the client address. Falls back to the last hop of `x-forwarded-for`. |
| `FRIENDORFOE_EXPOSE_REASON` | `false` | Name the reason for a refusal in an `x-friendorfoe-reason` header. For testing: it tells an attacker which rule tripped. |

Secrets are read from the environment like every other setting, and the
sidecar never writes them to its report or its error output.

### Policies

A policy is the JSON file described in the [library README](../../README.md).
It is rejected unless its digest matches its content, so seal it after every
edit:

```bash
friendorfoe-envoy seal policy.json > policy.sealed.json
```

With `FRIENDORFOE_POLICY_HMAC_SECRET` set, `seal` signs the policy as well.

To load a changed policy without a restart, replace the file and send the
process `SIGHUP`. Sessions and scores carry over. If the new policy does not
verify, the sidecar reports `policy_reload_failed` and keeps the old one.

## What the caller sees

| Finding | Response |
| --- | --- |
| `deny` or `divert` | `403` with body `{"error":"forbidden"}` |
| `conflict` (a serialized route is busy) | `409` with body `{"error":"conflict"}` |
| `step_up` (the person must verify themselves first) | `401` with a `WWW-Authenticate` challenge, described under [Step-up](#step-up) |
| `deny` with reason `step_up_unavailable` (a step-up was due, and this client cannot be prompted) | `403` with body `{"error":"step_up_unavailable","error_description":"…"}` and `Cache-Control: no-store` |
| A decoy was added | The upstream's response, with the decoy in its body |

The sidecar detects and refuses. It does not send a diverted caller to a decoy
backend; `divert` is answered like `deny`. A disposition this version does not
know is answered like `deny` too.

### Step-up

A policy that sets `step_up_threshold` holds a write from a session that looks
wrong, but not yet hostile, until the person proves they are present. The
sidecar answers the held write as
[RFC 9470](https://www.rfc-editor.org/rfc/rfc9470) describes:

```http
HTTP/1.1 401 Unauthorized
content-type: application/json
www-authenticate: Bearer error="insufficient_user_authentication", error_description="A recent verification of the person is required for this action", max_age="120", acr_values="urn:example:uv"
cache-control: no-store
x-step-up-challenge: 6f588022a0b78116be3dd87d5ee277d43c5bf20dbe7bd142df1bb3f07e6629cc

{"error":"step_up_required","challenge":"6f588022a0b78116be3dd87d5ee277d43c5bf20dbe7bd142df1bb3f07e6629cc","action":"POST /api/pay","max_age":120,"acr_values":["urn:example:uv"]}
```

- `max_age` is the policy's `step_up_proof_max_age_seconds`: the longest the
  proof may live.
- `acr_values` appears in the header only when the policy lists
  `step_up_acr_values`. A value that is not plain printable ASCII without
  spaces, quotes or backslashes is left out of the header, so a policy string
  can never add header syntax; the body lists every value.
- `x-step-up-challenge` and the body's `challenge` are present for a write to
  a `command_routes` route, and `challenge` is `null` otherwise.

The console shows the person `action`, has your login service verify them (a
passkey or platform authenticator prompt), and retries the identical request
with the proof the login service signs, in the header the policy names in
`identity_headers.step_up_proof`. The proof is an HS256 JWT signed with
`FRIENDORFOE_STEP_UP_SECRET` whose payload carries:

| Claim | Value |
| --- | --- |
| `fof_step_up` | `true`. Marks the token as a proof, so an access token signed with the same key cannot pass as one. |
| `sub` | The caller's principal id. |
| `iat`, `exp` | Unix seconds, no more than `max_age` apart. |
| `acr` | One of `acr_values`, when the policy lists any. |
| `fof_challenge` | The challenge id, when there was one. Such a proof is good for that one action, once. |

A valid proof on the retry lets the request through like any other. Envoy must
pass the proof header to the sidecar as the client sent it; unlike the
identity headers it is safe to accept from the client, because the sidecar
trusts the signature and never the header. If the console is served from
another origin, expose `WWW-Authenticate` and `X-Step-Up-Challenge` in your
CORS configuration so its code can read them.

A caller the ingress classes as `non_browser` (see `identity_headers.client_class`
in the policy) cannot be shown a prompt, so a script gets the `403` above
instead of a challenge it could never answer.

In observe mode a write that would have been held is forwarded, and reported
with `"disposition":"step_up"` and `"enforced":false`.

## What you need to get right in Envoy

**Identity headers must come from Envoy, not the client.** If the policy
identifies callers by a header such as `X-Client-Cert`, Envoy has to set it
from the verified client certificate and strip any copy the client sent.
Otherwise a caller can claim to be anyone. Bearer tokens are checked by the
sidecar itself when `FRIENDORFOE_JWT_SECRET` is set.

**The client address must come from Envoy.** Set `use_remote_address: true`
on the connection manager (and `xff_num_trusted_hops` if Envoy sits behind
another proxy). The address is part of how anonymous callers are told apart.

**Buffer the bodies.** With `BUFFERED`, Envoy holds each body until the
sidecar has judged it, so a refusal arrives before anything is forwarded and a
decoy can be added. Envoy answers `413` or `500` itself for a body larger than
its buffer limit (1 MiB unless you raise `per_connection_buffer_limit_bytes`).
`BUFFERED_PARTIAL` lets larger bodies through instead, judged on the part that
fit and without decoys. With `STREAMED`, only the first chunk is inspected and
a refusal comes too late to stop the rest; with `NONE`, bodies are not
inspected at all and a request is judged on its headers.

**Place the filter where bodies are plain.** The sidecar cannot read a
compressed body. Put `ext_proc` after any decompression on the request path
and before any compression on the response path.

**Decide what happens when the sidecar is down.** `failure_mode_allow: false`
refuses traffic; `true` lets it through unchecked. The sidecar exposes the
standard gRPC health service for Envoy's health checks and for Kubernetes
probes.

## Cost

Every request makes two to four gRPC round trips to the sidecar on the same
host, and buffering delays the first byte of a response until its last byte
has arrived. The detection itself takes tens of microseconds per request. The
added latency has not been benchmarked; measure it against your own traffic
before you rely on it, and keep the sidecar on the same host or pod as Envoy.

## Development

```bash
cargo test                 # protocol tests and tests over a real gRPC socket
example/smoke.sh           # the same, through a real Envoy in Docker
```

[`src/processor.rs`](src/processor.rs) holds the protocol as a state machine
with no I/O; everything else is plumbing around it. Like the language
bindings, this crate converts and never detects: detection belongs in the
library.

## Licence

[PolyForm Shield 1.0.0](../../LICENSE.md). Copyright 2026 Cortex Coding, Corp.
