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
| `FRIENDORFOE_SESSION_CANARY_KEY` | unset | Key for per-session decoys, at least 16 bytes. Decoys are planted only when this is set and the policy enables them. |
| `FRIENDORFOE_SESSION_CANARY_PREFIX` | `CANARY-SES-` | Prefix of decoy identifiers. Choose one that looks like your real identifiers. |
| `FRIENDORFOE_MAX_BODY_BYTES` | `1048576` | Bytes of each body inspected. The rest passes uninspected. |
| `FRIENDORFOE_CLIENT_IP_HEADER` | `x-envoy-external-address` | Header carrying the client address. Falls back to the last hop of `x-forwarded-for`. |
| `FRIENDORFOE_EXPOSE_REASON` | `false` | Name the reason for a refusal in an `x-friendorfoe-reason` header. For testing: it tells an attacker which rule tripped. |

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
| A decoy was added | The upstream's response, with the decoy in its body |

The sidecar detects and refuses. It does not send a diverted caller to a decoy
backend; `divert` is answered like `deny`.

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
