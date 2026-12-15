# Protect one route or tool

For ASGI, run `python -m pip install friendorfoe-detect==0.7.0`.
For Express, [build the Node binding locally](../integrations/express/README.md).
The `checkedJson` export requires 0.7.0 or later. The 0.6.0 npm package
doesn’t include it.

The Python adapter uses the standard library and the Node adapter runs
inside Express. Both require an authenticated identity even during observation.
Install them inside your authentication boundary and before compression.
Disable method and path rewrites after screening. Both reject HTTP method
override headers and encoded path separators with 400. ASGI needs the
server to expose `raw_path` to check encoded separators.

## ASGI

Wrap a JSON API after constructing its routes. Authentication middleware
outside this wrapper must populate the certificate alias from verified
server state. The callback returns the detector headers or `None`.

```python
from friendorfoe.asgi import BufferedHTTP

def identity(scope):
    alias = scope.get("state", {}).get("verified_alias")
    return {"X-Client-Cert": alias} if alias else None

protected = BufferedHTTP(app, detector, identity, limit=65536)
```

Read the resolved identity from `request.state.friendorfoe_principal` in
FastAPI. The original ASGI headers remain available to your app. Never
authorize from untrusted headers. HTTP bodies are buffered up to the
limit in each direction. WebSockets and lifespan events pass through.
Use a different integration for streaming, compressed or partial responses.
Unsupported responses are withheld. An interrupted call releases the check.

## Express 5

```js
const { checkedJson } = require('@rigcodeai/friendorfoe/express')
app.use(express.raw({ type: () => true, limit: 65536, inflate: false }))
app.post('/notes', checkedJson(detector,
  locals => locals.verifiedAlias ? { 'X-Client-Cert': locals.verifiedAlias } : null,
  async ({ principalId, body, signal }) => saveNote(principalId, body, signal)
))
```

Mount the raw parser before any JSON parser. Handlers return JSON for a
200 response. They never receive the response object. Limit the size of
results inside the handler too. A closed connection aborts the signal.
Make the handler honor it. The lease stays held until the handler settles.

Both integrations return 401 for missing identity, 409 for a serialization
conflict or detected policy change, 403 for denied requests and unanswered
approvals, 413 for oversized input and 502 for oversized output.
Supply a report callback for phase and reason. Keep credentials and payloads
out of logs. Use the [full handler lifecycle](integration.md) for interactive
challenges or different status handling.

## Local agent tools

```python
from friendorfoe.tools import ToolGateway

gateway = ToolGateway(detector, {"close": ("PATCH", "/orders/1", close_order)})
result = await gateway.call(
    "close", {"state": "closed"}, identity={"X-Client-Cert": verified_alias},
    action_id=approved_grant_id, version=approved_revision,
)
```

The host owns the registry, trusted identity, grant and version. Only the
tool name and arguments come from the agent. Use an enforcing detector
configured with [action grants](policy/writes.md). A separate trusted
issuer approves the exact method, path, body, principal, scope, expiry and
resource revision. Verify policy authenticity before activation. The
callback receives the verified principal, decoded checked arguments and
expected revision. Compare that revision in the same database transaction
as the update. Return a JSON value or `None` for a 204 response.

See the [SQLite example](../bindings/python/tests/test_middleware.py)
for issuance, stale versions, altered arguments, policy replacement and
replay rejection. A withheld reply cannot undo work. Reconcile downstream
state before retrying. Check for policy changes while requests are running
and drain workers during a rotation. Process-local counters do not survive
restart. Rust hosts can use [durable admission](../integrations/shared/README.md).
