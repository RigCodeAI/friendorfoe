# FastAPI with FriendOrFoe

This loopback app checks requests before the handler and inspects the
complete JSON response before FastAPI sends it. One detector lives for
the lifetime of the app. Start in observe mode.

From the repository root with Python 3.11+ and a POSIX shell:

```sh
cd integrations/fastapi
python3 -m venv .venv
. .venv/bin/activate
python -m pip install friendorfoe-detect -r requirements.txt
python -m pytest -q test_app.py
python -m uvicorn app:app --host 127.0.0.1 --port 8000 --no-proxy-headers
```

To test a development checkout instead of the published package, use
`python -m pip install ../../bindings/python -r requirements.txt` in the
fresh virtual environment. That builds Rust code and requires Rust 1.88+.

In another terminal:

```sh
curl -i http://127.0.0.1:8000/units/NORTH-1/status
curl -i http://127.0.0.1:8000/units/SOUTH-1/status
curl -i http://127.0.0.1:8000/summary
```

Stop the server with Ctrl-C. Run the same three requests after restarting
with enforcement enabled:

```sh
FRIENDORFOE_MODE=enforce python -m uvicorn app:app --host 127.0.0.1 --port 8000 --no-proxy-headers
```

| Request in order | Observe | Enforce | Server log |
|---|---|---|---|
| Northern unit | 200 | 200 | No finding |
| Southern unit | 200 | 403 | `request resource_scope_violation` |
| Three rows, policy allows two | 200 | 403 | `response row_cap_exceeded` |

The last refusal also diverts subsequent requests from this principal.
Restart the example to reset its in-memory state.

## Adapt it

- In [app.py](app.py) the demo treats all local traffic as the same northern
  user. Replace `demo_principal` with a lookup using your own authenticated
  request state. Unknown or absent principals get 401. Client-supplied
  certificate and proxy headers cannot choose the principal here.
- Wrap each protected endpoint with `checked`. The handler receives the raw
  request bytes once. Validate data and enforce normal application permissions
  inside the handler. Observation still executes the handler. Use synthetic
  records while testing. A response refusal cannot undo a write.
- This example handles small, uncompressed JSON exchanges. It rejects inputs
  over 64 KiB and checks the serialized output size before sending. Limit
  result sizes in the handler too. Do not use this wrapper for streaming,
  files or handlers that write directly to the connection.
- A request check is a context manager. Even if the handler raises, the
  serialized `POST /notes` route becomes available again. See
  [test_app.py](test_app.py) for the failure and session isolation tests.
  Each worker has independent state. The example maps refusals to 403 and
  conflicts to 409. If you require approval, implement the
  [step-up flow](../../bindings/python/README.md#step-up).
