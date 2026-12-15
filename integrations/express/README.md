# Express with FriendOrFoe

This loopback app checks requests before the handler and inspects the
complete JSON response before Express sends it. One detector lives for
the lifetime of the app. Start in observe mode.

From the repository root with Node 22+, npm and Rust 1.88+:

```sh
cd bindings/node
npm ci
npm run build:debug
cd ../../integrations/express
npm ci --ignore-scripts
npm test
npm start
```

The example links the local binding. [app.js](app.js) shows how to wrap
a handler yourself. To use the [checkedJson middleware](../../docs/adapters.md#express-5)
in an existing Express 5 app, build the binding above and run
`npm install /absolute/path/to/friendorfoe/bindings/node` from your app.
The npm package at 0.6.0 lacks that middleware.

In another terminal:

```sh
curl -i http://127.0.0.1:3000/units/NORTH-1/status
curl -i http://127.0.0.1:3000/units/SOUTH-1/status
curl -i http://127.0.0.1:3000/summary
```

Stop the server with Ctrl-C. Run the same three requests after restarting
with enforcement enabled:

```sh
FRIENDORFOE_MODE=enforce npm start
```

| Request in order | Observe | Enforce | Server log |
|---|---|---|---|
| Northern unit | 200 | 200 | No finding |
| Southern unit | 200 | 403 | `request resource_scope_violation` |
| Three rows, policy allows two | 200 | 403 | `response row_cap_exceeded` |

The last refusal also diverts subsequent requests from this principal.
Restart the example to reset its in-memory state.

## Adapt it

- The demo treats all local traffic as the same northern user. Replace the
  `principal` callback with a lookup using authenticated middleware state.
  Unknown or absent principals get 401. Client-supplied certificate and
  proxy headers cannot choose the principal here.
- Use `checked` for each protected endpoint. Mount the raw body parser
  before any JSON parser. The handler receives `req.body` as a Buffer.
  Validate input and enforce normal application permissions in the handler.
  Observation still executes it. A response refusal cannot undo a write.
- Handlers return small JSON values. The wrapper sends the response after
  checking it. It rejects compressed request bodies and requests over 64 KiB,
  and checks the serialized output size. Limit result sizes inside the
  handler too. Use separate handling for streams or file downloads.
- The `finally` block releases serialized routes even when the handler
  throws. See [test.js](test.js) for failure and session isolation tests.
  State is local to each worker. Refusals map to 403 and conflicts to 409.
  For approval prompts, implement the
  [step-up flow](../../bindings/node/README.md#step-up).
