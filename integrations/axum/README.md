# Axum middleware

Run from this directory with Rust 1.88 or newer. The example depends on the
facade in this checkout. It listens only on `127.0.0.1:3000`.

```sh
cargo run --locked
```

In another terminal try a normal read, an echo, a request containing a
synthetic marker and a response containing the same marker.

```sh
curl -i http://127.0.0.1:3000/items
curl -i -d 'hello' http://127.0.0.1:3000/items
curl -i 'http://127.0.0.1:3000/items?q=SAMPLE-DECOY'
curl -i http://127.0.0.1:3000/private
```

Observation leaves all four responses intact and prints finding reasons to
stderr. Restart with `FRIENDORFOE_MODE=enforce cargo run --locked`. The first
two calls should succeed. The marker request returns 403 and later requests
from the same session can remain diverted. Restart and try `/private` first
to see response withholding independently.

[The middleware](src/main.rs) shares a detector, checks the full request,
keeps its lease across the handler and checks the result before sending any
bytes. It preserves an unchanged response and removes stale validators
when the body changes. Step-up requests receive a refusal because this
example has no approval provider. Application authorization remains required.

This adapter is for direct, uncompressed, bounded HTTP requests and responses
without trailers. It rejects compressed bodies and bounds each buffer at
1 MiB, even in observation. Place compression outside the inspection layer.
Do not apply it to streams, upgrades or range responses. Behind a proxy,
replace the socket peer with the client address resolved by trusted
middleware. Strip spoofable identity headers and set any verified identity
only after authenticating the caller. Do not share one proxy IP across
anonymous sessions. The embedded demo policy is trusted source code.
Authenticate externally supplied policies before using them.

Run `cargo test --locked` for request, response, isolation and size checks.
