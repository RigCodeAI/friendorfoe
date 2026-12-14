import asyncio
import json
import pytest
from friendorfoe import Detector, seal_policy
from friendorfoe.asgi import BufferedHTTP
from friendorfoe.tools import ToolGateway, ToolRefused


def bundle(**more):
    return seal_policy(
        json.dumps(
            dict(
                policy_name="orders",
                principals={
                    "A": {
                        "principal_id": "alice",
                        "scope": "north",
                        "principal_type": "agent",
                        "max_rows": 1,
                    }
                },
                **more,
            )
        )
    )


def test_buffered_http():
    detector = Detector(bundle(serialized_routes=["/orders"]))
    calls = []

    async def invoke(output, request=b"x", cancel=False, *, status=200, **scope):
        sent = []

        async def app(scope, receive, send):
            calls.append(scope["state"]["friendorfoe_principal"])
            assert (await receive())["body"] == request
            await send(
                {
                    "type": "http.response.start",
                    "status": status,
                    "headers": [(b"etag", b"old")],
                }
            )
            await send(
                {"type": "http.response.body", "body": output[:1], "more_body": True}
            )
            if cancel:
                raise asyncio.CancelledError()
            await send({"type": "http.response.body", "body": output[1:]})

        wrapped = BufferedHTTP(
            app, detector, lambda scope: {"X-Client-Cert": "A"}, limit=16
        )

        async def receive():
            return {"type": "http.request", "body": request}

        async def send(msg):
            sent.append(msg)

        await wrapped(
            {
                "type": "http",
                "headers": [(b"x-client-cert", b"unknown")],
                "method": "POST",
                "path": "/orders",
                **scope,
            },
            receive,
            send,
        )
        assert b"etag" not in dict(sent[0]["headers"])
        return sent[0]["status"], sent[1]["body"]

    for name in (b"X-HTTP-Method-Override", b"X-Method-Override", b"X-HTTP-Method"):
        assert asyncio.run(invoke(b"[]", headers=[(name, b"DELETE")])) == (400, b"")
    assert asyncio.run(invoke(b"[]", raw_path=b"/orders%2F1")) == (400, b"")
    assert not calls
    assert asyncio.run(invoke(b"[]", status=206)) == (502, b"")
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(invoke(b"[]", cancel=True))
    assert asyncio.run(invoke(b"[]")) == (200, b"[]")
    assert asyncio.run(invoke(b"[]", b"x" * 17)) == (413, b"")
    assert asyncio.run(invoke(b"x" * 17)) == (502, b"")
    assert asyncio.run(invoke(b"[1,2]")) == (403, b"")
    assert calls == ["alice"] * 5


def test_trusted_issuance_and_upstream_version_check():
    import sqlite3

    db = sqlite3.connect(":memory:")
    db.execute("create table orders(id integer primary key,state text,version text)")
    db.execute("insert into orders values(1,'open','r1')")
    db.commit()

    def issue(version):
        # Trusted issuer provisioned by the host, never by tool arguments.
        return bundle(
            agent_approval_routes=["/orders/1"],
            action_authorization={
                "approvers": ["supervisor"],
                "grants": {
                    "g-" + version: {
                        "principal_id": "alice",
                        "scope": "north",
                        "approved_by": "supervisor",
                        "expires_at": 4102444800,
                        "version": version,
                        "path": "/orders/1",
                        "method": "PATCH",
                        "body": {"state": "closed"},
                    }
                },
            },
        )

    detector = Detector(issue("r0"))

    async def close(actor, arguments, version):
        assert actor == "alice"
        with db:
            changed = db.execute(
                "update orders set state=?,version='r2' where id=1 and version=?",
                (arguments["state"], version),
            ).rowcount
            if changed != 1:
                raise ValueError("stale application version")
        return {"updated": True}

    gateway = ToolGateway(detector, {"close": ("PATCH", "/orders/1", close)})

    def submit(version, state):
        return asyncio.run(
            gateway.call(
                "close",
                {"state": state},
                identity={"X-Client-Cert": "A"},
                action_id="g-" + version,
                version=version,
            )
        )

    with pytest.raises(ValueError, match="stale"):
        submit("r0", "closed")
    detector.replace_policy(issue("r1"))
    with pytest.raises(ToolRefused, match="action_change_denied"):
        submit("r1", "other")
    assert submit("r1", "closed") == {"updated": True}
    with pytest.raises(ToolRefused, match="action_already_used"):
        submit("r1", "closed")
    assert db.execute("select state,version from orders").fetchone() == ("closed", "r2")
    db.close()


def test_refresh_during_tool_call_withholds_result():
    detector = Detector(bundle())

    async def update(actor, arguments, version):
        detector.replace_policy(bundle(default_max_rows=2))
        return {"private": True}

    gateway = ToolGateway(detector, {"update": ("POST", "/update", update)})
    with pytest.raises(ToolRefused, match="policy_changed"):
        asyncio.run(gateway.call("update", {}, identity={"X-Client-Cert": "A"}))
