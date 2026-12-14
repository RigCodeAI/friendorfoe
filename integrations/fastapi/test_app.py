import httpx
import pytest

from app import create_app

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend():
    return "asyncio"


def client_for(app):
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    return httpx.AsyncClient(transport=transport, base_url="http://test")


async def test_observe_reports_both_phases_and_delivers_responses():
    events = []
    app = create_app(notify=lambda *event: events.append(event))
    async with client_for(app) as client:
        assert (await client.get("/units/NORTH-1/status")).json() == {"unit": "NORTH-1"}
        assert (await client.get("/units/SOUTH-1/status")).status_code == 200
        assert (await client.get("/summary")).json() == [1, 2, 3]
    assert events == [
        ("request", "resource_scope_violation"),
        ("response", "row_cap_exceeded"),
    ]


async def test_enforcement_trusts_host_and_isolates_sessions_on_shared_address():
    identity = "north"
    events = []
    app = create_app("enforce", principal=lambda req: identity, notify=lambda *e: events.append(e))
    async with client_for(app) as client:
        assert (await client.get("/units/NORTH-1/status")).status_code == 200
        denied = await client.get("/units/SOUTH-1/status", headers={"X-Client-Cert": "south"})
        assert denied.status_code == 403
        response = await client.get("/summary")
        assert response.status_code == 403
        assert response.content == b""
        assert (await client.get("/units/NORTH-1/status")).status_code == 403
        assert events[-1] == ("request", "sticky_session_shunt")
        identity = "south"
        assert (await client.get("/units/SOUTH-1/status")).status_code == 200
        identity = None
        assert (await client.get("/summary")).status_code == 401


async def test_serialized_write_released_on_failure_and_large_bodies_refused():
    calls = []

    async def save_note(request, body):
        calls.append(body)
        if len(calls) == 1:
            raise RuntimeError("upstream unavailable")
        return {"size": len(body)}

    app = create_app("enforce", save_note=save_note)
    async with client_for(app) as client:
        assert (await client.post("/notes", content=b"note")).status_code == 500
        assert (await client.post("/notes", content=b"note")).json() == {"size": 4}
        assert (await client.post("/notes", content=b"x" * 65537)).status_code == 413
        assert calls == [b"note", b"note"]
