"""Small JSON endpoints with request checks before work and egress checks before send."""

import json
import logging
import os

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from friendorfoe import Detector, seal_policy

PRINCIPALS = {
    "north": {"principal_id": "alice", "scope": "north", "max_rows": 2},
    "south": {"principal_id": "bob", "scope": "south", "max_rows": 2},
}
POLICY = seal_policy(json.dumps({
    "policy_name": "unit-status",
    "principals": PRINCIPALS,
    "scope_route_prefix": "/units/",
    "scope_route_suffix": "/status",
    "resource_scopes": {"NORTH-1": "north", "SOUTH-1": "south"},
    "serialized_routes": ["/notes"],
}))


def report(phase, reason):
    logging.getLogger("friendorfoe").warning("%s %s", phase, reason)


def demo_principal(request):
    # Loopback demo. Replace with the authenticated principal from your app.
    return "north"


async def demo_save_note(request, body):
    return {"saved": True}


def create_app(mode="observe", principal=demo_principal, notify=report, save_note=demo_save_note):
    detector = Detector(POLICY, mode=mode)
    app = FastAPI()

    async def checked(request, handler):
        # Build identity headers only from trusted host state.
        identity = principal(request)
        if identity not in PRINCIPALS:
            return Response(status_code=401)
        if request.headers.get("content-encoding", "identity").lower() != "identity":
            return Response(status_code=415)
        body = bytearray()
        async for part in request.stream():
            if len(body) + len(part) > 65536:
                return Response(status_code=413)
            body.extend(part)
        raw = bytes(body)
        with detector.check_request(
            request.method,
            request.scope["path"],
            query=request.scope["query_string"],
            headers={"X-Client-Cert": identity, "Content-Type": request.headers.get("content-type", "")},
            client_ip=request.client.host if request.client else "",
            body=raw,
        ) as check:
            for finding in check.observed:
                notify("request", finding.reason)
            if not check.allowed:
                notify("request", check.blocking.reason)
                return Response(status_code=409 if check.blocking.disposition == "conflict" else 403)

            upstream = JSONResponse(await handler(request, raw))
            if len(upstream.body) > 65536:
                return Response(status_code=502)
            result = check.check_response(upstream.status_code, upstream.body)
            for finding in result.observed:
                notify("response", finding.reason)
            if not result.allowed:
                notify("response", result.blocking.reason)
                return Response(status_code=403)
            if result.body is not None:
                upstream = Response(result.body, media_type="application/json")
            upstream.headers["Cache-Control"] = "private, no-store"
            return upstream

    async def status(request, body):
        return {"unit": request.path_params["unit"]}

    async def summary(request, body):
        return [1, 2, 3]

    @app.get("/units/{unit}/status")
    async def unit_status(request: Request):
        return await checked(request, status)

    @app.get("/summary")
    async def unit_summary(request: Request):
        return await checked(request, summary)

    @app.post("/notes")
    async def notes(request: Request):
        return await checked(request, save_note)

    return app


app = create_app(mode=os.getenv("FRIENDORFOE_MODE", "observe"))
