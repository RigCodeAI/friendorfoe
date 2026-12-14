"""ASGI adapter for authenticated, buffered HTTP endpoints."""

from . import Detector


class BufferedHTTP:
    """Wrap a JSON app inside authentication middleware.

    identity(scope) returns a mapping of verified detector headers, or None.
    Never use the raw HTTP header map as the identity callback.
    """

    def __init__(self, app, detector: Detector, identity, *, report=None, limit=65536):
        if not isinstance(limit, int) or limit <= 0:
            raise ValueError("expected positive byte limit")
        self.app = app
        self.detector = detector
        self.identity = identity
        self.report = report or (lambda phase, reason: None)
        self.limit = limit

    def rejected(self, phase, result):
        for finding in result.observed:
            self.report(phase, finding.reason)
        if not result.allowed:
            self.report(phase, result.blocking.reason)
            return 409 if result.blocking.disposition == "conflict" else 403
        return None

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def reply(status, body=b"", headers=()):
            outgoing = [(b"cache-control", b"private, no-store")]
            outgoing.extend(
                (k, v)
                for k, v in headers
                if k.lower()
                not in (
                    b"etag",
                    b"cache-control",
                    b"content-length",
                    b"content-md5",
                    b"digest",
                    b"transfer-encoding",
                    b"content-digest",
                    b"repr-digest",
                    b"last-modified",
                )
            )
            if status not in (204, 304):
                outgoing.append((b"content-length", str(len(body)).encode()))
            await send(
                {"type": "http.response.start", "status": status, "headers": outgoing}
            )
            await send({"type": "http.response.body", "body": body})

        trusted = self.identity(scope)
        if not trusted:
            return await reply(401)
        headers = dict(trusted)
        raw_path = (scope.get("raw_path") or b"").lower()
        if b"%2f" in raw_path or b"%5c" in raw_path:
            return await reply(400)
        for name, value in scope["headers"]:
            if name.lower() in (
                b"x-http-method-override",
                b"x-method-override",
                b"x-http-method",
            ):
                return await reply(400)
            if name.lower() == b"content-encoding" and value.lower() != b"identity":
                return await reply(415)
            if name.lower() == b"content-type":
                if "Content-Type" in headers:
                    return await reply(400)
                headers["Content-Type"] = value
        raw = bytearray()
        while True:
            event = await receive()
            if event["type"] == "http.disconnect":
                return
            chunk = event.get("body", b"")
            if len(raw) + len(chunk) > self.limit:
                return await reply(413)
            raw.extend(chunk)
            if not event.get("more_body"):
                break
        body = bytes(raw)
        offered = False

        async def replay():
            nonlocal offered
            if offered:
                return await receive()
            offered = True
            return {"type": "http.request", "body": body, "more_body": False}

        start = None
        done = False
        result = bytearray()

        async def buffer(event):
            nonlocal start, done
            if (
                event["type"] == "http.response.start"
                and start is None
                and not event.get("trailers")
            ):
                start = dict(event)
                start["headers"] = list(event.get("headers", ()))
                if start["status"] == 206 or any(
                    k.lower() in (b"content-encoding", b"content-range")
                    for k, _ in start["headers"]
                ):
                    raise UnsupportedResponse()
            elif (
                event["type"] == "http.response.body" and start is not None and not done
            ):
                chunk = event.get("body", b"")
                if len(result) + len(chunk) > self.limit:
                    raise UnsupportedResponse()
                result.extend(chunk)
                done = not event.get("more_body", False)
            else:
                raise UnsupportedResponse()

        digest = self.detector.policy_sha256
        with self.detector.check_request(
            scope["method"],
            scope["path"],
            query=scope.get("query_string", b""),
            headers=headers,
            body=body,
            client_ip=(scope.get("client") or ("",))[0],
        ) as check:
            if self.detector.policy_sha256 != digest:
                return await reply(409)
            if not check.principal_id:
                return await reply(401)
            refusal = self.rejected("request", check)
            if refusal:
                return await reply(refusal)
            state = dict(
                scope.get("state", {}), friendorfoe_principal=check.principal_id
            )
            try:
                await self.app(dict(scope, state=state), replay, buffer)
            except UnsupportedResponse:
                return await reply(502)
            if not done or not start:
                return await reply(502)
            if self.detector.policy_sha256 != digest:
                return await reply(409)
            response = check.check_response(start["status"], bytes(result))
            if self.detector.policy_sha256 != digest:
                return await reply(409)
            refusal = self.rejected("response", response)
            if refusal:
                return await reply(refusal)
            output = bytes(result) if response.body is None else response.body
            if len(output) > self.limit:
                return await reply(502)
            return await reply(start["status"], output, start["headers"])


class UnsupportedResponse(Exception):
    """Streaming extensions and compressed or partial content require another adapter."""
