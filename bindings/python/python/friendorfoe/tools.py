"""A fixed registry of local JSON tools. The host owns identity and grants."""

import json
from . import Detector


class ToolRefused(Exception):
    def __init__(self, phase, reason):
        self.phase = phase
        self.reason = reason
        super().__init__(phase, reason)


class ToolGateway:
    """Map tool names to (method, literal path, async callback) tuples."""

    def __init__(self, detector: Detector, registry, *, limit=65536):
        if detector.mode != "enforce" or limit <= 0:
            raise ValueError("tool execution needs enforcement and a positive limit")
        self.detector = detector
        self.registry = dict(registry)
        self.limit = limit

    async def call(self, name, arguments, *, identity, action_id=None, version=None):
        if name not in self.registry:
            raise ToolRefused("request", "unknown_tool")
        if not isinstance(arguments, dict) or not all(
            isinstance(k, str) for k in arguments
        ):
            raise ToolRefused("request", "invalid_arguments")
        method, path, execute = self.registry[name]
        headers = dict(identity)
        if action_id is not None:
            headers["X-FoF-Action"] = action_id
        if version is not None:
            headers["If-Match"] = f'"{version}"'
        headers["Content-Type"] = "application/json"
        body = json.dumps(arguments, allow_nan=False, separators=(",", ":")).encode()
        if len(body) > self.limit:
            raise ToolRefused("request", "oversize")
        digest = self.detector.policy_sha256
        with self.detector.check_request(
            method, path, headers=headers, body=body
        ) as check:
            if self.detector.policy_sha256 != digest:
                raise ToolRefused("request", "policy_changed")
            if not check.allowed:
                raise ToolRefused("request", check.blocking.reason)
            if not check.principal_id:
                raise ToolRefused("request", "unauthenticated")
            # Deserialize the exact checked bytes. The callback must compare
            # version and commit atomically in its own application store.
            result = await execute(check.principal_id, json.loads(body), version)
            raw = (
                b"" if result is None else json.dumps(result, allow_nan=False).encode()
            )
            if len(raw) > self.limit:
                raise ToolRefused("response", "oversize")
            reply = check.check_response(204 if result is None else 200, raw)
            if self.detector.policy_sha256 != digest:
                raise ToolRefused("response", "policy_changed")
            if not reply.allowed:
                raise ToolRefused("response", reply.blocking.reason)
            checked = reply.body if reply.body is not None else raw
            if len(checked) > self.limit:
                raise ToolRefused("response", "oversize")
            return json.loads(checked) if checked else None
