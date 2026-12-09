"""A stand-in approval service for the demonstration.

It plays the trusted login service: it shows a person the exact action a
held request would take, checks that the person is there, and signs a proof
the sidecar accepts for that action alone.

What is real: the proof format, and the three bindings that make an approval
mean something. The proof names the caller (`sub`), the challenge the sidecar
issued (`fof_challenge`), and a digest of the request this service displayed
(`fof_action`), which this service computes itself from the request it was
given. A console that shows one dispatch and submits another gets a proof
that does not fit.

What is a stand-in: the check that the person is there. A real service runs a
passkey or platform authenticator ceremony with user verification. Here a
"presence code" plays the authenticator: something the person has and a
borrowed session does not. Who is asking is also taken from the demo
identity header, where a real service uses its own login session.
"""

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY = os.environ["STEP_UP_SECRET"].encode()
PRESENCE_CODE = os.environ["DEMO_PRESENCE_CODE"]
PEOPLE = {"CERT-DISP-1": "DISP-1", "CERT-DISP-2": "DISP-2"}
PROOF_SECONDS = 60
REQUEST_SECONDS = 120
MAX_WRONG_CODES = 3
REQUESTS = {}


def describe(path, fields):
    """What the person is asked to approve, or None for an action this
    service does not know how to show. It never approves what it cannot
    describe."""
    if path == "/api/v1/dispatch/confirm":
        mission, unit = fields.get("mission_id"), fields.get("unit_id")
        if isinstance(mission, str) and isinstance(unit, str) and set(fields) == {"mission_id", "unit_id"}:
            return f"Confirm dispatch of unit {unit} to mission {mission}"
    if path == "/api/v1/reports/export":
        report, sector = fields.get("report"), fields.get("sector")
        if isinstance(report, str) and isinstance(sector, str) and set(fields) == {"report", "sector"}:
            return f"Export the {report} report for sector {sector}"
    return None


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def action_digest(method, path, body):
    """friendorfoe's step-up action digest for a request with no query."""
    text = f"{method.upper()}\n{path.lower()}\n{sha256_hex(b'')}\n{sha256_hex(body)}"
    return sha256_hex(text.encode())


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sign(claims):
    head = b64url(b'{"alg":"HS256","typ":"JWT"}')
    payload = b64url(json.dumps(claims, separators=(",", ":")).encode())
    mac = hmac.new(KEY, f"{head}.{payload}".encode(), hashlib.sha256).digest()
    return f"{head}.{payload}.{b64url(mac)}"


PAGE = """<!doctype html><meta charset="utf-8"><title>Approve action</title>
<style>body{{font:16px system-ui;max-width:32rem;margin:3rem auto;padding:0 1rem}}
.action{{font-size:1.25rem;font-weight:600;padding:1rem;border:2px solid #333;border-radius:6px}}
input,button{{font:inherit;padding:.4rem .6rem}}</style>
<h1>Approval service (stand-in)</h1>
<p>{who}, you are being asked to approve exactly this:</p>
<p class="action">{summary}</p>
<p>Presence code (stands in for a fingerprint or security key):
<input id="code" inputmode="numeric" autocomplete="off"> <button id="go">Approve</button></p>
<p id="out" role="status"></p>
<script>
document.getElementById('go').onclick = async () => {{
  const r = await fetch(location.pathname + '/approve', {{method: 'POST',
    headers: {{'Content-Type': 'application/json'}},
    body: JSON.stringify({{code: document.getElementById('code').value}})}});
  document.getElementById('out').textContent = r.ok
    ? 'Approved. Return to the console.' : 'Not approved: ' + (await r.json()).error;
}};
</script>"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def send(self, status, payload, content_type="application/json"):
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def json_body(self):
        try:
            value = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        except ValueError:
            return {}
        return value if isinstance(value, dict) else {}

    def pending(self, request_id):
        entry = REQUESTS.get(request_id)
        if entry and time.time() > entry["expires"]:
            REQUESTS.pop(request_id, None)
            entry = None
        return entry

    def do_GET(self):
        parts = self.path.split("?")[0].strip("/").split("/")
        entry = self.pending(parts[2]) if len(parts) == 3 and parts[:2] == ["approval", "requests"] else None
        if entry is None:
            return self.send(404, {"error": "no_such_request"})
        page = PAGE.format(who=html.escape(entry["sub"]), summary=html.escape(entry["summary"]))
        self.send(200, page.encode(), "text/html; charset=utf-8")

    def do_POST(self):
        parts = self.path.split("?")[0].strip("/").split("/")
        data = self.json_body()
        if parts == ["approval", "requests"]:
            return self.open_request(data)
        if len(parts) == 4 and parts[:2] == ["approval", "requests"]:
            entry = self.pending(parts[2])
            if entry is None:
                return self.send(404, {"error": "no_such_request"})
            if parts[3] == "approve":
                return self.approve(parts[2], entry, data)
            if parts[3] == "proof":
                return self.proof(parts[2], entry)
        self.send(404, {"error": "not_found"})

    def open_request(self, data):
        sub = PEOPLE.get(self.headers.get("X-Client-Cert", ""))
        if sub is None:
            return self.send(403, {"error": "not_a_person_this_service_knows"})
        challenge, method, path, body = (data.get(k) for k in ("challenge", "method", "path", "body"))
        if not all(isinstance(v, str) and v for v in (challenge, method, path, body)) or "?" in path:
            return self.send(422, {"error": "bad_request"})
        try:
            fields = json.loads(body)
        except ValueError:
            fields = None
        summary = describe(path, fields) if isinstance(fields, dict) and method.upper() == "POST" else None
        if summary is None:
            return self.send(422, {"error": "action_cannot_be_shown"})
        request_id = secrets.token_urlsafe(16)
        REQUESTS[request_id] = {
            "sub": sub,
            "challenge": challenge,
            "action": action_digest(method, path, body.encode()),
            "summary": summary,
            "expires": time.time() + REQUEST_SECONDS,
            "approved_at": None,
            "wrong": 0,
        }
        self.send(201, {"id": request_id, "summary": summary, "url": f"/approval/requests/{request_id}"})

    def approve(self, request_id, entry, data):
        code = data.get("code")
        if not isinstance(code, str) or not hmac.compare_digest(code.encode(), PRESENCE_CODE.encode()):
            entry["wrong"] += 1
            if entry["wrong"] >= MAX_WRONG_CODES:
                REQUESTS.pop(request_id, None)
            return self.send(403, {"error": "person_not_verified"})
        entry["approved_at"] = int(time.time())
        self.send(200, {"approved": True})

    def proof(self, request_id, entry):
        if PEOPLE.get(self.headers.get("X-Client-Cert", "")) != entry["sub"]:
            return self.send(403, {"error": "not_your_request"})
        if entry["approved_at"] is None:
            return self.send(409, {"error": "not_approved"})
        REQUESTS.pop(request_id, None)  # A proof is handed out once.
        issued = entry["approved_at"]
        token = sign(
            {
                "fof_step_up": True,
                "sub": entry["sub"],
                "iat": issued,
                "exp": issued + PROOF_SECONDS,
                "fof_challenge": entry["challenge"],
                "fof_action": entry["action"],
            }
        )
        self.send(200, {"proof": token})

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
