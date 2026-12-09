"""Check the approval flow through a real Envoy: nothing is written before a
person approves, and an approval covers the one action the person saw."""

import base64
import hashlib
import hmac
import json
import sys
import time
import urllib.error
import urllib.request

BASE, ORIGIN, CODE = sys.argv[1:4]
CONFIRM = "/api/v1/dispatch/confirm"
EXPORT = "/api/v1/reports/export"
PERSON = "CERT-DISP-1"
failures = []


def call(url, body=None, headers=None):
    """(status, headers, parsed JSON or text)."""
    data = body.encode() if isinstance(body, str) else body
    request = urllib.request.Request(url, data=data, headers=headers or {}, method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(request, timeout=5) as reply:
            status, reply_headers, raw = reply.status, reply.headers, reply.read()
    except urllib.error.HTTPError as error:
        status, reply_headers, raw = error.code, error.headers, error.read()
    try:
        return status, reply_headers, json.loads(raw)
    except ValueError:
        return status, reply_headers, raw.decode("utf-8", "replace")


def write(path, body, who=PERSON, proof=None):
    headers = {"Content-Type": "application/json", "X-Client-Cert": who}
    if proof:
        headers["X-Step-Up-Proof"] = proof
    status, reply_headers, payload = call(BASE + path, body, headers)
    return status, reply_headers.get("x-step-up-challenge"), payload


def reached_origin(path):
    """The bodies of the writes to `path` the application itself received."""
    _, _, writes = call(ORIGIN + "/debug/writes")
    return [w["body"] for w in writes if w["path"] == path]


def approval(challenge, path, body, code=CODE, who=PERSON):
    """Ask the approval service to show `body`, approve it with `code`, and
    return (proof or None, the summary it showed)."""
    headers = {"Content-Type": "application/json", "X-Client-Cert": who}
    request = json.dumps({"challenge": challenge, "method": "POST", "path": path, "body": body})
    status, _, opened = call(BASE + "/approval/requests", request, headers)
    if status != 201:
        return None, opened
    if code is not None:
        call(BASE + opened["url"] + "/approve", json.dumps({"code": code}), headers)
    status, _, got = call(BASE + opened["url"] + "/proof", "", headers)
    return (got["proof"] if status == 200 else None), opened["summary"]


def check(name, ok, detail=""):
    print(("ok    " if ok else "FAIL  ") + name + ("" if ok else f": {detail}"))
    if not ok:
        failures.append(name)


for _ in range(120):
    try:
        if call(BASE + "/healthz")[0] == 200 and call(BASE + "/approval/requests/none")[0] == 404:
            break
    except OSError:
        pass
    time.sleep(0.5)
call(ORIGIN + "/debug/reset", "")

dispatch = '{"mission_id":"M-105","unit_id":"BIRCH-1"}'
other = '{"mission_id":"M-105","unit_id":"CEDAR-9"}'

status, _, _ = write("/api/v1/dispatch/assign", dispatch)
check("a write that is not on the approval list passes", status == 200 and len(reached_origin("/api/v1/dispatch/assign")) == 1, status)

status, challenge, payload = write(CONFIRM, dispatch)
check("a confirm is held with a challenge", status == 401 and bool(challenge) and payload.get("error") == "step_up_required", (status, payload))
check("the application saw no confirm", reached_origin(CONFIRM) == [])

proof, _ = approval(challenge, CONFIRM, dispatch, code=None)
check("no proof without the person approving", proof is None)
proof, _ = approval(challenge, CONFIRM, dispatch, code="000000")
check("no proof for a caller who holds the session but is not the person", proof is None)
check("the application still saw no confirm", reached_origin(CONFIRM) == [])

proof, summary = approval(challenge, CONFIRM, dispatch)
check("the person is shown the exact unit and mission", summary == "Confirm dispatch of unit BIRCH-1 to mission M-105", summary)
check("the person's approval yields a proof", proof is not None)

status, _, _ = write(CONFIRM, other, proof=proof)
check("the proof does not pass a different dispatch", status == 401 and reached_origin(CONFIRM) == [], status)
status, _, _ = write(CONFIRM, dispatch, who="CERT-DISP-2", proof=proof)
check("the proof does not pass for another dispatcher", status == 401 and reached_origin(CONFIRM) == [], status)

status, _, _ = write(CONFIRM, dispatch, proof=proof)
check("the identical request passes with the proof", status == 200, status)
check("the application received that confirm, once, byte for byte", reached_origin(CONFIRM) == [dispatch], reached_origin(CONFIRM))
status, _, _ = write(CONFIRM, dispatch, proof=proof)
check("the proof is good once", status == 401 and reached_origin(CONFIRM) == [dispatch], status)

# A console under an attacker's control: it submits one dispatch, and has the
# person approve another while passing along the challenge of the first.
status, hostile_challenge, _ = write(CONFIRM, other)
proof, summary = approval(hostile_challenge, CONFIRM, dispatch)
status, _, _ = write(CONFIRM, other, proof=proof)
check("an approval of one dispatch cannot be spent on another", proof is not None and status == 401 and reached_origin(CONFIRM) == [dispatch], (status, summary))

status, _, opened = call(BASE + "/approval/requests", json.dumps({"challenge": hostile_challenge, "method": "POST", "path": CONFIRM, "body": '{"mission_id":"M-1","unit_id":"A","note":"x"}'}), {"Content-Type": "application/json", "X-Client-Cert": PERSON})
check("the approval service refuses an action it cannot show in full", status == 422, (status, opened))


def forged(challenge):
    def b64(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    now = int(time.time())
    signed = b64(b'{"alg":"HS256","typ":"JWT"}') + "." + b64(json.dumps({"fof_step_up": True, "sub": "DISP-1", "iat": now, "exp": now + 60, "fof_challenge": challenge}).encode())
    return signed + "." + b64(hmac.new(b"not-the-step-up-key", signed.encode(), hashlib.sha256).digest())


status, _, _ = write(CONFIRM, other, proof=forged(hostile_challenge))
check("a proof signed with another key is refused", status == 401 and reached_origin(CONFIRM) == [dispatch], status)

export = '{"report":"positions","sector":"NORTH-1"}'
status, challenge, _ = write(EXPORT, export)
check("an export is held and not written", status == 401 and reached_origin(EXPORT) == [], status)
proof, summary = approval(challenge, EXPORT, export)
status, _, _ = write(EXPORT, export, proof=proof)
check("an approved export passes", status == 200 and reached_origin(EXPORT) == [export] and "NORTH-1" in summary, (status, summary))

# Known limit, checked so it cannot change unnoticed: a declared agent is
# exempt from approval, so this does nothing against a hijacked one.
status, _, _ = write(CONFIRM, dispatch, who="CERT-AGENT-1")
check("a declared agent is not asked (known limit)", status == 200, status)

print(f"{len(failures)} check(s) failed" if failures else "all checks passed")
sys.exit(1 if failures else 0)
