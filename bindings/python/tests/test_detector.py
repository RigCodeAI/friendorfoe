"""The Python binding end to end, against the fleet fixture policy."""

import base64
import hashlib
import hmac
import json
import threading
import time
from pathlib import Path

import pytest

import friendorfoe
from friendorfoe import Detector, PolicyError, seal_policy

FIXTURES = Path(__file__).resolve().parents[3] / "crates" / "friendorfoe" / "fixtures"
FLEET_POLICY = (FIXTURES / "fleet_policy.json").read_text()
FLEET_SECRET = "fixture-policy-hmac-secret-v1"
AMBER = {"X-Client-Cert": "CERT-AMBER-1"}


@pytest.fixture
def detector():
    return Detector(FLEET_POLICY, policy_hmac_secret=FLEET_SECRET)


def test_in_scope_read_is_allowed_through_both_checks(detector):
    check = detector.check_request(
        "GET", "/api/v1/units/AMBER-1/position", headers=AMBER, client_ip="192.0.2.10"
    )
    assert check.allowed
    assert check.blocking is None
    assert check.principal_id == "AMBER-1"
    assert check.actor_class == "human"
    assert len(check.session) == 64

    response = check.check_response(200, b'{"id":"AMBER-1","status":"ok"}')
    assert response.allowed
    assert response.body is None
    assert check.finished


def test_out_of_scope_read_is_blocked(detector):
    check = detector.check_request("GET", "/api/v1/units/BIRCH-1/position", headers=AMBER)
    assert not check.allowed
    finding = check.blocking
    assert finding.layer == "invariant"
    assert finding.disposition == "deny"
    assert finding.reason == "resource_scope_violation"
    assert finding.cwe.startswith("CWE-")
    assert isinstance(finding.detail, dict)
    assert "resource_scope_violation" in repr(finding)


@pytest.mark.parametrize(
    "query",
    [
        "q=1%27+OR+%271%27%3D%271",
        "?q=1%27+OR+%271%27%3D%271",
        b"q=1%27+OR+%271%27%3D%271",
        {"q": "1' OR '1'='1"},
        [("q", "1' OR '1'='1")],
    ],
)
def test_sql_injection_is_blocked_however_the_query_arrives(detector, query):
    check = detector.check_request("GET", "/api/v1/search", query=query)
    assert check.blocking.reason == "sql_injection"


def test_headers_may_be_asgi_style_byte_pairs(detector):
    headers = [(b"x-client-cert", b"CERT-AMBER-1"), (b"accept", b"*/*")]
    check = detector.check_request("GET", "/api/v1/units/AMBER-1/position", headers=headers)
    assert check.principal_id == "AMBER-1"


def test_observing_reports_but_blocks_nothing():
    detector = Detector(FLEET_POLICY, mode="observe")
    assert detector.mode == "observe"
    check = detector.check_request("GET", "/api/v1/units/BIRCH-1/position", headers=AMBER)
    assert check.allowed
    assert [f.reason for f in check.observed] == ["resource_scope_violation"]


def test_another_scopes_value_is_stopped_on_the_way_out(detector):
    check = detector.check_request("GET", "/api/v1/reports/summary", headers=AMBER)
    assert check.allowed
    response = check.check_response(200, b'{"rows":[{"lat":"48.6289"}]}')
    assert not response.allowed
    assert response.blocking.layer == "egress"
    assert response.blocking.reason == "sensitive_value_egress"


def test_touching_a_canary_diverts(detector):
    check = detector.check_request("GET", "/api/v1/units/CANARY-99/position", headers=AMBER)
    assert check.blocking.disposition == "divert"


def test_policy_signature_is_checked():
    with pytest.raises(PolicyError, match="hmac_sig"):
        Detector(FLEET_POLICY, policy_hmac_secret="not-the-secret")
    with pytest.raises(PolicyError):
        Detector("not json")
    assert issubclass(PolicyError, ValueError)


def test_sealing_lets_an_authored_policy_load():
    policy = json.dumps({"policy_name": "mine", "command_routes": ["/api/ping"]})
    with pytest.raises(PolicyError, match="sha256"):
        Detector(policy)

    sealed = seal_policy(policy, "s3cret")
    detector = Detector(sealed, policy_hmac_secret="s3cret")
    assert detector.policy_name == "mine"
    assert detector.policy_sha256 == json.loads(sealed)["sha256"]
    assert "mine" in repr(detector)


def test_replace_policy_keeps_the_old_one_on_failure(detector):
    edited = FLEET_POLICY.replace("fleet-tracking-v1", "fleet-tracking-v2")
    with pytest.raises(PolicyError):
        detector.replace_policy(seal_policy(edited))
    assert detector.policy_name == "fleet-tracking-v1"

    detector.replace_policy(seal_policy(edited, FLEET_SECRET))
    assert detector.policy_name == "fleet-tracking-v2"


def test_serialized_route_is_held_until_the_check_ends():
    policy = seal_policy(
        json.dumps({"policy_name": "serial", "serialized_routes": ["/api/credits/redeem"]})
    )
    detector = Detector(policy)

    def redeem():
        return detector.check_request("POST", "/api/credits/redeem")

    first = redeem()
    assert first.allowed
    second = redeem()
    assert second.blocking.layer == "race"
    assert second.blocking.disposition == "conflict"

    first.check_response(200, b"{}")
    with redeem() as third:
        assert third.allowed
        assert not redeem().allowed
    assert third.finished
    assert redeem().allowed


def test_a_check_cannot_be_finished_twice(detector):
    check = detector.check_request("GET", "/health")
    check.check_response(200)
    with pytest.raises(RuntimeError, match="already finished"):
        check.check_response(200)
    check.release()


def test_bad_arguments_raise_clear_errors(detector):
    with pytest.raises(ValueError, match="mode"):
        Detector(FLEET_POLICY, mode="block")
    with pytest.raises(ValueError, match="session_canary_key"):
        Detector(FLEET_POLICY, session_canary_key=b"short")
    with pytest.raises(TypeError, match="headers"):
        detector.check_request("GET", "/", headers=[("only-a-name",)])
    with pytest.raises(TypeError, match="query"):
        detector.check_request("GET", "/", query=[("n", 1)])
    with pytest.raises(TypeError):
        detector.check_request("GET", "/", body="text")


def test_one_detector_serves_many_threads(detector):
    errors = []

    def work(worker):
        try:
            for _ in range(200):
                check = detector.check_request(
                    "GET",
                    "/api/v1/units/AMBER-1/position",
                    headers=AMBER,
                    client_ip=f"192.0.2.{worker}",
                )
                assert check.allowed
                assert check.check_response(200, b'{"id":"AMBER-1"}').allowed
        except Exception as error:  # surfaced below; a thread cannot fail the test itself
            errors.append(error)

    threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []


def test_module_metadata():
    assert friendorfoe.__version__
    assert set(friendorfoe.__all__) <= set(dir(friendorfoe))


STEP_UP_KEY = b"python-test-step-up-key-32-bytes"
STEP_UP_POLICY = {
    "policy_name": "step-up",
    "principals": {
        "CERT-DISP-1": {"principal_id": "DISP-1", "scope": "N", "role": "dispatcher"}
    },
    "identity_headers": {
        "cert": ["X-Client-Cert"],
        "client_class": ["X-Client-Class"],
        "step_up_proof": ["X-Step-Up-Proof"],
    },
    "command_routes": ["/api/pay"],
    "behavioral_envelope": {
        "enabled": True,
        "console_only_roles": ["dispatcher"],
        "non_console_client_score": 40,
        "step_up_threshold": 30,
        "step_up_acr_values": ["urn:example:uv"],
        "step_up_proof_max_age_seconds": 90,
    },
}


def _b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


def _token(key=STEP_UP_KEY, **claims):
    """What a login service would sign for DISP-1 now, good for a minute."""
    now = int(time.time())
    payload = {"sub": "DISP-1", "acr": "urn:example:uv", "iat": now, "exp": now + 60, **claims}
    signing_input = b".".join(
        _b64url(json.dumps(part, separators=(",", ":")).encode())
        for part in ({"alg": "HS256", "typ": "JWT"}, payload)
    )
    signature = hmac.new(key, signing_input, hashlib.sha256).digest()
    return (signing_input + b"." + _b64url(signature)).decode()


def _proof(key=STEP_UP_KEY, **claims):
    return _token(key, fof_step_up=True, **claims)


def _as_dispatcher(detector, method, path, client_class="browser", proof=None, body=b""):
    headers = {"X-Client-Cert": "CERT-DISP-1", "X-Client-Class": client_class}
    if proof is not None:
        headers["X-Step-Up-Proof"] = proof
    return detector.check_request(
        method, path, headers=headers, body=body, client_ip="192.0.2.20"
    )


def _suspicious_session(**options):
    """A detector in which DISP-1's session already scores 40."""
    detector = Detector(seal_policy(json.dumps(STEP_UP_POLICY)), **options)
    read = _as_dispatcher(detector, "GET", "/api/notes", client_class="non_browser")
    assert read.allowed
    read.check_response(200, b"{}")
    return detector


def test_a_step_up_surfaces_with_what_the_host_needs_to_prompt():
    detector = _suspicious_session(step_up_secret=STEP_UP_KEY)

    check = _as_dispatcher(detector, "POST", "/api/notes")
    # Code that only looks at `allowed` still fails closed.
    assert not check.allowed
    finding = check.blocking
    assert finding.layer == "step_up"
    assert finding.disposition == "step_up"
    assert finding.reason == "step_up_required"
    assert finding.cwe is None
    assert finding.step_up.challenge is None
    assert finding.step_up.action == "POST /api/notes"
    assert finding.step_up.acr_values == ["urn:example:uv"]
    assert finding.step_up.max_age_seconds == 90
    assert "POST /api/notes" in repr(finding.step_up)

    pay = _as_dispatcher(detector, "POST", "/api/pay", body=b'{"amount":5}')
    step_up = pay.blocking.step_up
    assert pay.blocking.disposition == "step_up"
    assert step_up.challenge
    assert step_up.action == "POST /api/pay"
    assert pay.blocking.detail["challenge"] == step_up.challenge

    # An ordinary finding has no step-up fields.
    fleet = Detector(FLEET_POLICY, policy_hmac_secret=FLEET_SECRET)
    refused = fleet.check_request("GET", "/api/v1/units/BIRCH-1/position", headers=AMBER)
    assert refused.blocking.step_up is None


def test_a_retry_with_a_valid_proof_passes():
    detector = _suspicious_session(step_up_secret=STEP_UP_KEY.decode())

    def pay(proof=None):
        return _as_dispatcher(detector, "POST", "/api/pay", proof=proof, body=b'{"amount":5}')

    challenge = pay().blocking.step_up.challenge
    refused = [
        _proof(),  # names no challenge
        _proof(b"some-other-key-some-other-key-32", fof_challenge=challenge),
        _token(fof_challenge=challenge),  # an access token: no purpose claim
    ]
    for token in refused:
        assert pay(token).blocking.disposition == "step_up"

    bound = _proof(fof_challenge=challenge)
    retried = pay(bound)
    assert retried.allowed
    assert retried.check_response(200, b"{}").allowed
    # The approval was for one action, once.
    assert not pay(bound).allowed


def test_a_low_impact_write_passes_on_any_valid_proof():
    detector = _suspicious_session(step_up_secret=STEP_UP_KEY)
    assert not _as_dispatcher(detector, "POST", "/api/notes").allowed
    assert _as_dispatcher(detector, "POST", "/api/notes", proof=_proof()).allowed


def test_no_proof_passes_without_a_step_up_secret():
    detector = _suspicious_session()
    check = _as_dispatcher(detector, "POST", "/api/notes", proof=_proof())
    assert check.blocking.disposition == "step_up"
    with pytest.raises(ValueError, match="step_up_secret"):
        Detector(FLEET_POLICY, step_up_secret=b"")
    with pytest.raises(TypeError, match="step_up_secret"):
        Detector(FLEET_POLICY, step_up_secret=42)


def test_a_client_that_cannot_be_prompted_is_denied():
    detector = _suspicious_session(step_up_secret=STEP_UP_KEY)
    check = _as_dispatcher(detector, "POST", "/api/notes", client_class="non_browser")
    finding = check.blocking
    assert finding.layer == "step_up"
    assert finding.disposition == "deny"
    assert finding.reason == "step_up_unavailable"
    assert finding.step_up.challenge is None
    assert finding.step_up.action == "POST /api/notes"


def test_observing_reports_a_step_up_and_holds_nothing():
    detector = _suspicious_session(mode="observe", step_up_secret=STEP_UP_KEY)
    check = _as_dispatcher(detector, "POST", "/api/notes")
    assert check.allowed
    held = [f for f in check.observed if f.disposition == "step_up"]
    assert [f.reason for f in held] == ["step_up_required"]
    assert held[0].step_up is not None


def test_missing_caller_data_isolated_and_starter_policy_accepts_ordinary_lists():
    detector = Detector(seal_policy('{"policy_name":"starter"}'))
    with detector.check_request("GET", "/items") as first:
        assert first.ephemeral_session
        assert first.check_response(200, b"[1,2,3,4]").allowed
    with detector.check_request("GET", "/items") as second:
        assert second.session != first.session
    with detector.check_request("GET", "/items", client_ip="192.0.2.1") as tracked:
        assert not tracked.ephemeral_session


def test_readme_quick_start_and_buffered_wrapper_run():
    import subprocess
    import sys

    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")

    def run(section):
        code = readme.split(f"## {section}\n")[1].split("```python\n")[1].split("```")[0]
        return subprocess.check_output([sys.executable, "-c", code], text=True).strip()

    assert run("Try it").endswith("False sql_injection")
    assert run("Use") == "(200, b'[]')"


def test_published_contract():
    fixture = json.loads((FIXTURES / "contract-v060.json").read_text())
    for case in fixture["cases"]:
        detector = Detector(json.dumps(fixture["policy"]))
        assert detector.mode == "enforce"
        assert detector.policy_sha256 == fixture["policy"]["sha256"]
        with detector.check_request(
            "GET", "/orders", query=case["query"], headers={"X-Client-Cert": "A"}
        ) as check:
            assert check.principal_id == "alice"
            phase, hit = "request", check.blocking
            if not hit:
                phase = "response"
                hit = check.check_response(200, case["response"].encode()).blocking
            decision = "allow"
            if hit:
                decision = f"{phase} {hit.layer} {hit.disposition} {hit.reason}"
            assert decision == case["decision"]
