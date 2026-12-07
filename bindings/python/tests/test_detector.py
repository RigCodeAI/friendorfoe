"""The Python binding end to end, against the fleet fixture policy."""

import json
import threading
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
    assert check.blocking.reason == "sqli_turn0_invariant"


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
