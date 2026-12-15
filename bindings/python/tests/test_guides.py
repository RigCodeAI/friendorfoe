"""Keep the README walkthrough executable against the local binding."""

import subprocess
import sys
from pathlib import Path


def test_shared_budget():
    root = Path(__file__).resolve().parents[3]
    output = subprocess.check_output(
        [sys.executable, str(root / "examples/shared_budget.py")], text=True
    )
    assert (
        output
        == """alice /customers/1 updated
bob /customers/2 updated
alice /customers/3 updated
bob /customers/4 task_mutations_exceeded
Customers updated: [1, 2, 3]
"""
    )
    assert f"```text\n{output}```" in (root / "README.md").read_text(encoding="utf8")


def test_orders_access_guide():
    from friendorfoe import Detector, seal_policy

    root = Path(__file__).resolve().parents[3]
    guide = (root / "docs/policy/access.md").read_text(encoding="utf8")
    policy = seal_policy(guide.split("```json\n", 1)[1].split("```", 1)[0])
    for mode in ("observe", "enforce"):
        detector = Detector(policy, mode=mode)
        calls = []
        findings = []
        for order in "ABC":
            with detector.check_request(
                "GET", f"/orders/{order}/details", headers={"X-Client-Cert": "demo"}
            ) as request:
                findings.extend(f.reason for f in request.observed)
                if not request.allowed:
                    findings.append(request.blocking.reason)
                    continue
                calls.append(order)
                body = b"[{},{}]" if order == "C" else b"[{}]"
                response = request.check_response(200, body)
                findings.extend(f.reason for f in response.observed)
                if not response.allowed:
                    findings.append(response.blocking.reason)
                assert response.allowed == (mode == "observe" or order != "C")
        assert calls == list("ABC" if mode == "observe" else "AC")
        assert findings == ["resource_scope_violation", "row_cap_exceeded"]


def test_paginated_export_guide():
    import json
    from friendorfoe import Detector, seal_policy

    root = Path(__file__).resolve().parents[3]
    guide = (root / "docs/policy/budgets.md").read_text(encoding="utf8")
    policy = seal_policy(guide.split("```json\n", 1)[1].split("```", 1)[0])
    for mode in ("observe", "enforce"):
        detector = Detector(policy, mode=mode)
        for ids in ((1, 2), (1, 2), (2, 3), (3, 4)):
            with detector.check_request(
                "GET", "/contacts", headers={"X-Client-Cert": "demo"}
            ) as request:
                assert request.allowed and not request.observed
                body = json.dumps({"items": [{"id": n} for n in ids]}).encode()
                response = request.check_response(200, body)
                assert response.allowed == (mode == "observe" or 4 not in ids)
                findings = [f.reason for f in response.observed]
                if not response.allowed:
                    findings.append(response.blocking.reason)
                assert findings == (["response_record_budget"] if 4 in ids else [])
