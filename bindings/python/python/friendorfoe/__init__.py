"""Tell good actors from bad ones, whether human or agent.

Detection for HTTP traffic that runs inside your process. Give a
:class:`Detector` each request, then the upstream response, and it returns
findings: what it saw, which layer saw it, and whether it recommends refusing
the caller, diverting it, or asking the person to prove they are present. It
performs no I/O of its own.

    detector = Detector(policy_json)
    check = detector.check_request("GET", "/api/items", headers=request.headers)
    if not check.allowed:
        if check.blocking.disposition == "step_up":
            ...  # prompt the person: check.blocking.step_up says for what
        ...  # otherwise refuse: check.blocking says why
    response = check.check_response(upstream.status_code, upstream.content)
    if not response.allowed:
        ...  # withhold the response
"""

from ._native import (
    Detector,
    Finding,
    PolicyError,
    RequestCheck,
    ResponseCheck,
    StepUp,
    __version__,
    seal_policy,
)

__all__ = [
    "Detector",
    "Finding",
    "PolicyError",
    "RequestCheck",
    "ResponseCheck",
    "StepUp",
    "__version__",
    "seal_policy",
]
