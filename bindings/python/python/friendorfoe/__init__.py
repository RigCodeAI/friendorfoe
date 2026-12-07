"""Tell good actors from bad ones, whether human or agent.

Detection for HTTP traffic that runs inside your process. Give a
:class:`Detector` each request, then the upstream response, and it returns
findings: what it saw, which layer saw it, and whether it recommends refusing
or diverting the caller. It performs no I/O of its own.

    detector = Detector(policy_json)
    check = detector.check_request("GET", "/api/items", headers=request.headers)
    if not check.allowed:
        ...  # refuse: check.blocking says why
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
    __version__,
    seal_policy,
)

__all__ = [
    "Detector",
    "Finding",
    "PolicyError",
    "RequestCheck",
    "ResponseCheck",
    "__version__",
    "seal_policy",
]
