from collections.abc import Iterable, Mapping
from types import TracebackType
from typing import Any, Literal, Optional, Union, final

__version__: str
__all__ = [
    "Detector",
    "Finding",
    "PolicyError",
    "RequestCheck",
    "ResponseCheck",
    "__version__",
    "seal_policy",
]

_Text = Union[str, bytes]
_Pairs = Union[Mapping[str, str], Mapping[bytes, bytes], Iterable[tuple[_Text, _Text]]]

class PolicyError(ValueError):
    """A policy bundle failed to parse or verify."""

@final
class Finding:
    """One detection result."""

    @property
    def layer(self) -> str:
        """The layer that fired, e.g. ``"invariant"`` or ``"egress"``."""
    @property
    def disposition(self) -> Literal["deny", "divert", "conflict"]: ...
    @property
    def reason(self) -> str:
        """Stable label for what was seen."""
    @property
    def cwe(self) -> Optional[str]: ...
    @property
    def score(self) -> int:
        """The session's score after this finding."""
    @property
    def detail(self) -> dict[str, Any]:
        """Layer-specific evidence. Often empty."""

@final
class ResponseCheck:
    """Result of checking an upstream response."""

    @property
    def allowed(self) -> bool:
        """True when the response may be sent to the caller."""
    @property
    def blocking(self) -> Optional[Finding]: ...
    @property
    def observed(self) -> list[Finding]:
        """Findings that would have blocked had the detector been enforcing."""
    @property
    def body(self) -> Optional[bytes]:
        """Send this instead of the upstream body when not ``None``."""
    @property
    def canaries_planted(self) -> list[str]: ...
    @property
    def session_score(self) -> Optional[int]: ...

@final
class RequestCheck:
    """Result of :meth:`Detector.check_request`.

    On a route the policy serializes, an allowed request holds that route for
    its caller until :meth:`check_response` or :meth:`release` is called, or
    the object is garbage collected. Use it as a context manager to release it
    even when the upstream call raises.
    """

    @property
    def allowed(self) -> bool:
        """True when the request may be forwarded."""
    @property
    def blocking(self) -> Optional[Finding]: ...
    @property
    def observed(self) -> list[Finding]:
        """Findings that would have blocked had the detector been enforcing."""
    @property
    def principal_id(self) -> Optional[str]: ...
    @property
    def actor_class(self) -> str:
        """``"human"``, ``"agent"`` or another declared class."""
    @property
    def session(self) -> str:
        """Opaque identifier of the caller's session."""
    @property
    def finished(self) -> bool: ...
    def check_response(self, status: int, body: Optional[bytes] = None) -> ResponseCheck:
        """Show the engine the upstream response. May be called once."""
    def release(self) -> None:
        """Give up the check without a response. Safe to call more than once."""
    def __enter__(self) -> "RequestCheck": ...
    def __exit__(
        self,
        exc_type: Optional[type[BaseException]],
        exc: Optional[BaseException],
        traceback: Optional[TracebackType],
    ) -> bool: ...

@final
class Detector:
    """A detection engine with its policy, keys and mode fixed at construction.

    Safe to share between threads; the interpreter lock is released while a
    request or response is being checked.
    """

    def __new__(
        cls,
        policy: str,
        *,
        mode: Literal["enforce", "observe"] = "enforce",
        policy_hmac_secret: Optional[str] = None,
        policy_ed25519_public_key: Optional[str] = None,
        jwt_secret: Optional[_Text] = None,
        session_canary_key: Optional[_Text] = None,
        session_canary_prefix: str = "CANARY-SES-",
    ) -> "Detector": ...
    @property
    def mode(self) -> Literal["enforce", "observe"]: ...
    @property
    def policy_name(self) -> str: ...
    @property
    def policy_sha256(self) -> str: ...
    def replace_policy(self, policy: str) -> None:
        """Swap in a new policy, verified with the keys given at construction."""
    def check_request(
        self,
        method: str,
        path: str,
        *,
        query: Union[_Text, _Pairs, None] = None,
        headers: Optional[_Pairs] = None,
        body: Optional[bytes] = None,
        client_ip: str = "",
    ) -> RequestCheck:
        """Identify the caller and run every request-side layer.

        ``query`` is a raw query string or decoded pairs; ``path`` must not
        include it.
        """

def seal_policy(policy: str, hmac_secret: Optional[str] = None) -> str:
    """Fill in a policy's ``sha256`` digest and, given a secret, its ``hmac_sig``."""
