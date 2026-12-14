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
    "StepUp",
    "__version__",
    "seal_policy",
]

_Text = Union[str, bytes]
_Pairs = Union[Mapping[str, str], Mapping[bytes, bytes], Iterable[tuple[_Text, _Text]]]

class PolicyError(ValueError):
    """A policy bundle failed to parse or verify."""

@final
class StepUp:
    """What to show the person, and what the proof must contain, when a
    finding's disposition is ``"step_up"``.

    Have your login service verify the person, then retry the identical
    request with the proof it signs in the header the policy names in
    ``identity_headers.step_up_proof``. The proof is an HS256 token with
    ``fof_step_up: true``, ``sub`` (the caller's principal id), ``iat`` and
    ``exp`` no more than :attr:`max_age_seconds` apart, an ``acr`` from
    :attr:`acr_values` when any are listed, and ``fof_challenge`` set to
    :attr:`challenge` when there is one.
    """

    @property
    def challenge(self) -> Optional[str]:
        """Id the proof must name in ``fof_challenge``. It stands for this one
        action and works once. ``None`` when any valid proof will do."""
    @property
    def action(self) -> str:
        """The action being approved, as ``"METHOD /path"``."""
    @property
    def acr_values(self) -> list[str]:
        """The ``acr`` values the proof may carry; empty accepts any."""
    @property
    def max_age_seconds(self) -> int:
        """Longest the proof may live, in seconds, and how long the challenge
        stays answerable."""

@final
class Finding:
    """One detection result."""

    @property
    def layer(self) -> str:
        """The layer that fired, e.g. ``"invariant"`` or ``"egress"``."""
    @property
    def disposition(self) -> Literal["deny", "divert", "conflict", "step_up"]:
        """What the engine recommends.

        ``"step_up"`` is not a refusal: hold the request, ask the person to
        verify themselves (see :attr:`step_up`) and let the client retry with
        the proof. Code that refuses on every blocking finding still fails
        closed, but never offers the prompt; handle ``"step_up"`` explicitly.
        """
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
    @property
    def step_up(self) -> Optional[StepUp]:
        """Set on a ``"step_up"`` finding, and on the ``step_up_unavailable``
        deny a caller gets when it cannot be prompted (there without a
        challenge, and only to say what was wanted). Otherwise ``None``."""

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
    def blocking(self) -> Optional[Finding]:
        """The finding that stops this request, or holds it for a step-up
        (``disposition == "step_up"``), or ``None``."""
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
    def ephemeral_session(self) -> bool:
        """True when a missing caller identity and address prevent session history."""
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
        step_up_secret: Optional[_Text] = None,
    ) -> "Detector":
        """``step_up_secret`` is the key your login service signs step-up
        proofs with (HS256). Without it no proof verifies, so a ``"step_up"``
        can be asked for but never passed."""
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
