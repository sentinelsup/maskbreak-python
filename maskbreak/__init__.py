"""
Maskbreak Python SDK for visitor checks at https://maskbreak.com/v1/evaluate.

Usage:
    from maskbreak import Sentinel, SentinelError
    s = Sentinel()  # reads MASKBREAK_API_KEY from the env
    try:
        result = s.evaluate(token=request.form.get("monocle"),
                            fingerprint_event_id=request.form.get("sentinel_fp"))
    except SentinelError:
        result = None  # no token, or the call failed: apply your fallback
    if result is not None and result.is_blocked:
        abort(403)
"""

import io
import json
import os
import re
import socket
import time
import warnings
from dataclasses import dataclass, field
from http import client
from typing import Any, Dict, List, Literal, Optional, TypedDict, Union, cast, get_args
from urllib import error, request

DEFAULT_ENDPOINT = "https://maskbreak.com"
DEFAULT_TIMEOUT = 5.0
__version__ = "0.7.0"

_ATTEMPT = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
SignupBrowser = Literal[
    "iphone_safari", "ios_safari", "ios_chrome", "ios_other", "android_chrome",
    "android_other", "chrome", "safari", "firefox", "other",
]
_SIGNUP_BROWSERS = get_args(SignupBrowser)


class SignupTiming(TypedDict):
    """Whole milliseconds from submission to sending the signup request."""

    browser: SignupBrowser
    waitMs: int


# Action labels recorded with a check. Reject unknown names before sending.
_EVENTS = ("login", "signup", "password_change", "verification", "logout", "account_change", "checkout", "account_recovery")
# Account events a server reports on its own, often with no page in front of it:
# the API records them without the visit's network token. A login and a signup
# are visits and still need the token.
_TOKENLESS_EVENTS = ("password_change", "verification", "logout", "account_change")
# Keyword, JSON name and allowed values.
_CHOICES = (
    ("event", "event", _EVENTS),
    ("reason", "reason", ("user", "forgot", "forced")),
    ("verification_type", "verificationType",
     ("email", "sms", "phone_call", "app", "push", "security_key", "captcha")),
    ("verified_event", "verifiedEvent", ("login", "signup", "password_change", "account_change")),
)
_MAX_SESSION_ID = 256


class MissingBrowserPartWarning(UserWarning):
    """A check was sent without ``fingerprint_event_id``, so it has no browser part.

    Shown once per process (0.4.0). Turn it off with
    ``Sentinel(warn_missing_browser_part=False)``, or with the warnings filter
    ``warnings.filterwarnings("ignore", category=MissingBrowserPartWarning)``.
    """


# Checks that arrive without the browser part (the dashboard's
# missing_device) are a broken integration that is easy to miss. Never carries
# the key or anything about the visitor.
_MISSING_BROWSER_PART = (
    "Sentinel: a check was sent without fingerprint_event_id, so Maskbreak checks it without "
    "the browser part (device checks for automation, fake browsers and emulators are skipped): keep the script on "
    "the page with your form and forward its sentinel_fp field (or the fingerprintEventId "
    "from Sentinel.collect()) as fingerprint_event_id. Shown once per process; "
    "Sentinel(warn_missing_browser_part=False) turns it off."
)
_missing_browser_part_warned = False


def _warn_missing_browser_part() -> None:
    """Issue the missing-browser-part warning, the first time in this process only.

    warnings.warn rather than logging: Python's own advice for a library is to
    warn when the calling application should change its code, which is the case
    here, and the warnings filters (and Django's captureWarnings) already route
    it. stacklevel=3 names the line that called evaluate().
    """
    global _missing_browser_part_warned
    if _missing_browser_part_warned:
        return
    _missing_browser_part_warned = True
    warnings.warn(_MISSING_BROWSER_PART, MissingBrowserPartWarning, stacklevel=3)


def _given(value: Any) -> bool:
    """A field is sent only when given: None and "" stay out of the request."""
    return value is not None and not (isinstance(value, str) and value == "")


# Visitors control the token. Match JavaScript's trim() when checking for a
# blank value. Python's str.strip() misses U+FEFF and also strips U+001C-U+001F
# and U+0085, which the API reads as tokens.
_JS_WHITESPACE = (
    "\u0009\u000a\u000b\u000c\u000d\u0020\u00a0\u1680"
    "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000\ufeff"
)


def _blank_token(value: Any) -> bool:
    """True for a token the API reads as no token: a string of whitespace only."""
    return isinstance(value, str) and value.strip(_JS_WHITESPACE) == ""


class _Reader(io.RawIOBase):
    """Reads until one fixed time. A socket starts its own limit again with every byte."""

    def __init__(self, sock: Any, ends: float) -> None:
        self._sock, self._ends, self._raw = sock, ends, sock.makefile("rb", buffering=0)

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> Optional[int]:
        left = self._ends - time.monotonic()
        if left <= 0:
            raise socket.timeout("timed out")
        self._sock.settimeout(left)
        return cast(Optional[int], self._raw.readinto(buffer))

    def close(self) -> None:
        self._raw.close()
        super().close()


class _Limited(request.HTTPSHandler, request.HTTPHandler):
    """Opens connections whose whole answer has to be here by one fixed time."""

    def __init__(self, ends: float) -> None:
        super().__init__()
        self._ends = ends

    def _open(self, kind: Any, req: Any, **options: Any) -> Any:
        ends = self._ends

        class Response(client.HTTPResponse):
            def __init__(self, sock: Any, *args: Any, **kwargs: Any) -> None:
                super().__init__(sock, *args, **kwargs)
                self.fp.close()
                self.fp = io.BufferedReader(_Reader(sock, ends))

        return self.do_open(type("Connection", (kind,), {"response_class": Response}), req, **options)

    def http_open(self, req: Any) -> Any:
        return self._open(client.HTTPConnection, req)

    def https_open(self, req: Any) -> Any:
        return self._open(client.HTTPSConnection, req, context=getattr(self, "_context", None))


class _NoRedirect(request.HTTPRedirectHandler):
    """Do not forward API credentials or replay calls at a redirect target."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class SentinelError(Exception):
    """Raised on any Maskbreak API or transport failure, and (since 0.4.0) for an
    evaluate() input the API would ignore or misread."""

    def __init__(
        self,
        message: str,
        status: Optional[int] = None,
        body: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.body = body or {}


@dataclass
class EvaluateResult:
    """Structured response from /v1/evaluate."""

    decision: Optional[str] = None
    # Deprecated: leaves the API on 2027-03-31. Use decision and reasons.
    risk_score: Optional[int] = None
    ip: Optional[str] = None
    country: Optional[str] = None
    network: Dict[str, Any] = field(default_factory=dict)
    device: Dict[str, Any] = field(default_factory=dict)
    reasons: list = field(default_factory=list)
    # Check email["disposable"] for a burner domain. Scores appear only in historical responses.
    email: Optional[Dict[str, Any]] = None
    decision_source: Optional[str] = None
    engine_decision: Optional[str] = None
    test: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)
    # Set by the client: Sentinel(allow_test_results=True) for your own test runs
    # lets is_blocked and is_suspicious follow the decision of a fixture answer.
    allow_test_results: bool = field(default=False, repr=False)
    # Account network when account_id was sent with a live key.
    account: Optional[Dict[str, Any]] = None
    # Historical provider responses. Keep field order for positional callers.
    account_takeover: Optional[Dict[str, Any]] = None
    account_event: Optional[Dict[str, Any]] = None
    phone: Optional[Dict[str, Any]] = None
    # Present when a recognised tz= was sent and the address's country is known.
    timezone: Optional[Dict[str, Any]] = None
    # True when the network part was unavailable (no token, or one that could
    # not be read): the decision then says nothing about the visitor's network.
    degraded: bool = False
    # True when the public sk_test_sandbox key answered / on sample answers.
    sandbox: bool = False
    sample: bool = False
    # "ok" | "unavailable" | "not_sent": whether the browser part was usable.
    device_evidence: Optional[str] = None
    # How old the evidence was: {network_age_s, device_age_s, device_replayed}.
    evidence: Optional[Dict[str, Any]] = None
    # Your rules and pins: present when they matched this check.
    rule_matched: Optional[List[str]] = None
    exception_matched: Optional[List[str]] = None
    evaluated_in_ms: Optional[int] = None
    # Matched agent and the evidence behind the match.
    agent: Optional[Dict[str, Any]] = None

    @property
    def is_suspicious(self) -> bool:
        """True if the decision is anything other than 'allow', and (since 0.4.2)
        for any fixture answer unless the client was created with
        allow_test_results=True, as in is_blocked: a visitor can type a public
        test token such as test_clean into your form field and get an allow back."""
        if self.is_fixture and not self.allow_test_results:
            return True
        return self.decision is not None and self.decision != "allow"

    @property
    def is_fixture(self) -> bool:
        """True for a test-token, test-key, sandbox or sample answer.

        Such an answer describes a pretend visitor, never this one: the fixed
        test tokens are public, so a visitor can type one into your form field.
        Never let it authorize a real action.
        """
        return bool(self.test or self.sample or self.sandbox or self.raw.get("test")
                    or self.raw.get("sample") or self.raw.get("sandbox"))

    @property
    def antidetect_product(self) -> Optional[str]:
        """Matched antidetect browser name (e.g. 'AdsPower', 'GoLogin', 'Dolphin Anty') when identified."""
        val = self.device.get("antidetect_product") if isinstance(self.device, dict) else None
        return str(val) if isinstance(val, str) and val else None

    @property
    def antidetect_confidence(self) -> Optional[str]:
        """Confidence for antidetect_product ('confirmed' or 'likely') when present."""
        val = self.device.get("antidetect_confidence") if isinstance(self.device, dict) else None
        return str(val) if isinstance(val, str) and val else None

    @property
    def antidetect_label(self) -> Optional[str]:
        """Human-readable antidetect summary (e.g. 'Antidetect browser \"AdsPower\" detected') when present."""
        val = self.device.get("antidetect_label") if isinstance(self.device, dict) else None
        return str(val) if isinstance(val, str) and val else None

    @property
    def automation_tool(self) -> Optional[str]:
        """Matched automation framework (e.g. 'Playwright / Patchright', 'Nodriver') when identified."""
        val = self.device.get("automation_tool") if isinstance(self.device, dict) else None
        return str(val) if isinstance(val, str) and val else None

    @property
    def probe_signals(self) -> List[str]:
        """List of triggered antidetect/stealth probe signal codes when present."""
        val = self.device.get("probe_signals") if isinstance(self.device, dict) else None
        return [str(s) for s in val if isinstance(s, str)] if isinstance(val, list) else []

    @property
    def cross_browser(self) -> Optional[Dict[str, Any]]:
        """Advisory browser comparison with a temporary reference when available."""
        val = self.device.get("cross_browser") if isinstance(self.device, dict) else None
        return val if isinstance(val, dict) else None

    @property
    def mask_id(self) -> Optional[str]:
        """Advisory Mask ID scoped to one workspace, project and HTTPS origin."""
        val = self.device.get("mask_id") if isinstance(self.device, dict) else None
        return val if isinstance(val, str) and re.fullmatch(r"mid_[A-Za-z0-9_-]{22}", val) else None

    @property
    def mask_id_basis(self) -> Optional[Literal["graphics", "browser"]]:
        """An ID from graphics can match across browsers. The fallback is browser-specific."""
        val = self.device.get("mask_id_basis") if isinstance(self.device, dict) else None
        return val if val in ("graphics", "browser") else None

    @property
    def mask_id_exact(self) -> Optional[bool]:
        """True when the ID stands for one computer or phone, whichever browser it uses.
        False when similar devices can share it."""
        val = self.device.get("mask_id_exact") if isinstance(self.device, dict) else None
        return val if isinstance(val, bool) else None

    @property
    def mask_id_browsers(self) -> List[str]:
        """Browsers and antidetect browsers seen on this device in the past 90 days, with an exact ID only."""
        val = self.device.get("mask_id_browsers") if isinstance(self.device, dict) else None
        return [name for name in val if isinstance(name, str)] if isinstance(val, list) else []

    @property
    def mask_id_times_seen(self) -> Optional[int]:
        """Distinct verified visits with this Mask ID in the past 90 days, including this visit."""
        val = self.device.get("mask_id_times_seen") if isinstance(self.device, dict) else None
        return val if type(val) is int and val > 0 else None

    @property
    def is_blocked(self) -> bool:
        """True for a block, and (since 0.3.0) for any fixture answer unless the
        client was created with allow_test_results=True."""
        if self.is_fixture and not self.allow_test_results:
            return True
        return self.decision == "block"


class SetupWebsite(TypedDict):
    """The website the first complete check came from."""

    confirmed: bool
    origin: Optional[str]


class _PageReport(TypedDict):
    origin: str
    at: str


class SetupScriptSeen(_PageReport, total=False):
    """An unverified page report for an independently confirmed website."""

    verified: Literal[False]


class WorkspaceVerification(TypedDict):
    scope: Literal["workspace"]
    state: Literal["unscoped", "stale"]


class FormVerification(TypedDict):
    scope: Literal["form"]
    state: Literal["pending", "stale", "incomplete", "verified"]
    project_id: Optional[int]
    event: Optional[Literal["signup", "login", "checkout"]]
    origin: Optional[str]


class _SetupScope(TypedDict, total=False):
    verification: Union[WorkspaceVerification, FormVerification]


class SetupStatus(_SetupScope):
    """The answer of ``GET /v1/setup`` (:meth:`Sentinel.setup_status`, since 0.4.0).

    ``status`` is what the latest check showed: waiting (no recent match or past workspace success), complete
    (both parts, live key), missing_network (no network token),
    network_unavailable (a token that could not be read), missing_device (no
    device check result), device_unavailable (a result that could not be
    read), test_mode (a test token, or the test key without both parts),
    test_complete (the test key with both parts: swap in the live key),
    ip_restricted (refused by your allowed server addresses), rate_limited
    (refused by an hourly limit; no account has one since 2026-10-29),
    monthly_quota_exceeded (this month's checks are used up, since 2026-10-27)
    or request_failed (the call failed, for example an invalid token).
    """

    status: Literal["waiting", "complete", "missing_network", "network_unavailable",
                    "missing_device", "device_unavailable", "test_mode", "test_complete",
                    "ip_restricted", "rate_limited", "monthly_quota_exceeded",
                    "request_failed"]
    # A form needs a complete latest matching live check within seven days.
    # Workspace history counts any complete live check, however old.
    complete: bool
    message: str                # what the latest check showed, in words
    next_step: Optional[str]    # what to do next, or None
    last_check_at: Optional[str]     # ISO 8601
    complete_checks: int        # last 48 matching live checks in seven days, or workspace lifetime total
    last_complete_at: Optional[str]  # ISO 8601
    website: SetupWebsite
    script_seen: Optional[SetupScriptSeen]
    site_id: Optional[str]
    key_type: Literal["live", "test"]  # which key made the call
    docs: str                   # a link to the setup guide


class Sentinel:
    """Maskbreak API client. Pass an API key from https://maskbreak.com/dashboard."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        endpoint: str = DEFAULT_ENDPOINT,
        timeout: float = DEFAULT_TIMEOUT,
        allow_test_results: bool = False,
        warn_missing_browser_part: bool = True,
    ) -> None:
        # MASKBREAK_API_KEY is the name every doc surface uses. SENTINEL_KEY
        # and SENTINEL_API_KEY are older names, still read so existing installs
        # keep working; the first non-empty one wins.
        api_key = (
            api_key
            or os.environ.get("MASKBREAK_API_KEY")
            or os.environ.get("SENTINEL_KEY")
            or os.environ.get("SENTINEL_API_KEY")
        )
        if not api_key or not isinstance(api_key, str):
            raise SentinelError(
                "Sentinel: api_key is required. "
                "Pass it explicitly or set MASKBREAK_API_KEY "
                "(the older SENTINEL_KEY still works). "
                "Get one free at https://maskbreak.com/signup"
            )
        # Trimmed (a key read from a file or a secret ends in a line break more
        # often than not), and never echoed: a line break left in made
        # http.client raise an error quoting the whole Authorization header,
        # and the README's handlers log the error text (0.3.0).
        api_key = api_key.strip()
        if not api_key or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in api_key):
            raise SentinelError(
                "Sentinel: the API key is empty or contains a space, a line break "
                "or another control character. Copy it again from the dashboard "
                "(Settings, API keys)."
            )
        self.api_key = api_key
        self.endpoint = endpoint.rstrip("/")
        self.timeout = timeout
        self.allow_test_results = allow_test_results is True
        # A check sent without fingerprint_event_id gets one MissingBrowserPartWarning
        # per process (0.4.0); False turns it off.
        self.warn_missing_browser_part = warn_missing_browser_part is not False

    def _request(
        self,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Shared transport: auth header, timeout, JSON parsing, error mapping."""
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = request.Request(
            f"{self.endpoint}{path}",
            data=body,
            method="POST" if payload is not None else "GET",
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
                "User-Agent": f"maskbreak-python/{__version__}",
            },
        )

        try:
            limited = _Limited(time.monotonic() + self.timeout)
            with request.build_opener(_NoRedirect(), limited).open(req, timeout=self.timeout) as resp:
                try:
                    data = json.loads(resp.read().decode("utf-8"))
                except (ValueError, UnicodeError):
                    raise SentinelError("Sentinel: invalid JSON response", status=resp.status) from None
                if not isinstance(data, dict):
                    raise SentinelError("Sentinel: expected a JSON object", status=resp.status)
                return data
        except SentinelError:
            raise
        except error.HTTPError as e:
            try:
                with e:
                    err_body = json.loads(e.read().decode("utf-8"))
                if not isinstance(err_body, dict):
                    raise ValueError("Expected an object")
            except (OSError, ValueError, TypeError, UnicodeError, client.HTTPException):
                raise SentinelError(
                    f"Sentinel: API returned {e.code} with an unreadable error response", status=e.code
                ) from None
            msg = err_body.get("error")
            raise SentinelError(
                f"Sentinel: API returned {e.code}"
                + (f" — {msg}" if msg else ""),
                status=e.code,
                body=err_body,
            ) from None
        except error.URLError as e:
            if isinstance(e.reason, socket.timeout):
                raise SentinelError(f"Sentinel: request timed out after {self.timeout}s") from None
            raise SentinelError(f"Sentinel: network error — {self._scrub(e.reason)}") from None
        except socket.timeout:
            raise SentinelError(f"Sentinel: request timed out after {self.timeout}s") from None
        except Exception as e:
            raise SentinelError(f"Sentinel: unexpected error — {self._scrub(e)}") from None

    def _scrub(self, value: Any) -> str:
        """The text of an error with the API key taken out."""
        text = str(value)
        return text.replace(self.api_key, "[api key]") if self.api_key else text

    def evaluate(
        self,
        token: Optional[str] = None,
        fingerprint_event_id: Optional[str] = None,
        account_id: Optional[Union[str, int]] = None,
        email: Optional[str] = None,
        *,
        tz: Optional[str] = None,
        phone: Optional[str] = None,
        event: Optional[str] = None,
        login_succeeded: Optional[bool] = None,
        succeeded: Optional[bool] = None,
        session_id: Optional[Union[str, int]] = None,
        user_agent: Optional[str] = None,
        agent_request: Optional[Dict[str, str]] = None,
        record_agent: Optional[bool] = None,
        ip: Optional[str] = None,
        reason: Optional[str] = None,
        verification_type: Optional[str] = None,
        verified_event: Optional[str] = None,
        browser_probe: Optional[str] = None,
        project_id: Optional[int] = None,
        site_id: Optional[str] = None,
        attempt_id: Optional[str] = None,
        signup_timing: Optional[SignupTiming] = None,
    ) -> EvaluateResult:
        """Evaluate a visitor session for fraud signals.

        Every argument but ``token`` is optional and sent (under the API's
        camelCase name) only when given: None and "" stay out of the request.
        The keyword-only arguments are new in 0.4.0.

        Args:
            token: Sentinel client-side token from the frontend SDK. Required,
                except for the account events password_change, verification,
                logout and account_change (0.4.0). A token that is only
                whitespace counts as missing, as the API reads it (0.4.2).
            fingerprint_event_id: The result of the device check (sentinel_fp in a form).
                Without it the check has no browser part, and the SDK warns once
                (see ``warn_missing_browser_part``).
            account_id: Optional account/user id, from your server-side session
                (never a form field) — enables multi-accounting detection
                (device.linked_accounts / device.multi_account) and, with a live
                key, the ``account`` object (account network).
            email: Optional signup email for the disposable-domain check
                (``email.disposable``).
            attempt_id: Registered UUID v4 for this signup, login or checkout.
            signup_timing: Optional signup form timing with browser and waitMs.
            tz: The visitor's IANA time zone (``tz`` from Sentinel.collect(), or
                the form's sentinel_tz field). Adds ``timezone`` when recognised.
            phone: Deprecated. Accepted for compatibility and never sent.
            event: Action label recorded with the check. Read case-insensitively.
            login_succeeded: With event "login": whether the password (or other
                credential) was right. Send failed attempts too.
            succeeded: Outcome of a login, password change or verification.
                Takes precedence over login_succeeded.
            session_id: Optional session identifier forwarded for compatibility
                (a string or an int, at most 256 characters).
            user_agent: The visitor's User-Agent header as your server received it.
            agent_request: Original host, signatureAgent, signatureInput and
                signature, optionally method and path, all strings.
            record_agent: Count and record an otherwise silent tokenless agent match.
            ip: Visitor IP forwarded for compatibility. Does not determine the network verdict.
            reason: Password-change reason forwarded for compatibility ("user", "forgot" or "forced").
            verification_type: Verification method forwarded for compatibility
                ("email", "sms", "phone_call", "app", "push", "security_key" or "captcha").
            verified_event: Verified action forwarded for compatibility
                ("login", "signup", "password_change" or "account_change").

        Returns:
            EvaluateResult with decision, reasons, network and device.

        Raises:
            SentinelError: on a missing, empty or whitespace-only token
                (outside the four account events), a value the API would ignore
                or misread (an unknown event, a non-bool login_succeeded, ...;
                nothing is sent then), network failure, timeout, a non-2xx
                response, or a response without a valid decision.
        """
        choices = {"event": event, "reason": reason, "verification_type": verification_type,
                   "verified_event": verified_event}
        picked: Dict[str, str] = {}
        for keyword, name, allowed in _CHOICES:
            value = choices[keyword]
            if not _given(value):
                continue
            norm = value.strip().lower() if isinstance(value, str) else None
            if norm is None or norm not in allowed:
                raise SentinelError(
                    f"Sentinel.evaluate: {keyword} must be one of {', '.join(allowed)}."
                )
            picked[name] = norm

        account_event = picked.get("event") in _TOKENLESS_EVENTS
        if _blank_token(token):
            token = None  # the API reads it as no token; a real token is sent unchanged
        if not _given(token) and not account_event:
            raise SentinelError(
                "Sentinel.evaluate: token (client-side Sentinel token) is required "
                "(only the account events password_change, verification, logout and "
                "account_change can be sent without it)"
            )
        if _given(token) and not isinstance(token, str):
            raise SentinelError("Sentinel.evaluate: token (client-side Sentinel token) must be a string")

        payload: Dict[str, Any] = {}
        if _given(token):
            payload["token"] = token
        if fingerprint_event_id:
            payload["fingerprintEventId"] = fingerprint_event_id
        if _given(account_id):
            payload["accountId"] = account_id
        if email:
            payload["email"] = email
        # Retain legacy validation without sending phone numbers.
        if _given(phone) and not isinstance(phone, str):
            raise SentinelError("Sentinel.evaluate: phone must be a string.")
        for keyword, name, text in (("tz", "tz", tz),
                                    ("user_agent", "userAgent", user_agent), ("ip", "ip", ip),
                                    ("browser_probe", "browserProbe", browser_probe),
                                    ("site_id", "siteId", site_id)):
            if not _given(text):
                continue
            if not isinstance(text, str):
                raise SentinelError(f"Sentinel.evaluate: {keyword} must be a string.")
            payload[name] = text
        if _given(agent_request):
            if not isinstance(agent_request, dict):
                raise SentinelError("Sentinel.evaluate: agent_request must be a dictionary.")
            # Copy only Web Bot Auth components, never cookies or authorization headers.
            request_fields = {}
            for name in ("host", "signatureAgent", "signatureInput", "signature", "method", "path"):
                component = agent_request.get(name)
                if name in ("method", "path") and not _given(component):
                    continue
                if not isinstance(component, str) or not component.strip() or "\r" in component or "\n" in component:
                    raise SentinelError(f"Sentinel.evaluate: agent_request.{name} must be a non-empty, single-line string.")
                request_fields[name] = component
            payload["agentRequest"] = request_fields
        if _given(attempt_id):
            if (not isinstance(attempt_id, str) or not _ATTEMPT.fullmatch(attempt_id) or
                    picked.get("event") not in ("signup", "login", "checkout")):
                raise SentinelError("Sentinel.evaluate: attempt_id requires a registered UUID v4 and its signup, login or checkout event.")
            payload["attemptId"] = attempt_id
        if _given(signup_timing):
            browser = signup_timing.get("browser") if isinstance(signup_timing, dict) else None
            wait_ms = signup_timing.get("waitMs") if isinstance(signup_timing, dict) else None
            if (picked.get("event") != "signup" or browser not in _SIGNUP_BROWSERS or
                    not isinstance(wait_ms, int) or isinstance(wait_ms, bool) or not 0 <= wait_ms <= 9007199254740991):
                raise SentinelError("Sentinel.evaluate: signup_timing requires a signup event, browser family and nonnegative integer waitMs.")
            payload["signupTiming"] = {"browser": browser, "waitMs": wait_ms}
        if _given(project_id):
            if not isinstance(project_id, int) or isinstance(project_id, bool) or project_id < 1:
                raise SentinelError("Sentinel.evaluate: project_id must be a positive integer.")
            payload["projectId"] = project_id
        if "event" in picked:
            payload["event"] = picked["event"]
        for keyword, name, flag in (("login_succeeded", "loginSucceeded", login_succeeded),
                                    ("succeeded", "succeeded", succeeded),
                                    ("record_agent", "recordAgent", record_agent)):
            if not _given(flag):
                continue
            if not isinstance(flag, bool):
                raise SentinelError(f"Sentinel.evaluate: {keyword} must be True or False.")
            payload[name] = flag
        if _given(session_id):
            if (not isinstance(session_id, (str, int)) or isinstance(session_id, bool)
                    or len(str(session_id).strip()) > _MAX_SESSION_ID):
                raise SentinelError(
                    f"Sentinel.evaluate: session_id must be a string or an int of at most "
                    f"{_MAX_SESSION_ID} characters; for a longer session value, send a shorter "
                    "ID for the session (a hash of it, for example)."
                )
            payload["sessionId"] = session_id
        payload.update(picked)

        # Account events may come from server code with no page in front of
        # them, and the fixed test_* tokens never carry a browser part; anything
        # else without it is a broken integration, said once.
        if (self.warn_missing_browser_part and not account_event and not fingerprint_event_id
                and not (isinstance(token, str) and token.startswith("test_"))):
            _warn_missing_browser_part()

        data = self._request("/v1/evaluate", payload)
        if data.get("decision") not in ("allow", "review", "block"):
            raise SentinelError("Sentinel: invalid or missing evaluation decision", body=data)

        return EvaluateResult(
            decision=data.get("decision"),
            risk_score=data.get("risk_score"),
            ip=data.get("ip"),
            country=data.get("country"),
            network=data.get("network") or {},
            device=data.get("device") or {},
            agent=data.get("agent"),
            reasons=data.get("reasons") or [],
            email=data.get("email"),
            decision_source=data.get("decision_source"),
            engine_decision=data.get("engine_decision"),
            test=bool(data.get("test")),
            raw=data,
            allow_test_results=self.allow_test_results,
            account=data.get("account"),
            account_takeover=data.get("account_takeover"),
            account_event=data.get("account_event"),
            phone=data.get("phone"),
            timezone=data.get("timezone"),
            degraded=bool(data.get("degraded")),
            sandbox=bool(data.get("sandbox")),
            sample=bool(data.get("sample")),
            device_evidence=data.get("device_evidence"),
            evidence=data.get("evidence"),
            rule_matched=data.get("rule_matched"),
            exception_matched=data.get("exception_matched"),
            evaluated_in_ms=data.get("evaluated_in_ms"),
        )

    def setup_status(self) -> SetupStatus:
        """Whether your integration's checks arrive complete, and what to fix next.

        Wraps ``GET /v1/setup`` (since 0.4.0). A project key checks the latest
        matching live visit. A workspace key returns history across the workspace.

        Returns:
            The :class:`SetupStatus` dict, including any extra fields sent by the API.

        Raises:
            SentinelError: on network failure, timeout, or a non-2xx response.
        """
        return cast(SetupStatus, self._request("/v1/setup"))


__all__ = ["Sentinel", "SentinelError", "EvaluateResult", "MissingBrowserPartWarning",
           "SetupStatus", "__version__"]
