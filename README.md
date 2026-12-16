# Maskbreak Python SDK

Evaluate a browser visit from a Python service or look up a public IP. The client runs on the standard library and ships with type annotations.

**Python 3.8+ · Standard library** · [PyPI package](https://pypi.org/project/sentinelsup/) · [API reference](https://maskbreak.com/api)

## Install

```sh
pip install sentinelsup
```

[First visitor check](#quick-start) · [Flask signup guard](examples/flask_signup_guard.py) · [Test your integration](#testing) · [Integration guide](https://maskbreak.com/integrate.md)

## Quick start

Three steps give you the first complete check, one that carries both the
network token and the browser check. The Maskbreak dashboard's setup uses the
same names.

**1. Add the script to the page with your form**, and `class="monocle-enriched"`
to the `<form>` element itself. Obtain any required consent before running the script.

```html
<script async src="https://maskbreak.com/assets/sentinel.js"></script>

<form class="monocle-enriched" method="post" action="/signup">
  <!-- your fields; the script adds monocle, sentinel_fp, sentinel_probe and sentinel_tz -->
</form>
```

Your site sends a Content-Security-Policy header? A policy that does not list
Maskbreak's hosts blocks the script: helmet's default policy in Express does,
and so does any `default-src 'self'` policy. Add
[the list](https://maskbreak.com/integrate.md#content-security-policy) to it.
The hidden fields fill in a second or two after the page loads.

**2. Send the check from your server.** One field mapping, whichever way the
browser part sends it:

| Form field | `Sentinel.collect()` returns | Send to the API as |
|---|---|---|
| `monocle` (network token) | `token` | `token` |
| `sentinel_fp` (browser check) | `fingerprintEventId` | `fingerprintEventId` (`fingerprint_event_id=` in `evaluate()`) |
| `sentinel_probe` (browser evidence for Mask ID) | `browserProbe` | `browserProbe` (`browser_probe=` in `evaluate()`) |
| `sentinel_tz` (time zone) | `tz` | `tz` (optional; `tz=` in `evaluate()` since 0.4.0) |

Start in watch mode: every submission is checked and logged, a submission with
a missing field included (the dashboard then says which half did not arrive),
and nobody is blocked. `evaluate()` will not send a request without the network
token, so the quick start reports those submissions over plain HTTP:

```python
import json
import os
import urllib.request

from flask import Flask, abort, request
from sentinel import Sentinel

app = Flask(__name__)
sentinel = Sentinel()  # reads MASKBREAK_API_KEY from the environment

# Start in watch mode: log Maskbreak's answer and let everyone through.
# When Events look right, set MASKBREAK_MODE=enforce and redeploy.
MODE = os.environ.get("MASKBREAK_MODE") or "watch"


def report_without_token(fields):
    """evaluate() refuses to send without the network token. In watch mode a
    submission without it is reported anyway, so the dashboard can say so."""
    req = urllib.request.Request(
        "https://maskbreak.com/v1/evaluate",
        data=json.dumps({k: v for k, v in fields.items() if v}).encode(),
        headers={"Authorization": "Bearer " + os.environ["MASKBREAK_API_KEY"],
                 "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as response:
        return json.load(response)


def maskbreak_check(data, action):
    """Return (decision, reasons); decision is None when there is no answer,
    and "unchecked" when the action may continue at the monthly limit."""
    # Form fields -> API names. Sentinel.collect() already uses the API names.
    token = data.get("token") or data.get("monocle")
    event_id = data.get("fingerprintEventId") or data.get("sentinel_fp")
    probe = data.get("browserProbe") or data.get("sentinel_probe")
    tz = data.get("tz") or data.get("sentinel_tz")
    try:
        if token:
            result = sentinel.evaluate(token=token, fingerprint_event_id=event_id, browser_probe=probe, tz=tz)
            if result.is_fixture:  # a test or sample answer: anyone can send a test token
                return None, "test answer, not a real visitor"
            if result.degraded:  # the network check could not run for it: no verdict either
                return None, "degraded answer, no network check"
            return result.decision, result.reasons
        if MODE != "enforce":
            raw = report_without_token({"fingerprintEventId": event_id, "browserProbe": probe, "tz": tz})
            return raw.get("decision"), raw.get("reasons")
        return None, "no network token"
    except Exception as e:  # SentinelError, or the plain HTTP call failing
        body = getattr(e, "body", None)
        if getattr(e, "status", None) == 429 and isinstance(body, dict) and body.get("code") == "monthly_quota_exceeded":
            verify = os.getenv("MASKBREAK_QUOTA_VERIFY_ACTIONS", "").split(",")
            return ("review" if action in map(str.strip, verify) else "unchecked"), "monthly_quota_exceeded"
        return None, str(e)


@app.route("/signup", methods=["POST"])
def signup():
    data = request.get_json(silent=True) or request.form
    decision, reasons = maskbreak_check(data, "signup")
    print("[maskbreak]", MODE, decision or "no answer", reasons)
    if MODE == "enforce" and decision not in ("allow", "unchecked"):
        abort(403 if decision == "block" else 409)
    ...  # watch mode, or an allow: your existing signup flow runs
```

**3. Submit your form once.** Run your app where you can open the page, on
your computer or on your site, and submit the form once. The first check then
appears in the dashboard (Integration tab and Events), and
[`sentinel.setup_status()`](#check-your-setup) says whether it arrived complete
and what to fix.

This is a handler fragment, not a complete signup implementation. Route `review`
to your verification/review flow; only `allow` is an approval. Keep API keys on
the server. An unavailable device layer or `raw["degraded"]` is not proof of a
clean visit; `degraded` describes the network layer only. The full enforce
policy (review, missing evidence, test and degraded answers) is in
[integrate.md](https://maskbreak.com/integrate.md).

Since v0.2.5, `Sentinel()` without a key reads `MASKBREAK_API_KEY`; the older
`SENTINEL_KEY` and `SENTINEL_API_KEY` names are still read as fallbacks.

## What's new

### 0.4.4

Use `checkout` or `account_recovery` as the event on a browser-backed check. The Events dashboard and CSV export can filter checks by these actions. Set the event from the handler processing the request.

### 0.4.2

- A `token` that is only whitespace (a space, a tab, a line break, U+00A0,
  U+FEFF) counts as missing: `evaluate()` raises `SentinelError`, as for no
  token, and nothing is sent. The API reads such a token as no token and
  answers a degraded allow, so a visitor who typed a space into the token field
  turned the refusal of a missing token into an allow. A real token is sent
  unchanged.
- The quick start's `maskbreak_check()` and the login example hold a degraded
  answer (`result.degraded`) in enforce mode, as
  [integrate.md](https://maskbreak.com/integrate.md) does: it had no network
  check.
- `result.is_suspicious` is `True` for a test, sandbox or sample answer, as
  `is_blocked` has been since 0.3.0. A visitor could type a public test token
  such as `test_clean` into your form field and get an allow, and
  `is_suspicious` read that answer as clean. A client made with
  `Sentinel(allow_test_results=True)` lets the decision decide, for your own
  test runs. `is_fixture` also reads `test` from `raw`, for an `EvaluateResult`
  you build yourself.

### 0.4.0 (2026-10-27)

- Added time zone and contact fields, plus sign-in outcomes for account linking.
- A value the API would ignore or misread (an `event` such as `"signin"`, a
  `login_succeeded` that is not `True` or `False`) raises `SentinelError`
  before anything is sent, instead of a check that quietly runs without it.
- A check sent without `fingerprint_event_id` issues one
  `MissingBrowserPartWarning` per process: such checks have no browser part.
  `Sentinel(warn_missing_browser_part=False)` turns it off.
- New `sentinel.setup_status()` (`GET /v1/setup`) says whether your checks
  arrive complete and what to fix.
- `EvaluateResult` gains `phone`,
  `timezone`, `degraded`, `sandbox`, `sample`, `device_evidence`, `evidence`,
  `rule_matched`, `exception_matched` and `evaluated_in_ms`.

Check the signup email against the disposable-domain feed (and, with email
and phone intelligence on, get the provider's score; Maskbreak never stores
the address), or look up an arbitrary IP with no browser token at all:

```python
result = sentinel.evaluate(token=tok, email=data["email"])
if result.raw.get("email", {}).get("disposable"):
    ...  # burner domain — decision is escalated allow → review

info = sentinel.lookup("185.220.101.34")  # GET /v1/lookup/{ip} — same key; its own monthly allowance (30x your checks)
print(info["verdict"])                   # 'allow' | 'review' | 'block'
print(info["signals"])                   # {'vpn': ..., 'proxied': ..., 'tor': ..., 'dch': ..., 'anon': ...}
```

An address lookup checks Tor exits and cloud servers only. It is not a visitor
check and does not stand in for the three steps above.

## What you get back

`evaluate()` returns an `EvaluateResult` dataclass. The type sketch below uses
Python 3.10+ annotation syntax for readability; the package minimum stays 3.8:

```python
@dataclass
class EvaluateResult:
    decision: str | None        # 'allow' | 'review' | 'block'
    risk_score: int | None      # 0..100
    ip: str | None
    country: str | None         # ISO-2
    network: dict               # {vpn, proxy, privacy_relay, datacenter, anonymous, tor, residential, service}
    device: dict                # antidetect (incl. antidetect_product/antidetect_label) / automation / emulator signals
    # Convenience properties on EvaluateResult:
    # result.antidetect_product     -> 'AdsPower' | 'GoLogin' | ... | None
    # result.antidetect_confidence  -> 'confirmed' | 'likely' | None
    # result.antidetect_label       -> 'Antidetect browser "AdsPower" detected' | None
    reasons: list[str]          # machine-readable codes
    email: dict | None          # {disposable: bool, ...} — present when you passed email=;
                                # with email and phone intelligence on, also checked/score/risk/signals
    account: dict | None        # the account network (since 0.3.1): present when you
                                # passed account_id= with a live key
    decision_source: str | None # 'rules' | 'exception' when your policy matched
    engine_decision: str | None # engine's own verdict when policy changed the decision
    test: bool                  # True for test-token / test-key calls
    raw: dict                   # full upstream response
    # Since 0.4.0:
    phone: dict | None             # phone=: {checked, score, risk, signals, ...} or {checked: False, why}
    timezone: dict | None          # tz=: {reported, country, matches_ip, checked}
    degraded: bool                 # True when the network part was unavailable (no or an unreadable token)
    sandbox: bool                  # True when the public sk_test_sandbox key answered
    sample: bool                   # True on GET /v1/evaluate/sample answers
    device_evidence: str | None    # 'ok' | 'unavailable' | 'not_sent'
    evidence: dict | None          # {network_age_s, device_age_s, device_replayed}
    rule_matched: list | None      # signals your rules matched
    exception_matched: list | None # pins that matched
    evaluated_in_ms: int | None

    is_suspicious: bool         # True for a non-null decision other than 'allow', or (since
                                # 0.4.2) for any fixture answer unless Sentinel(allow_test_results=True)
    is_fixture: bool            # True for a test-token, test-key, sandbox or sample answer
    is_blocked: bool            # True if decision == 'block', or (since 0.3.0) for any
                                # fixture answer unless Sentinel(allow_test_results=True)
```

Try the live sample (same shape, no key needed):

```bash
curl "https://maskbreak.com/v1/evaluate/sample?scenario=vpn"
```

Or use the [interactive playground](https://maskbreak.com/api#playground).

## Frontend setup

Add the Maskbreak SDK to the page with your form. One script loads **both**
layers — network (VPN/proxy/datacenter) and device (antidetect/bot/tampering):

```html
<script async src="https://maskbreak.com/assets/sentinel.js"></script>

<!-- class="monocle-enriched" on the form itself, never on an input -->
<form class="monocle-enriched" id="signup-form">
  <!-- The SDK fills in:
       <input type="hidden" name="monocle"     value="eyJ...">  (network)
       <input type="hidden" name="sentinel_fp" value="a1b2..."> (device)
       <input type="hidden" name="sentinel_probe" value="..."> (browser evidence)
       <input type="hidden" name="sentinel_tz" value="Europe/Tallinn"> -->
</form>
```

An ordinary form post carries the fields to your server, and the quick
start maps them to the API's names. A form your JavaScript submits (fetch,
React, Next.js, Vue) sends `Sentinel.collect()`'s result with its own data
instead; the quick start's handler reads that JSON too. `collect()` waits at
most 5 seconds for the device check (`collect({ timeout: ms })` to change it);
a value that is not there by then is `null`. Check that the script is there,
and never hold the form because of it:

```js
const evidence = window.Sentinel ? await window.Sentinel.collect() : {};
await fetch('/signup', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  // evidence = { token, fingerprintEventId, browserProbe, tz }, already the API's names
  body: JSON.stringify({ email: form.email.value, ...evidence })
});
```

The integration guide has the same flow as a
[Next.js App Router example](https://maskbreak.com/integrate.md) (client
component and Route Handler).

## Examples

### Django — middleware for high-value endpoints

The quick start's `maskbreak_check()` works in any framework: give it the
submitted fields as a mapping and the action name from your server route.

```python
import json

from django.http import JsonResponse


class FraudCheckMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.method == "POST" and request.path.startswith("/api/checkout"):
            if request.content_type == "application/json":
                try:
                    data = json.loads(request.body or b"{}")
                except ValueError:
                    data = {}
            else:
                data = request.POST
            decision, reasons = maskbreak_check(data if hasattr(data, "get") else {}, "checkout")
            print("[maskbreak]", MODE, decision or "no answer", reasons)
            if MODE == "enforce" and decision == "block":
                return JsonResponse({"error": "blocked"}, status=403)
            if MODE == "enforce" and decision not in ("allow", "unchecked"):
                return JsonResponse({"error": "additional verification required"}, status=409)
        return self.get_response(request)
```

More examples, enforce-mode guards for checkout, withdrawal and transfer
endpoints, live in [`examples/`](./examples/).

## Check a sign-in

Use the account ID from your server and the credential result from your existing sign-in handler. The visitor check can prompt a second factor when your policy calls for review. A failed credential check never establishes a device link.

```python
import os
from sentinel import SentinelError


def evidence(data):
    """The browser's evidence: form fields or Sentinel.collect()'s names."""
    return {
        "token": data.get("token") or data.get("monocle"),
        "fingerprint_event_id": data.get("fingerprintEventId") or data.get("sentinel_fp"),
        "browser_probe": data.get("browserProbe") or data.get("sentinel_probe"),
        "tz": data.get("tz") or data.get("sentinel_tz"),
    }
```

```python
@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or request.form
    user = find_user_by_email(data.get("email"))                 # your database
    password_ok = bool(user is not None and verify_password(user, data.get("password")))

    result, month_used_up = None, False
    try:
        result = sentinel.evaluate(
            **evidence(data),                                    # the browser's token, event ID, probe and time zone
            event="login",
            account_id=str(user.id) if user else None,           # your own id for the account
            login_succeeded=password_ok,                         # send failed attempts too
        )
    except SentinelError as e:  # no token from the browser, or the API failed
        print("[maskbreak] check unavailable:", e)
        month_used_up = e.status == 429 and e.body.get("code") == "monthly_quota_exceeded"
    print("[maskbreak]", MODE, result.decision if result else "no answer")

    if not password_ok:
        abort(401)
    verify = os.getenv("MASKBREAK_QUOTA_VERIFY_ACTIONS", "").split(",")
    if MODE == "enforce" and (not month_used_up or "login" in map(str.strip, verify)):
        if result is not None and result.decision == "block":
            abort(403)
        # Review, no answer, a degraded or a test answer: a second factor, not a refusal.
        if result is None or result.decision != "allow" or result.degraded or result.is_fixture:
            return send_second_factor(user)
    return sign_in(user)  # your existing session code
```

## Email and phone at signup

With contact intelligence enabled, a visitor check can also evaluate an email address or phone number submitted with the signup. Inspect the returned contact fields and the overall decision in watch mode before enabling enforcement.

[Contact fields and examples](https://maskbreak.com/api#email-phone-intelligence)

## Check your setup

After you submit your form once, `setup_status()` (`GET /v1/setup`) tells you
whether the check arrived complete and what to fix:

```python
setup = sentinel.setup_status()
print(setup["status"], "-", setup["message"])
if setup["next_step"]:
    print("Next:", setup["next_step"])
```

| Key | What it says |
|---|---|
| `status` | What the latest check showed: `waiting` (no check in the last 7 days, and none complete before), `complete` (both parts, live key), `missing_network` (no network token), `network_unavailable` (a token that could not be read), `missing_device` (no browser event id), `device_unavailable` (a browser event that could not be verified), `test_mode` (a test token, or the test key without both parts), `test_complete` (the test key with both parts: swap in the live key), `ip_restricted`, `rate_limited` (an hourly limit; no account has one since 29 October 2026), `monthly_quota_exceeded` (this month's checks are used up: `next_step` links to the plan that raises the allowance) or `request_failed` |
| `complete` | At least one complete live-key check has arrived |
| `message` / `next_step` | What the latest check showed, and what to do next (`None` when nothing is left) |
| `last_check_at`, `complete_checks`, `last_complete_at` | When the latest check arrived, how many complete ones did, and when the latest of those did |
| `website` | `{"confirmed", "origin"}`: the website the first complete check came from |
| `script_seen` | `{"origin", "at"}` where and when the page script last reported in, or `None` |
| `site_id`, `key_type`, `docs` | Your site ID, which key made the call (`live` or `test`), and a link to the guide |

It works with the live key and the test key, and returns the answer as the API
sends it, a dict (typed as `sentinel.SetupStatus` for type checkers).

## API

### `Sentinel(api_key=None, endpoint="https://maskbreak.com", timeout=5.0, allow_test_results=False, warn_missing_browser_part=True)`

| Option | Default | Description |
|--------|---------|-------------|
| `api_key` | `$MASKBREAK_API_KEY` (falls back to `$SENTINEL_KEY`, then `$SENTINEL_API_KEY`) | Your key starting with `sk_live_` |
| `endpoint` | `https://maskbreak.com` | Override base URL (for testing) |
| `timeout` | `5.0` | Per-request timeout in seconds |
| `allow_test_results` | `False` | Only for your own test runs: `is_blocked` and `is_suspicious` treat test, sandbox and sample answers as a normal decision |
| `warn_missing_browser_part` | `True` | `False` turns off the one-time `MissingBrowserPartWarning` (since 0.4.0) |

### `sentinel.evaluate(token=None, fingerprint_event_id=None, account_id=None, email=None, *, ...)`

Returns `EvaluateResult`. Raises `SentinelError` when `token` is missing, empty or only whitespace (except for the four account events below), for a value the API would ignore or misread, and on network/API failure.

The keyword-only arguments (since 0.4.0), each sent under the API's own name and only when given:

| Argument | Sent as | Notes |
|---|---|---|
| `tz` | `tz` | The visitor's IANA time zone |
| `phone` | `phone` | International format |
| `event` | `event` | `login`, `signup`, `password_change`, `verification`, `logout`, `account_change`, `checkout` or `account_recovery`; `account_id` is optional. With `password_change`, `verification`, `logout` or `account_change`, `token` may be left out |
| `login_succeeded` | `loginSucceeded` | With `login`: `True` or `False` |
| `succeeded` | `succeeded` | With `password_change` or `verification`: `True` or `False` (absent means pending) |

- `fingerprint_event_id` — adds the `device` signal block (antidetect, automation, emulator, …).
- `account_id` — your own user id for this session, from your server-side session (never a form field); enables multi-accounting detection (`device.linked_accounts` / `device.multi_account`) and, with a live key, the `account` object (the account network, since 18 October 2026): devices per account, your accounts per device and per address in 24 hours, `new_device`, and the accounts it shares a device or an address with. `device_many_accounts` (3+ of your accounts on one device within 24 hours) raises an allow to review; `account_new_device`, `account_many_devices` and `ip_many_accounts` inform only. Maskbreak keeps the id as a keyed hash and, encrypted, for your console; nothing crosses customers. At sign-in, send it once the credential was accepted, or with `event="login"` and `login_succeeded`: since 5 November 2026 a check with `event` `login`, `verification` or `password_change` whose `login_succeeded` (or `succeeded`) is not `True` counts as a sign-in attempt, which adds nothing to the account's own devices or addresses.
- `email` — adds `email.disposable` to the raw response; burner domains escalate `allow` to `review`. With email and phone intelligence on (the default for accounts created from 23 October 2026), `email` also carries the provider's `checked`, `score`, `risk` and `signals`, and each address scored uses one of the plan's daily email-and-phone checks.

This synchronous SDK forwards only these named inputs. It has no automatic retries, circuit breaker,
or every REST endpoint. Device availability (`device_evidence`) and `degraded`
are fields of the result since 0.4.0 and stay in `raw`; missing device evidence
must not be treated as a clean device result. Account linking
(`linked_accounts`) is customer-scoped; device `first_seen`/`times_seen` history
is not customer-scoped.

### Mask ID

The standard loader includes Mask ID on every eligible live check.
Forward `token`, `fingerprintEventId` and the unchanged `browserProbe` from
`Sentinel.collect()` as `token`, `fingerprint_event_id` and `browser_probe`
to `evaluate()`. Read `result.mask_id` and
`result.mask_id_basis`. Both return `None` if device evidence is unavailable.
A `graphics` profile can match across browsers.
The `browser` fallback is browser-specific. Compare IDs only within one
workspace, project and HTTPS origin. Similar devices can match, so never
use Mask ID to authorize a visitor.

`result.mask_id_times_seen` counts verified visits with this Mask ID in
the past 90 days, including this visit. Each event counts once, even on
retries. The property returns `None` when the count is unavailable.

### Agent identification

Pass the visitor's original `user_agent` to `evaluate()`. For Web Bot Auth,
add an `agent_request` dictionary with the original `host`, `signatureAgent`,
`signatureInput` and `signature` strings. Include `method` and `path` when
signed. Never send the entire header collection, cookies or authorization
credentials.

A match returns `result.agent`. A self-declared User-Agent can be copied.
For crawlers without a browser token, use [POST /v1/evaluate](https://maskbreak.com/api#evaluate)
directly. Set `recordAgent` to `true` in JSON (`record_agent=True` in the SDK)
to count and record an otherwise silent tokenless match. The SDK's token
requirements still apply.

### `sentinel.setup_status()`

Wraps `GET /v1/setup` (since 0.4.0) and returns its answer as is: see
[Check your setup](#check-your-setup). Raises `SentinelError` on network/API
failure.

### `sentinel.lookup(ip)`

Returns the raw response dict for any public IPv4/IPv6 address (wraps `GET /v1/lookup/{ip}`): `verdict` (`allow`/`review`/`block`), `risk_score` (0–100), `known`, `signals` (`{vpn, proxied, tor, dch, anon}` or `None`), `network` (`{asn, org, country, city}`), `latency_ms`. Has its own monthly allowance, 30× the plan's checks. `known: False` means our feeds hold no data — it is **not** a clean guarantee.

Production bare-IP lookup checks cloud ranges and Tor exits, not live-visit
VPN/proxy evidence. Legacy `vpn`/`proxied` keys in the shape do not imply those
checks ran. Use `evaluate()` with browser evidence for VPN/proxy checks. When
obtaining an IP behind a proxy, trust forwarded headers only from configured
trusted proxies; never blindly take the first client-supplied value.

## Testing

Deterministic `test_*` tokens exercise response handling, not detection quality.
SDK fixture calls use authentication and quota but do not increment billable
usage or trigger webhooks; console-originated live-key fixtures can be stored
as test events. Personal rules and exception pins can change fixture decisions.

```python
result = s.evaluate(token="test_vpn")       # also: test_clean, test_proxy, test_datacenter, test_tor
assert result.decision == "review"          # default policy, no overriding rules/pins
assert result.test
```

Test keys and test tokens skip contact scoring and consume no daily contact checks.

No account yet? The public sandbox key accepts the same test tokens:

```python
s = Sentinel(api_key="sk_test_sandbox")     # deterministic fixtures only, no live detection
```

The public sandbox is separately rate-limited, accepts only supported fixture
tokens, and does not store events or run live detection. It is not a production
allowance. A personal `sk_test_...` key runs the live pipeline with real browser
evidence and your policy (email and phone intelligence and
the account network do not run for it, and it adds nothing to `times_seen` or
`linked_accounts`, which its answers leave out); resulting events are stored with `is_test` set, kept
out of your stats and never fire webhooks, and their checks count toward the
monthly allowance (the fixed `test_*` tokens do not). Test keys still have rate
limits.

Local checks require no API credentials:

```bash
python -m unittest discover -s tests -v
python -m pip install build twine
python -m build
python -m twine check dist/*
```

The CI matrix targets Python 3.8–3.14 without raising the 3.8 minimum. A configured
matrix is not a claim that every interpreter was tested locally; inspect its run.

## Errors

A missing, empty or whitespace-only `token` (outside the four account events), an input the API would ignore or misread, transport/API failures and unusable success responses raise `SentinelError`.
The exception carries `.status` (HTTP code) and `.body` (parsed error body) when
available. Redirects are rejected to avoid forwarding credentials. Configure the
final API base URL; the client does not retry automatically.

```python
from sentinel import Sentinel, SentinelError

try:
    result = sentinel.evaluate(token=tok)
except SentinelError as e:
    if e.status == 429:
        pass    # back off
    elif e.status and 400 <= e.status < 500:
        pass    # bad input, won't recover by retrying
    else:
        pass    # unknown outcome — use the endpoint's explicit fallback policy
```

A `503` whose body has `"code": "storage_unavailable"` means the key could not
be checked at that moment. It is not an invalid key (that is `401`): retry
after a short delay (the API sends `Retry-After: 30`; `SentinelError` exposes
status and body, not headers, so use raw HTTP if you need to read it) and apply
your outage policy meanwhile.

## Rate limits

Visitor checks (`evaluate()`) are counted per calendar month in UTC, with no hourly cap: **Free — 10,000 a month, no credit card**; paid plans from €29 a month ([pricing](https://maskbreak.com/pricing)). IP lookups (`lookup()`) have their own monthly allowance, 30× the plan's checks (300,000 on Free). A used-up month answers `429` with `code: "monthly_quota_exceeded"` and `Retry-After` until the 1st; there are no overage charges. At this limit, the examples log the refusal. Set `MASKBREAK_QUOTA_VERIFY_ACTIONS=checkout,account_recovery` on your server to require verification for those actions in enforce mode. Other actions continue unchecked.

## What Maskbreak detects

SDK-backed visits can supply VPN/proxy, cloud-hosting and Tor signals, with VPN/proxy service names when known. Available device intelligence adds browser tampering, automation, emulator and virtual-machine signals. Coverage depends on the evidence available; these are not guarantees of detecting every product or visitor. Bare-IP lookup is limited to public cloud-range and Tor evidence.

## Related

- **Node.js SDK** — [`@sentinelsup/sdk`](https://github.com/sentinelsup/maskbreak-node) on npm
- [Test your connection](https://maskbreak.com/#scanner)
- [Look up an IP address with the API](https://maskbreak.com/api#lookup)
- **API docs** — [maskbreak.com/api](https://maskbreak.com/api)

## License

MIT © [Sentinel Edge Networks LTD](https://maskbreak.com). See [LICENSE](LICENSE).
