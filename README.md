# Maskbreak Python SDK

Evaluate a browser visit from a Python service. The client runs on the standard library and ships with type annotations.

**Python 3.8+ · Standard library** · [PyPI package](https://pypi.org/project/maskbreak/) · [API reference](https://docs.maskbreak.com/api)

## Install

```sh
pip install maskbreak
```

**Migrating an existing app**

The old `sentinelsup` package has moved to `maskbreak`. Versions 0.1.0,
0.2.1 and 0.2.2 default to the former `sntlhq.com` domain. Upgrade before
using a live key and check any custom endpoint settings. Standalone IP
lookups have ended. Replace `lookup(ip)` with a [visitor check](#quick-start).

Replace the `sentinelsup` dependency with `maskbreak` and update your Python
imports to `from maskbreak import Sentinel, SentinelError`. Keep your existing
`Sentinel()` calls and `MASKBREAK_API_KEY` configuration. The new distribution
only installs the `maskbreak` module.

[First visitor check](#quick-start) · [Flask signup guard](https://github.com/sentinelsup/maskbreak-python/blob/v0.7.0/examples/flask_signup_guard.py) · [Test your integration](#testing) · [Integration guide](https://maskbreak.com/integrate.md)

## Quick start

Three steps give you the first complete check, one that carries both the
network token and the browser check. The Maskbreak dashboard's setup uses the
same names.

**1. Add the script to the page with your form.** For a new website, open
[Settings → Projects & sites](https://maskbreak.com/settings?open=projects#api-keys)
and create a project with the exact hostname of the HTTPS page, such as
`signup.yourdomain.com`. Replace `YOUR_SITE_ID` below with the public
`data-site` value from the project's script tag. An already confirmed site
can keep its current tag.

Use an API key from the same workspace on your server only. If you use a
project key, it must belong to that project. Add `class="monocle-enriched"`
to the `<form>` itself. Obtain any required consent before running the script.

```html
<script async src="https://maskbreak.com/assets/sentinel.js" data-site="YOUR_SITE_ID"></script>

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
| `sentinel_tz` (time zone) | `tz` | `tz` (optional; `tz=` in `evaluate()`) |

Set `event` to `signup` in the server handler. Project setup matches this label
to the form and requires both network and browser evidence on a live check.

Start in watch mode: every submission is checked and logged, a submission with
a missing field included (the dashboard then says which half did not arrive),
and nobody is blocked. `evaluate()` will not send a request without the network
token, so the quick start reports those submissions over plain HTTP:

```python
import json
import os
import urllib.request

from flask import Flask, abort, request
from maskbreak import Sentinel

app = Flask(__name__)
sentinel = Sentinel()  # reads MASKBREAK_API_KEY from the environment

# Start in watch mode: log Maskbreak's answer and let everyone through.
# When the Visit log looks right, set MASKBREAK_MODE=enforce and redeploy.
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
            result = sentinel.evaluate(event=action, token=token, fingerprint_event_id=event_id, browser_probe=probe, tz=tz)
            if result.is_fixture:  # a test or sample answer: anyone can send a test token
                return None, "test answer, not a real visitor"
            if result.degraded:  # the network check could not run for it: no verdict either
                return None, "degraded answer, no network check"
            return result.decision, result.reasons
        if MODE != "enforce":
            raw = report_without_token({"event": action, "fingerprintEventId": event_id, "browserProbe": probe, "tz": tz})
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
appears in the dashboard (Get started page and Visit log), and
[`sentinel.setup_status()`](#check-your-setup) shows setup details for your key.

This is a handler fragment, not a complete signup implementation. Route `review`
to your verification/review flow; only `allow` is an approval. Keep API keys on
the server. An unavailable device layer or `raw["degraded"]` is not proof of a
clean visit; `degraded` describes the network layer only. The full enforce
policy (review, missing evidence, test and degraded answers) is in
[integrate.md](https://maskbreak.com/integrate.md).

## Migrating visitor checks

Remove calls to `Sentinel.lookup(ip)` before upgrading. Standalone IP lookups
have been retired, and there is no address-only replacement. For website checks,
collect browser evidence and call `Sentinel.evaluate()` as shown in the
[quick start](#quick-start). See the [API change notice](https://docs.maskbreak.com/api/stability).

The deprecated `phone` argument is accepted for compatibility and no longer
sent. Remove any dependency on the `bot_anti_detect_chrome` convenience
property. Existing device fields are available in `result.device`.

Use `checkout` or `account_recovery` as the event on a browser-backed check. The Visit log and its CSV export can filter checks by these actions. Set the event from the handler processing the request.

### Check a signup email

Include the signup email to check its domain against the disposable-domain feed.

```python
result = sentinel.evaluate(event="signup", token=tok, fingerprint_event_id=event_id, email=data["email"])
if result.raw.get("email", {}).get("disposable"):
    ...  # burner domain — decision is escalated allow → review
```

## What you get back

`evaluate()` returns an `EvaluateResult` dataclass. The type sketch below uses
Python 3.10+ annotation syntax for readability; the package minimum stays 3.8:

```python
@dataclass
class EvaluateResult:
    decision: str | None        # 'allow' | 'review' (challenge) | 'block'
    ip: str | None
    country: str | None         # ISO-2
    network: dict               # {vpn, proxy, privacy_relay, datacenter, anonymous, residential, service}
    device: dict                # antidetect (incl. antidetect_product/antidetect_label) / automation / emulator signals
    # Convenience properties on EvaluateResult:
    # result.antidetect_product     -> 'AdsPower' | 'GoLogin' | ... | None
    # result.antidetect_confidence  -> 'confirmed' | 'likely' | None
    # result.antidetect_label       -> 'Antidetect browser "AdsPower" detected' | None
    reasons: list[str]          # machine-readable codes
    email: dict | None          # {disposable: bool, ...} when you passed email=
    account: dict | None        # the account network, present when you
                                # passed account_id= with a live key
    decision_source: str | None # 'rules' | 'exception' when your policy matched
    engine_decision: str | None # engine's own verdict when policy changed the decision
    test: bool                  # True for test-token / test-key calls
    raw: dict                   # full upstream response
    timezone: dict | None          # tz=: {reported, country, matches_ip, checked}
    degraded: bool                 # True when the network part was unavailable (no or an unreadable token)
    sandbox: bool                  # True when the public sk_test_sandbox key answered
    sample: bool                   # True on GET /v1/evaluate/sample answers
    device_evidence: str | None    # 'ok' | 'unavailable' | 'not_sent'
    evidence: dict | None          # {network_age_s, device_age_s, device_replayed}
    rule_matched: list | None      # signals your rules matched
    exception_matched: list | None # pins that matched
    evaluated_in_ms: int | None

    is_suspicious: bool         # True for a non-null decision other than 'allow', or for
                                # any fixture answer unless Sentinel(allow_test_results=True)
    is_fixture: bool            # True for a test-token, test-key, sandbox or sample answer
    is_blocked: bool            # True if decision == 'block', or for any
                                # fixture answer unless Sentinel(allow_test_results=True)
```

`risk_score`, `policy_score` and `device["tampering_score"]` are deprecated. They
leave API answers on 31 March 2027. Use `decision` and `reasons`.

Try the live sample (same shape, no key needed):

```bash
curl "https://maskbreak.com/v1/evaluate/sample?scenario=vpn"
```

Or use the [interactive playground](https://docs.maskbreak.com/playground).

## Frontend setup

See the [quick start](#quick-start) for the script, CSP settings, POST form
and field mappings. Only marked forms get hidden fields. Put
`class="monocle-enriched"` on the `<form>` itself, never on an input.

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
from maskbreak import SentinelError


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
            **evidence(data),                                    # the browser's token, device check, probe and time zone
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

## Check your setup

Submit your form once, then call `setup_status()` (`GET /v1/setup`).
A project key automatically checks that project. To confirm your submission,
look for `verification.scope` of `form` and `verification.state` of `verified`.
Match the project, event, origin and `last_check_at` to your submission.
A workspace key returns history that can include an older check or another
project. To select a specific form, use the [setup API](https://docs.maskbreak.com/api/setup).

```python
setup = sentinel.setup_status()
print(setup["status"], "-", setup["message"])
if setup["next_step"]:
    print("Next:", setup["next_step"])
```

| Key | What it says |
|---|---|
| `status` | What the latest check showed: `waiting` (no matching visit in seven days, or no recent workspace activity and no past success), `complete` (both parts, live key), `missing_network` (no network token), `network_unavailable` (a token that could not be read), `missing_device` (no device check result), `device_unavailable` (a result that could not be read), `test_mode` (a test token, or the test key without both parts), `test_complete` (the test key with both parts: swap in the live key), `ip_restricted`, `rate_limited` (an hourly limit; no account has one since 29 October 2026), `monthly_quota_exceeded` (this month's checks are used up: `next_step` links to the plan that raises the allowance) or `request_failed` |
| `verification` | Form states are `pending` (no match), `stale` (too old), `incomplete` and `verified`. Workspace history is `unscoped` or `stale`. |
| `complete` | For a form, the latest matching live check was complete and less than seven days old. For workspace history, at least one live check was ever complete. |
| `message` / `next_step` | What the latest check showed, and what to do next (`None` when nothing is left) |
| `last_check_at`, `complete_checks`, `last_complete_at` | Times of the latest check and latest complete check. The count covers the last 48 matching live checks in seven days for forms, or the lifetime total for workspace history. |
| `website` | `{"confirmed", "origin"}`: the public website confirmed by a complete check in this scope |
| `script_seen` | Unverified page report (`origin, at, verified=False`) matching an independently confirmed website, or `None`. Use a live check to verify installation. |
| `site_id`, `key_type`, `docs` | Your site ID, which key made the call (`live` or `test`), and a link to the guide |

It works with the live key and the test key, and returns the answer as the API
sends it, a dict (typed as `maskbreak.SetupStatus` for type checkers).

## API

### `Sentinel(api_key=None, endpoint="https://maskbreak.com", timeout=5.0, allow_test_results=False, warn_missing_browser_part=True)`

| Option | Default | Description |
|--------|---------|-------------|
| `api_key` | `$MASKBREAK_API_KEY` (falls back to `$SENTINEL_KEY`, then `$SENTINEL_API_KEY`) | Your key starting with `sk_live_` |
| `endpoint` | `https://maskbreak.com` | Override base URL (for testing) |
| `timeout` | `5.0` | Per-request timeout in seconds |
| `allow_test_results` | `False` | Only for your own test runs: `is_blocked` and `is_suspicious` treat test, sandbox and sample answers as a normal decision |
| `warn_missing_browser_part` | `True` | `False` turns off the one-time `MissingBrowserPartWarning` |

### `sentinel.evaluate(token=None, fingerprint_event_id=None, account_id=None, email=None, *, ...)`

Returns `EvaluateResult`. Raises `SentinelError` when `token` is missing, empty or only whitespace (except for the four account events below), for a value the API would ignore or misread, and on network/API failure.

The keyword-only arguments, each sent under the API's own name and only when given:

| Argument | Sent as | Notes |
|---|---|---|
| `tz` | `tz` | The visitor's IANA time zone |
| `event` | `event` | `login`, `signup`, `password_change`, `verification`, `logout`, `account_change`, `checkout` or `account_recovery`; `account_id` is optional. With `password_change`, `verification`, `logout` or `account_change`, `token` may be left out |
| `attempt_id` | `attemptId` | UUID v4 registered by your server with a full-scope live key. Use the matching signup, login or checkout event. A retry must reuse the same ID and inputs. |
| `signup_timing` | `signupTiming` | Optional on signup. For example, `{"browser": "ios_safari", "waitMs": 380}` measures whole milliseconds from submit to sending the request. |
| `login_succeeded` | `loginSucceeded` | With `login`: `True` or `False` |
| `succeeded` | `succeeded` | With `password_change` or `verification`: `True` or `False` (absent means pending) |

- `fingerprint_event_id` — adds the `device` signal block (antidetect, automation, emulator, …).
- `account_id` — your own user id for this session, from your server-side session (never a form field); enables multi-accounting detection (`device.linked_accounts` / `device.multi_account`) and, with a live key, the `account` object (the account network, since 18 October 2026): devices per account, your accounts per device in 24 hours, `new_device`, and the accounts it shares a device with. `device_many_accounts` (3+ of your accounts on one device within 24 hours) raises an allow to review; `account_new_device` and `account_many_devices` inform only. Maskbreak keeps the id as a keyed hash and, encrypted, for your console; nothing crosses customers. At sign-in, send it once the credential was accepted, or with `event="login"` and `login_succeeded`: since 5 November 2026 a check with `event` `login`, `verification` or `password_change` whose `login_succeeded` (or `succeeded`) is not `True` counts as a sign-in attempt, which adds nothing to the account's own devices or connected accounts.
- `email` — adds `email.disposable` to the raw response. A disposable domain raises `allow` to `review` by default.

This synchronous SDK forwards only these named inputs. It has no automatic retries, circuit breaker,
or every REST endpoint. Device availability (`device_evidence`) and `degraded`
are fields of the result and stay in `raw`; missing device evidence
must not be treated as a clean device result. Account linking
(`linked_accounts`) is customer-scoped, and since 24 December 2026 so is the
device `first_seen`/`times_seen` history.

### Mask ID

The standard loader includes Mask ID on every eligible live check.
Forward `token`, `fingerprintEventId` and the unchanged `browserProbe` from
`Sentinel.collect()` as `token`, `fingerprint_event_id` and `browser_probe`
to `evaluate()`. Read `result.mask_id` and
`result.mask_id_basis`. Both return `None` if device evidence is unavailable.
An ID from `graphics` can match across browsers. The `browser` fallback is
browser-specific. Compare IDs only within one workspace, project and HTTPS
origin.

`result.mask_id_exact` is `True` when the ID stands for one computer or phone,
whichever browser it uses. `result.mask_id_browsers` then lists the browsers
seen on it, such as `["Chrome", "Safari"]`. When it is `False`, similar devices
can share the ID. Several people can use one device, so never use Mask ID to
authorize a visitor.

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
For crawlers without a browser token, use [POST /v1/evaluate](https://docs.maskbreak.com/api/evaluate)
directly. Set `recordAgent` to `true` in JSON (`record_agent=True` in the SDK)
to count and record an otherwise silent tokenless match. The SDK's token
requirements still apply.

### `sentinel.setup_status()`

Wraps `GET /v1/setup` and returns its answer as is: see
[Check your setup](#check-your-setup). Raises `SentinelError` on network/API
failure.

## Testing

Deterministic `test_*` tokens exercise response handling, not detection quality.
SDK fixture calls use authentication and quota but do not increment billable
usage or trigger webhooks; console-originated live-key fixtures can be stored
as test events. Personal rules and exception pins can change fixture decisions.

```python
result = s.evaluate(token="test_vpn")       # also: test_clean, test_proxy, test_datacenter
assert result.decision == "review"          # default policy, no overriding rules/pins
assert result.test
```

No account yet? The public sandbox key accepts the same test tokens:

```python
s = Sentinel(api_key="sk_test_sandbox")     # deterministic fixtures only, no live detection
```

The public sandbox is separately rate-limited, accepts only supported fixture
tokens, and does not store events or run live detection. It is not a production
allowance. A personal `sk_test_...` key runs the live pipeline with real browser
evidence and your policy (the account network does not run for it, and it adds nothing to `times_seen` or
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
from maskbreak import Sentinel, SentinelError

try:
    result = sentinel.evaluate(token=tok, fingerprint_event_id=event_id)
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

Visitor checks (`evaluate()`) are counted per calendar month in UTC, with no hourly cap: **Free — 10,000 a month, no credit card**; paid plans from €29 a month ([pricing](https://maskbreak.com/pricing)). A used-up month answers `429` with `code: "monthly_quota_exceeded"` and `Retry-After` until the 1st; there are no overage charges. At this limit, the examples log the refusal. Set `MASKBREAK_QUOTA_VERIFY_ACTIONS=checkout,account_recovery` on your server to require verification for those actions in enforce mode. Other actions continue unchecked.

## What Maskbreak detects

Visitor checks can identify VPNs, proxies and cloud hosting. When known, the response names the VPN or proxy service. Device evidence can indicate browser tampering, automation, emulators and virtual machines. Check which readings arrived before using a recommendation.

## Related

- **Node.js SDK** — [`@sentinelsup/sdk`](https://github.com/sentinelsup/maskbreak-node) on npm
- [Test your connection](https://maskbreak.com/#scanner)
- **API docs** — [docs.maskbreak.com/api](https://docs.maskbreak.com/api)

## License

MIT © [Sentinel Edge Networks LTD](https://maskbreak.com). See [LICENSE](https://github.com/sentinelsup/maskbreak-python/blob/v0.7.0/LICENSE).
