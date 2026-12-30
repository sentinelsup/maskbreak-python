"""Standard-library regression tests; all HTTP traffic stays on loopback."""

import gc
import json
import os
import re
import runpy
import sys
import threading
import time
import unittest
import warnings
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, patch

import maskbreak
from maskbreak import EvaluateResult, MissingBrowserPartWarning, Sentinel, SentinelError


class FixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.calls.append((self.command, self.path, dict(self.headers), body))
        status, response, headers = self.server.reply
        if self.path == "/redirect-target":
            status, response, headers = 200, b'{"decision":"allow"}', {}
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    do_POST = do_GET


class DripHandler(BaseHTTPRequestHandler):
    """Sends its answer byte by byte, with a pause before each byte of the slow part."""

    def log_message(self, *args):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        status, slow, pause = self.server.reply
        body = b'{"decision":"allow","error":"Try later"}'
        head = b"HTTP/1.1 %d Fixture\r\nContent-Length: %d\r\nX-Long: %s\r\n\r\n" % (status, len(body), b"x" * 30)
        try:
            for name, part in (("head", head), ("body", body)):
                for i in range(len(part)):
                    time.sleep(pause if name == slow else 0)
                    self.wfile.write(part[i : i + 1])
        except OSError:
            pass  # the client did not wait


class TimeLimitTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), DripHandler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.client = Sentinel("sk_test_fixture", "http://127.0.0.1:%d" % self.server.server_port, timeout=0.6)

    def test_the_limit_covers_the_whole_answer(self):
        for status, slow in ((200, "head"), (200, "body"), (429, "head")):
            with self.subTest(status=status, slow=slow):
                self.server.reply = (status, slow, 0.1)
                started = time.monotonic()
                with self.assertRaisesRegex(SentinelError, "timed out after 0.6s"):
                    self.client.evaluate(token="t")
                self.assertLess(time.monotonic() - started, 1.6)
        # The code of a refusal is known by then, so it is told.
        self.server.reply = (429, "body", 0.1)
        started = time.monotonic()
        with self.assertRaises(SentinelError) as caught:
            self.client.evaluate(token="t")
        self.assertEqual(caught.exception.status, 429)
        self.assertLess(time.monotonic() - started, 1.6)

    def test_an_answer_in_small_pieces_is_put_together(self):
        for slow in ("head", "body"):
            self.server.reply = (200, slow, 0.001)
            self.assertEqual(self.client.evaluate(token="t").decision, "allow")


class CutOffHandler(BaseHTTPRequestHandler):
    """Sends the bytes it is given and closes the connection."""

    def log_message(self, *args):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.wfile.write(self.server.reply)


class RefusalTests(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), CutOffHandler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.client = Sentinel("sk_test_fixture", "http://127.0.0.1:%d" % self.server.server_port)

    def test_a_refusal_that_breaks_off_is_still_a_sentinel_error_with_its_code(self):
        whole = b'{"error":"Try later"}'
        chunked = b"Transfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n" % (len(whole), whole)
        for name, status, rest in (
            ("half of the length it announced", 429, b"Content-Length: 200\r\n\r\n" + whole),
            ("no last chunk", 503, chunked),
            ("a chunk size without an end", 502, chunked + b"0" * 70000),
        ):
            with self.subTest(name):
                self.server.reply = b"HTTP/1.1 %d Fixture\r\n%s" % (status, rest)
                with self.assertRaisesRegex(SentinelError, "unreadable error response") as caught:
                    self.client.evaluate(token="t")
                self.assertEqual(caught.exception.status, status)

    def test_a_refusal_leaves_no_connection_open(self):
        # Python reports a forgotten one since 3.14.
        whole = b'{"error":"Try later"}'
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            for length in (len(whole), 200):
                self.server.reply = b"HTTP/1.1 429 Fixture\r\nContent-Length: %d\r\n\r\n%s" % (length, whole)
                with self.assertRaises(SentinelError):
                    self.client.evaluate(token="t")
            gc.collect()
        self.assertEqual([str(w.message) for w in seen if issubclass(w.category, ResourceWarning)], [])


class FixtureServerTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), FixtureHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.endpoint = "http://127.0.0.1:%d" % cls.server.server_port

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()


class ClientTests(FixtureServerTestCase):
    def setUp(self):
        self.server.calls = []
        self.server.reply = (200, b'{"decision":"review","future_field":true}', {})
        self.client = Sentinel("sk_test_fixture", self.endpoint)

    def test_evaluate_forwards_fields_and_preserves_additive_response(self):
        result = self.client.evaluate("fixture", "device-event", "account", "a@example.test")
        method, path, headers, body = self.server.calls[0]
        self.assertEqual((method, path), ("POST", "/v1/evaluate"))
        self.assertEqual(headers["Authorization"], "Bearer sk_test_fixture")
        self.assertEqual(json.loads(body), {"token": "fixture", "fingerprintEventId": "device-event",
                                            "accountId": "account", "email": "a@example.test"})
        self.assertEqual(result.decision, "review")
        self.assertFalse(result.is_blocked)
        self.assertTrue(result.is_suspicious)
        self.assertTrue(result.raw["future_field"])
        self.assertIsNone(result.account, "no account object unless the API sends one")

    def test_the_account_network_answer_is_a_field(self):
        self.server.reply = (200, b'{"decision":"review","reasons":["device_many_accounts"],'
                                  b'"account":{"seen_before":true,"device_accounts_24h":3}}', {})
        result = self.client.evaluate("fixture", "device-event", "account")
        self.assertEqual(result.account, {"seen_before": True, "device_accounts_24h": 3})
        self.assertEqual(result.reasons, ["device_many_accounts"])

    def test_retired_method_absent_and_missing_token_does_not_send(self):
        self.assertFalse(hasattr(self.client, "lookup"))
        with self.assertRaises(SentinelError):
            self.client.evaluate("")
        self.assertEqual(self.server.calls, [])

    def test_invalid_success_bodies_raise_sdk_error(self):
        for body in (b"", b"<html>gateway</html>", b"null", b"[]", b'"text"', b"42"):
            with self.subTest(body=body):
                self.server.reply = (200, body, {})
                with self.assertRaises(SentinelError) as caught:
                    self.client.evaluate("fixture")
                self.assertEqual(caught.exception.status, 200)

    def test_missing_or_invalid_decisions_are_not_success(self):
        for data in ({}, {"decision": None}, {"decision": "unexpected"}, {"decision": []}):
            with self.subTest(data=data):
                self.server.reply = (200, json.dumps(data).encode(), {})
                with self.assertRaisesRegex(SentinelError, "evaluation decision"):
                    self.client.evaluate("fixture")

    def test_non_json_refusals_are_explicit(self):
        for body in (b"<html>private upstream response</html>", b"null", b"[]"):
            self.server.reply = (503, body, {})
            with self.assertRaisesRegex(SentinelError, "unreadable error response") as caught:
                self.client.evaluate("fixture")
            self.assertEqual(caught.exception.status, 503)
            self.assertNotIn("private", str(caught.exception))

    def test_api_errors_preserve_status_and_object_body(self):
        self.server.reply = (429, b'{"error":"Try later"}', {})
        with self.assertRaises(SentinelError) as caught:
            self.client.evaluate("fixture")
        self.assertEqual(caught.exception.status, 429)
        self.assertEqual(caught.exception.body, {"error": "Try later"})

    def test_redirect_does_not_forward_key_or_replay_request(self):
        target = "http://localhost:%d/redirect-target" % self.server.server_port
        self.server.reply = (302, b'{}', {"Location": target})
        with self.assertRaises(SentinelError) as caught:
            self.client.setup_status()
        self.assertEqual(caught.exception.status, 302)
        self.assertEqual(len(self.server.calls), 1, "redirect target must not receive the API key")

    def test_environment_key_precedence(self):
        env = {"MASKBREAK_API_KEY": "current", "SENTINEL_KEY": "primary", "SENTINEL_API_KEY": "legacy"}
        with patch.dict(os.environ, env):
            self.assertEqual(Sentinel().api_key, "current")
            self.assertEqual(Sentinel("explicit").api_key, "explicit")
            os.environ.pop("MASKBREAK_API_KEY")
            self.assertEqual(Sentinel().api_key, "primary")
            os.environ.pop("SENTINEL_KEY")
            self.assertEqual(Sentinel().api_key, "legacy")

    def test_environment_key_new_name_alone(self):
        with patch.dict(os.environ, {"MASKBREAK_API_KEY": "current"}):
            for old in ("SENTINEL_KEY", "SENTINEL_API_KEY"):
                os.environ.pop(old, None)
            self.assertEqual(Sentinel().api_key, "current")

    def test_missing_key_names_the_current_variable(self):
        with patch.dict(os.environ, {}):
            for name in ("MASKBREAK_API_KEY", "SENTINEL_KEY", "SENTINEL_API_KEY"):
                os.environ.pop(name, None)
            with self.assertRaises(SentinelError) as caught:
                Sentinel()
            self.assertIn("MASKBREAK_API_KEY", str(caught.exception))

    def test_result_helpers_keep_review_distinct_from_block(self):
        for decision in ("allow", "review", "block"):
            result = EvaluateResult(decision=decision)
            self.assertFalse(result.is_fixture)
            self.assertEqual(result.is_blocked, decision == "block")
            self.assertEqual(result.is_suspicious, decision != "allow")


class FixtureAndKeyTests(unittest.TestCase):
    """0.3.0: a public test token never reads as an allow, and the key never reaches an error."""

    def test_fixture_answers_are_blocked_unless_the_client_allows_test_results(self):
        for marker in ("test", "sample", "sandbox"):
            raw = {"decision": "allow", marker: True}
            result = EvaluateResult(decision="allow", test=marker == "test", raw=raw)
            self.assertTrue(result.is_fixture, marker)
            self.assertTrue(result.is_blocked, marker)
        own = EvaluateResult(decision="allow", test=True, raw={"test": True}, allow_test_results=True)
        self.assertFalse(own.is_blocked)

    def test_fixture_answers_are_suspicious_unless_the_client_allows_test_results(self):
        # 0.4.2: the visitor chooses the token, and test_clean answers allow with
        # test: True on a live key, so is_suspicious must not read it as clean.
        for marker in ("test", "sample", "sandbox"):
            for decision in ("allow", "review", "block"):
                raw = {"decision": decision, marker: True}
                result = EvaluateResult(decision=decision, test=marker == "test",
                                        sample=marker == "sample", sandbox=marker == "sandbox", raw=raw)
                self.assertTrue(result.is_suspicious, (marker, decision))
                # Built the way older code built it: the marker only in raw.
                self.assertTrue(EvaluateResult(decision=decision, raw=raw).is_suspicious, (marker, decision))
                own = EvaluateResult(decision=decision, test=marker == "test", raw=raw, allow_test_results=True)
                self.assertEqual(own.is_suspicious, decision != "allow", (marker, decision))
        forged = {"decision": "allow", "test": True, "isSuspicious": False, "risk_score": 0, "reasons": []}
        for allow_test_results, expected in ((False, True), (True, False)):
            client = Sentinel("sk_live_fixture", "http://127.0.0.1:9",
                              allow_test_results=allow_test_results, warn_missing_browser_part=False)
            with patch.object(Sentinel, "_request", return_value=dict(forged)):
                result = client.evaluate(token="test_clean")
            self.assertEqual(result.is_suspicious, expected, allow_test_results)
            # The fields are the API's, unchanged.
            self.assertEqual((result.decision, result.test, result.raw["isSuspicious"]), ("allow", True, False))

    def test_the_key_is_trimmed_and_a_key_with_a_break_inside_is_refused_without_echo(self):
        self.assertEqual(Sentinel("  sk_live_abc\n").api_key, "sk_live_abc")
        for bad in ("sk_live_a\nb", "sk_live_a b", "sk_live_a\x00b", "   "):
            with self.assertRaises(SentinelError) as caught:
                Sentinel(bad)
            self.assertNotIn("sk_live_a", str(caught.exception))

    def test_no_error_text_carries_the_key(self):
        client = Sentinel("sk_live_secret_value_123", "http://127.0.0.1:9")
        boom = ValueError("Invalid header value b'Bearer sk_live_secret_value_123'")
        with patch("maskbreak.request.OpenerDirector.open", side_effect=boom):
            with self.assertRaises(SentinelError) as caught:
                client.setup_status()
        self.assertNotIn("sk_live_secret_value_123", str(caught.exception))
        self.assertIn("[api key]", str(caught.exception))


class DjangoGuardTests(unittest.TestCase):
    def test_financial_guard_requires_live_complete_allow_before_view(self):
        http = ModuleType("django.http")
        http.JsonResponse = lambda body, status: SimpleNamespace(status_code=status)
        with patch.dict(sys.modules, {"django": ModuleType("django"), "django.http": http}):
            example = runpy.run_path(str(Path(__file__).resolve().parents[1] / "examples" / "django_middleware.py"))
        for decision, flag, status in [("allow", None, 200), ("review", None, 409), ("block", None, 403)] + [
            ("allow", flag, 409) for flag in ("test", "sample", "sandbox", "degraded")
        ]:
            with self.subTest(decision=decision, flag=flag):
                view = Mock(return_value=SimpleNamespace(status_code=200))
                with patch.dict(os.environ, {"MASKBREAK_API_KEY": "sk_test_fixture"}):
                    middleware = example["SentinelMiddleware"](view)
                middleware.sentinel = Mock()
                middleware.sentinel.evaluate.return_value = EvaluateResult(
                    decision=decision, test=flag == "test", raw={flag: True} if flag else {})
                for route, event in [("/api/checkout", "checkout"), ("/api/transfer", None), ("/api/withdraw", None)]:
                    with self.subTest(path=route):
                        view.reset_mock()
                        middleware.sentinel.evaluate.reset_mock()
                        request = SimpleNamespace(path=route, META={
                            "HTTP_X_SENTINEL_TOKEN": "fixture", "HTTP_X_SENTINEL_FINGERPRINT_EVENT_ID": "device-event"})
                        self.assertEqual(middleware(request).status_code, status)
                        self.assertEqual(view.call_count, 1 if status == 200 else 0)
                        middleware.sentinel.evaluate.assert_called_once_with(
                            token="fixture", event=event, fingerprint_event_id="device-event")


class EvaluateFieldTests(FixtureServerTestCase):
    """0.4.0: time zone and sign-in outcomes sent under the API's names."""

    def setUp(self):
        self.server.calls = []
        self.server.reply = (200, b'{"decision":"allow"}', {})
        self.client = Sentinel("sk_live_fields", self.endpoint, warn_missing_browser_part=False)

    def body(self, index=-1):
        return json.loads(self.server.calls[index][3])

    def test_each_new_field_is_sent_under_its_api_name_only_when_given(self):
        self.client.evaluate("tok", "evt", "u_42", "a@example.com", tz="Europe/Tallinn",
                             event="login", login_succeeded=True,
                             succeeded=False, session_id="sess_1", user_agent="Mozilla/5.0 (X11)",
                             ip="81.20.33.4", reason="forgot", verification_type="sms",
                             verified_event="login")
        self.assertEqual(self.body(), {
            "token": "tok", "fingerprintEventId": "evt", "accountId": "u_42", "email": "a@example.com",
            "tz": "Europe/Tallinn", "event": "login", "loginSucceeded": True,
            "succeeded": False, "sessionId": "sess_1", "userAgent": "Mozilla/5.0 (X11)", "ip": "81.20.33.4",
            "reason": "forgot", "verificationType": "sms", "verifiedEvent": "login"})
        # Nothing given: None and "" stay out.
        self.client.evaluate("tok", "evt", tz=None, phone="", event="", session_id="", user_agent=None,
                             login_succeeded="", succeeded=None)
        self.assertEqual(self.body(), {"token": "tok", "fingerprintEventId": "evt"})
        # False is an answer, so it is sent; an int session ID too.
        self.client.evaluate("tok", "evt", event="login", login_succeeded=False, session_id=7)
        self.assertEqual(self.body(), {"token": "tok", "fingerprintEventId": "evt", "event": "login",
                                       "loginSucceeded": False, "sessionId": 7})

    def test_mask_id_comes_from_the_response_to_loader_evidence(self):
        for basis in ("graphics", "browser"):
            exact = basis == "graphics"
            device = {"mask_id": "mid_0123456789abcdefghij-_", "mask_id_basis": basis, "mask_id_exact": exact,
                      "mask_id_times_seen": 2, "times_seen": 1}
            if exact:
                device["mask_id_browsers"] = ["Chrome", "Safari"]
            self.server.reply = (200, json.dumps({"decision": "allow", "device": device}).encode(), {})
            result = self.client.evaluate("tok", "evt", browser_probe="sealed", site_id="site")
            self.assertEqual(self.body(), {"token": "tok", "fingerprintEventId": "evt",
                                           "browserProbe": "sealed", "siteId": "site"})
            self.assertEqual(result.mask_id, device["mask_id"])
            self.assertEqual(result.mask_id_basis, basis)
            self.assertIs(result.mask_id_exact, exact)
            self.assertEqual(result.mask_id_browsers, ["Chrome", "Safari"] if exact else [])
            self.assertEqual(result.mask_id_times_seen, 2)
        for device in ({}, {"mask_id": "mid_short", "mask_id_basis": "unknown", "mask_id_exact": "yes"},
                       {"mask_id": 1, "mask_id_basis": [], "mask_id_exact": 1, "mask_id_browsers": "Chrome"}):
            result = EvaluateResult(device=device)
            self.assertIsNone(result.mask_id)
            self.assertIsNone(result.mask_id_basis)
            self.assertIsNone(result.mask_id_exact)
            self.assertEqual(result.mask_id_browsers, [])
            self.assertIsNone(result.mask_id_times_seen)
        for invalid in (0, -1, 1.5, True, "2"):
            self.assertIsNone(EvaluateResult(device={"mask_id_times_seen": invalid}).mask_id_times_seen)

    def test_registered_attempt_and_signup_timing_survive_retry(self):
        self.server.reply = (200, json.dumps({"decision": "allow"}).encode(), {})
        attempt = "124e4567-e89b-42d3-a456-426614174000"
        timing = {"browser": "ios_safari", "waitMs": 380}
        for _ in range(2):
            self.client.evaluate("tok", fingerprint_event_id="evt", event="signup", attempt_id=attempt,
                                 signup_timing=dict(timing, password="omit"))
            self.assertEqual(self.body(), {"token": "tok", "fingerprintEventId": "evt", "event": "signup",
                                           "attemptId": attempt, "signupTiming": timing})
        for event in ("login", "checkout"):
            self.client.evaluate("tok", event=event, attempt_id=attempt)
            self.assertEqual(self.body(), {"token": "tok", "event": event, "attemptId": attempt})
        with self.assertRaisesRegex(SentinelError, "attempt_id"):
            self.client.evaluate("tok", event="signup", attempt_id="bad")
        with self.assertRaisesRegex(SentinelError, "attempt_id"):
            self.client.evaluate("tok", event="logout", attempt_id=attempt)
        with self.assertRaisesRegex(SentinelError, "signup_timing"):
            self.client.evaluate("tok", event="login", signup_timing=timing)
        for invalid in (dict(browser="unknown"), dict(waitMs=-1), dict(waitMs=1.5), dict(waitMs=True)):
            with self.assertRaisesRegex(SentinelError, "signup_timing"):
                self.client.evaluate("tok", event="signup", signup_timing=dict(timing, **invalid))

    def test_agent_request_only_forwards_web_bot_auth_components(self):
        request = {"host": "shop.example", "signatureAgent": '"https://agent.example"',
                   "signatureInput": 'sig=("@authority")', "signature": "sig=:YWJjZA==:",
                   "method": "GET", "path": "/products"}
        agent = {"id": "gptbot", "name": "GPTBot", "provider": "OpenAI", "type": "ai_crawler",
                 "detection_method": "self_declared", "detection_signals": ["user_agent"]}
        self.server.reply = (200, json.dumps({"decision": "allow", "agent": agent}).encode(), {})
        result = self.client.evaluate("tok", user_agent="GPTBot/1.0", record_agent=True,
                                      agent_request=dict(request, authorization="omit", cookie="omit"))
        self.assertEqual(self.body(), {"token": "tok", "userAgent": "GPTBot/1.0",
                                       "agentRequest": request, "recordAgent": True})
        self.assertEqual(result.agent, agent)
        with self.assertRaisesRegex(SentinelError, "token"):
            self.client.evaluate(" ", agent_request=request, record_agent=True)

    def test_fixed_list_fields_are_read_like_the_api_reads_them(self):
        for action in ("checkout", "account_recovery"):
            self.client.evaluate("tok", event=action)
            self.assertEqual(self.body(), {"token": "tok", "event": action})
        self.client.evaluate("tok", "evt", event=" Password_Change ", reason="FORGOT",
                             verification_type="Security_Key", verified_event="SignUp")
        self.assertEqual(self.body(), {"token": "tok", "fingerprintEventId": "evt", "event": "password_change",
                                       "reason": "forgot", "verificationType": "security_key",
                                       "verifiedEvent": "signup"})

    def test_values_the_api_would_ignore_or_misread_are_refused_before_sending(self):
        cases = [
            (dict(event="signin"), r"event must be one of login, signup, password_change, verification, logout, account_change, checkout, account_recovery\.$"),
            (dict(event=42), r"event must be one of"),
            (dict(event="login", reason="expired"), r"reason must be one of user, forgot, forced\.$"),
            (dict(event="verification", verification_type="totp"), r"verification_type must be one of email, sms, phone_call, app, push, security_key, captcha"),
            (dict(event="verification", verified_event="checkout"), r"verified_event must be one of login, signup, password_change, account_change"),
            (dict(event="login", login_succeeded="true"), r"login_succeeded must be True or False"),
            (dict(event="password_change", succeeded=1), r"succeeded must be True or False"),
            (dict(tz=3), r"tz must be a string"),
            (dict(phone=4420794609), r"phone must be a string"),
            (dict(event="login", user_agent=["Mozilla"]), r"user_agent must be a string"),
            (dict(record_agent=1), r"record_agent must be True or False"),
            (dict(agent_request=[]), r"agent_request must be a dictionary"),
            (dict(agent_request={"host": "shop.example"}), r"agent_request.signatureAgent"),
            (dict(agent_request={"host": "a\nb"}), r"agent_request.host"),
            (dict(event="login", ip=("81.20.33.4",)), r"ip must be a string"),
            (dict(event="login", session_id="x" * 257), r"session_id must be a string or an int of at most 256 characters"),
            (dict(event="login", session_id=True), r"session_id must be"),
            (dict(event="login", session_id=1.5), r"session_id must be"),
        ]
        for extra, message in cases:
            with self.subTest(extra=extra):
                with self.assertRaisesRegex(SentinelError, message):
                    self.client.evaluate("tok", "evt", **extra)
        self.assertEqual(self.server.calls, [], "nothing reached the API")
        self.client.evaluate("tok", "evt", event="login", session_id="x" * 256)
        self.assertEqual(len(self.server.calls), 1, "256 characters is still fine")

    def test_the_four_account_events_go_without_a_token(self):
        for event in ("password_change", "verification", "logout", "account_change"):
            with self.subTest(event=event):
                self.client.evaluate(event=event, account_id="u_42")
                self.assertEqual(self.body(), {"accountId": "u_42", "event": event})
                self.client.evaluate("tok", event=event, account_id="u_42")
                self.assertEqual(self.body(), {"token": "tok", "accountId": "u_42", "event": event})
                with self.assertRaisesRegex(SentinelError, r"token \(client-side Sentinel token\) must be a string"):
                    self.client.evaluate(12345, event=event, account_id="u_42")

    def test_a_login_a_signup_and_a_plain_check_still_need_the_token(self):
        for kwargs in (dict(event="login", account_id="u"), dict(event="signup", account_id="u"),
                       dict(), dict(account_id="u"), dict(token="", event="login")):
            with self.subTest(kwargs=kwargs):
                with self.assertRaisesRegex(SentinelError, r"token \(client-side Sentinel token\) is required \(only the account events password_change, verification, logout and account_change can be sent without it\)"):
                    self.client.evaluate(**kwargs)
        self.assertEqual(self.server.calls, [])

    def test_a_token_that_is_only_whitespace_counts_as_missing(self):
        blanks = (" ", "\t\n", "\u00a0", "\ufeff", "\u2028", "\u3000",
                  " \u00a0\t\ufeff\r\n\v\f\u1680\u2000\u200a\u202f\u205f ")
        for token in blanks:
            with self.subTest(token=token):
                with self.assertRaisesRegex(SentinelError, r"token \(client-side Sentinel token\) is required"):
                    self.client.evaluate(token, "evt")
                with self.assertRaisesRegex(SentinelError, r"token \(client-side Sentinel token\) is required"):
                    self.client.evaluate(token, event="login", account_id="u")
        self.assertEqual(self.server.calls, [], "nothing reached the API")
        # An account event may go without the token: a blank one is left out, as none.
        self.client.evaluate(" \u00a0", event="logout", account_id="u_42")
        self.assertEqual(self.body(), {"accountId": "u_42", "event": "logout"})
        # A token the API reads as a token goes as given: padded, or a character
        # JavaScript's trim() keeps (str.strip() would drop U+0085 and U+001C).
        for token in (" tok ", "\u200b", "\u180e", "\u0085", "\u001c"):
            with self.subTest(token=token):
                self.client.evaluate(token, "evt")
                self.assertEqual(self.body()["token"], token)

    def test_legacy_phone_is_omitted_but_email_and_phone_call_verification_work(self):
        self.client.evaluate(event="verification", verification_type="phone_call",
                             email="a@example.com", phone="+44 20 7946 0958")
        self.assertEqual(self.body(), {"event": "verification", "verificationType": "phone_call",
                                       "email": "a@example.com"})

    def test_current_login_reports_disposable_domain_without_provider_scores(self):
        email = {"disposable": True, "checked": False, "why": "not_available"}
        answer = {"decision": "review", "reasons": ["disposable_email"], "email": email}
        self.server.reply = (200, json.dumps(answer).encode(), {})
        result = self.client.evaluate("tok", "evt", event="login", login_succeeded=False,
                                      account_id="u", email="a@example.com")
        self.assertEqual(result.email, email)
        self.assertEqual((result.account_takeover, result.account_event, result.phone), (None, None, None))

    def test_historical_answer_fields_land_on_the_result(self):
        answer = {"decision": "review", "reasons": ["account_takeover_risk", "phone_high_risk"], "degraded": True,
                  "account_takeover": {"checked": True, "score": 91, "risk": "high", "signals": ["new_location"]},
                  "email": {"disposable": False, "checked": False, "why": "quota"},
                  "phone": {"checked": True, "score": 89, "risk": "high", "signals": ["invalid"]},
                  "timezone": {"reported": "Europe/Tallinn", "country": "EE", "matches_ip": True, "checked": True},
                  "device_evidence": "not_sent", "evidence": {"network_age_s": 3}, "rule_matched": ["vpn"],
                  "evaluated_in_ms": 28}
        self.server.reply = (200, json.dumps(answer).encode(), {})
        result = self.client.evaluate("tok", "evt", event="login", account_id="u")
        self.assertEqual(result.account_takeover, answer["account_takeover"])
        self.assertEqual(result.email, answer["email"])
        self.assertEqual(result.phone, answer["phone"])
        self.assertEqual(result.timezone, answer["timezone"])
        self.assertTrue(result.degraded)
        self.assertEqual((result.device_evidence, result.evidence, result.rule_matched, result.exception_matched,
                          result.evaluated_in_ms), ("not_sent", {"network_age_s": 3}, ["vpn"], None, 28))
        self.assertIsNone(result.account_event)
        self.server.reply = (200, b'{"decision":"allow","degraded":true,"account_event":{"event":"logout","recorded":true}}', {})
        logout = self.client.evaluate(event="logout", account_id="u")
        self.assertEqual(logout.account_event, {"event": "logout", "recorded": True})
        self.assertEqual((logout.account_takeover, logout.phone, logout.timezone, logout.sandbox, logout.sample),
                         (None, None, None, False, False))
        # A sandbox or sample answer is a fixture through the new fields too.
        self.server.reply = (200, b'{"decision":"allow","sandbox":true,"test":true}', {})
        sandbox = self.client.evaluate("test_clean")
        self.assertTrue(sandbox.sandbox)
        self.assertTrue(sandbox.is_fixture)
        self.assertTrue(EvaluateResult(decision="allow", sample=True).is_blocked)

    def test_setup_status_gets_v1_setup_with_the_key_and_returns_the_answer_as_is(self):
        answer = {"status": "missing_device", "complete": True, "message": "A check arrived, but the browser part is missing.",
                  "verification": {"scope": "workspace", "state": "unscoped"},
                  "next_step": "Send sentinel_fp as fingerprintEventId.", "last_check_at": "2026-10-27T10:00:00.000Z",
                  "complete_checks": 1, "last_complete_at": "2026-10-27T09:51:00.000Z",
                  "website": {"confirmed": True, "origin": "https://shop.example"},
                  "script_seen": {"origin": "https://shop.example", "at": "2026-10-27T09:59:00.000Z", "verified": False},
                  "site_id": "site_0123456789abcdef", "key_type": "live", "docs": "https://maskbreak.com/integrate.md",
                  "future_field": 1}
        self.server.reply = (200, json.dumps(answer).encode(), {})
        self.assertEqual(self.client.setup_status(), answer)
        method, path, headers, body = self.server.calls[0]
        self.assertEqual((method, path, body), ("GET", "/v1/setup", b""))
        self.assertEqual(headers["Authorization"], "Bearer sk_live_fields")
        self.assertEqual(headers["User-Agent"], "maskbreak-python/" + maskbreak.__version__)
        self.assertIn("verification", maskbreak.SetupStatus.__annotations__)
        answer.update(complete=False, website={"confirmed": False, "origin": None}, script_seen=None,
                      verification={"scope": "form", "state": "incomplete", "project_id": 7,
                                    "event": "signup", "origin": "https://shop.example"})
        self.server.reply = (200, json.dumps(answer).encode(), {})
        self.assertEqual(self.client.setup_status(), answer)
        self.server.reply = (401, b'{"error":"Invalid API Key."}', {})
        with self.assertRaises(SentinelError) as caught:
            self.client.setup_status()
        self.assertEqual((caught.exception.status, caught.exception.body), (401, {"error": "Invalid API Key."}))


class MissingBrowserPartWarningTests(FixtureServerTestCase):
    """0.4.0: one warning per process for a check sent without the browser part."""

    def setUp(self):
        self.server.calls = []
        self.server.reply = (200, b'{"decision":"allow"}', {})
        self.saved = maskbreak._missing_browser_part_warned
        maskbreak._missing_browser_part_warned = False   # a process that has not warned yet

    def tearDown(self):
        maskbreak._missing_browser_part_warned = self.saved

    def caught(self, run):
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            run()
        return [w for w in seen if issubclass(w.category, MissingBrowserPartWarning)]

    def test_once_per_process_without_the_key_or_visitor_data(self):
        key = "sk_live_warning_secret_987"

        def run():
            client = Sentinel(key, self.endpoint)
            client.evaluate("eyJ.live.token", email="visitor@example.com", ip="81.20.33.4")
            client.evaluate("eyJ.live.token")
            Sentinel(key, self.endpoint).evaluate("eyJ.live.token", "")
        seen = self.caught(run)
        self.assertEqual(len(seen), 1, "one warning, however many checks and clients")
        text = str(seen[0].message)
        self.assertIn("sent without fingerprint_event_id", text)
        self.assertIn("keep the script on the page with your form and forward its sentinel_fp field "
                      "(or the fingerprintEventId from Sentinel.collect()) as fingerprint_event_id", text)
        self.assertIn("Sentinel(warn_missing_browser_part=False) turns it off", text)
        for secret in (key, "eyJ.live.token", "visitor@example.com", "81.20.33.4"):
            self.assertNotIn(secret, text)
        self.assertEqual(seen[0].filename, __file__, "the warning points at the line that called evaluate()")
        self.assertEqual(len(self.server.calls), 3, "the checks were sent all the same")

    def test_the_option_turns_it_off_without_using_it_up(self):
        def run():
            Sentinel("k", self.endpoint, warn_missing_browser_part=False).evaluate("eyJ.live.token")
        self.assertEqual(self.caught(run), [])
        self.assertFalse(maskbreak._missing_browser_part_warned)
        self.assertEqual(len(self.caught(lambda: Sentinel("k", self.endpoint).evaluate(
            "eyJ.live.token", event="login", account_id="u"))), 1)

    def test_quiet_with_the_browser_part_a_test_token_or_an_account_event(self):
        def run():
            client = Sentinel("k", self.endpoint)
            client.evaluate("eyJ.live.token", "evt")
            client.evaluate("test_vpn")
            for event in ("password_change", "verification", "logout", "account_change"):
                client.evaluate(event=event, account_id="u")
            with self.assertRaises(SentinelError):
                client.evaluate(event="login")
        self.assertEqual(self.caught(run), [])

    def test_a_filter_that_ignores_the_category_silences_it(self):
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            warnings.filterwarnings("ignore", category=MissingBrowserPartWarning)
            Sentinel("k", self.endpoint).evaluate("eyJ.live.token")
        self.assertEqual([w for w in seen if issubclass(w.category, MissingBrowserPartWarning)], [])


class VersionTests(unittest.TestCase):
    def test_distribution_and_module_names_and_versions_match(self):
        pyproject = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text()
        self.assertRegex(pyproject, r'(?m)^name = "maskbreak"$')
        self.assertEqual(Sentinel.__module__, "maskbreak")
        self.assertEqual(re.search(r'^version = "([^"]+)"', pyproject, re.M).group(1), maskbreak.__version__)


if __name__ == "__main__":
    unittest.main()
