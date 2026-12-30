"""Flask example — route signup risk; a VPN alone means review, not block.

Run:
    pip install flask maskbreak
    export MASKBREAK_API_KEY=sk_live_...
    python flask_signup_guard.py
"""

import json
import os
from flask import Flask, abort, jsonify, request

from maskbreak import Sentinel, SentinelError

app = Flask(__name__)
sentinel = Sentinel()  # reads MASKBREAK_API_KEY (older SENTINEL_KEY still works)


@app.route("/signup", methods=["POST"])
def signup() -> object:
    payload = request.get_json(silent=True) or request.form
    email = payload.get("email") if isinstance(payload, dict) else None
    if not isinstance(email, str) or not email.strip():
        abort(400, "missing email")
    # Accept both Sentinel.collect() JSON and the script's native form fields.
    token = payload.get("token") or payload.get("monocle")
    probe = payload.get("browserProbe") or payload.get("sentinel_probe")
    if isinstance(probe, dict):
        probe = json.dumps(probe, separators=(",", ":"))

    # No token (a blocked collector) raises SentinelError too: it lands in the fallback below.
    try:
        result = sentinel.evaluate(
            event="signup",
            token=token,
            fingerprint_event_id=payload.get("fingerprintEventId") or payload.get("sentinel_fp"),
            browser_probe=probe,
            tz=payload.get("tz") or payload.get("sentinel_tz"),
            email=email.strip().lower(),
        )
    except SentinelError as e:
        # Explicit fail-open demo policy; do not reuse for sensitive mutations.
        app.logger.warning("Sentinel unavailable: %s", e)
        result = None

    if result and result.is_blocked:
        return jsonify({"error": "Signup blocked", "reasons": result.reasons}), 403

    if result and result.decision == "review":
        # Soft challenge: email verification, manual review, slower onboarding, etc.
        return jsonify({"ok": True, "needs_verification": True})

    return jsonify({"ok": True})


if __name__ == "__main__":
    app.run(port=int(os.environ.get("PORT", 5000)), debug=False)
