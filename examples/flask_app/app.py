"""Runnable Flask Host Application with Evidence-Aware Session Defense.

Demonstrates:
- Host-controlled server-side authentication and TOTP MFA
- Route-level sensitivity tiers: PUBLIC, LOW, MEDIUM, HIGH, CRITICAL
- Host callbacks for STEP_UP, RESTRICT, and REVOKE
- Safe offline enforcement (does not depend on the operator dashboard)
"""

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time

from flask import (
    Flask,
    abort,
    g,
    jsonify,
    redirect,
    render_template_string,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from sessionlock import (
    ActionSensitivity,
    FlaskSessionLock,
    SQLiteSessionStore,
    load_or_create_local_secret_key,
)

app = Flask(__name__)
app.secret_key = load_or_create_local_secret_key(
    os.path.join(app.instance_path, "flask_demo.secret"), "FLASK_DEMO_SECRET_KEY"
)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_NAME="flask_demo_session",
)

db_path = os.path.join(app.instance_path, "flask_demo_sessionlock.sqlite3")
store = SQLiteSessionStore(db_path)

# Demo TOTP secret
DEMO_TOTP_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
DEMO_USERNAME = "alice"
DEMO_PASSWORD_HASH = generate_password_hash("password123")


def totp_code(secret, timestamp=None):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    counter = int((timestamp if timestamp is not None else time.time()) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return "%06d" % (binary % 1000000)


def verify_totp(secret, code):
    if not code or len(code) != 6 or not code.isdigit():
        return False
    now = time.time()
    for offset in (-1, 0, 1):
        if hmac.compare_digest(totp_code(secret, now + offset * 30), code):
            return True
    return False


# Host Callbacks
def handle_step_up(result):
    session["step_up_reason"] = result.get("reason", "Additional verification required.")
    return (
        render_template_string(
            """<!doctype html>
<html>
<head><title>Step-Up Verification Required</title></head>
<body style="font-family:sans-serif; max-width:600px; margin:40px auto; padding:20px; line-height:1.5;">
  <h2>Step-Up Identity Verification Required</h2>
  <p style="color:#d9534f;"><strong>Reason:</strong> {{ reason }}</p>
  <p>Sensitivity: <code>{{ result.action_sensitivity }}</code> | Risk: <code>{{ result.risk }}</code></p>
  <form method="post" action="/step-up/verify">
    <label>Enter 6-digit Authenticator Code (Demo Code: <b>{{ demo_code }}</b>):</label><br>
    <input type="text" name="totp_code" maxlength="6" autofocus style="padding:8px; font-size:18px; margin:10px 0;"><br>
    <button type="submit" style="padding:10px 20px; background:#0275d8; color:#fff; border:none; border-radius:4px;">Verify & Continue</button>
  </form>
</body>
</html>""",
            reason=result.get("reason"),
            result=result,
            demo_code=totp_code(DEMO_TOTP_SECRET),
        ),
        401,
        {"WWW-Authenticate": "SessionLock-StepUp"},
    )


def handle_restrict(result):
    return (
        jsonify({
            "error": "action_restricted",
            "decision": result["decision"],
            "reason": result["reason"],
            "reason_codes": result["reason_codes"],
            "action_sensitivity": result["action_sensitivity"],
        }),
        403,
        {"X-SessionLock-Action": "Restricted"},
    )


def handle_revoke(result):
    session.clear()
    return (
        jsonify({
            "error": "session_revoked",
            "decision": result["decision"],
            "reason": result["reason"],
            "reason_codes": result["reason_codes"],
        }),
        403,
        {"X-SessionLock-Action": "Revoked"},
    )


# Attach Evidence-Aware Middleware Adapter
session_lock = FlaskSessionLock(
    app=app,
    store=store,
    trusted_proxy_hops=int(os.environ.get("SESSIONLOCK_TRUSTED_PROXY_HOPS", "0")),
    on_step_up=handle_step_up,
    on_restrict=handle_restrict,
    on_revoke=handle_revoke,
)


@app.route("/")
@session_lock.protect(sensitivity=ActionSensitivity.PUBLIC)
def index():
    return jsonify({
        "app": "Flask Evidence-Aware Demo App",
        "authenticated": bool(session.get("authenticated")),
        "user": session.get("username"),
        "routes": {
            "/login": "POST username=alice password=password123 code=<totp>",
            "/profile": "GET (LOW sensitivity)",
            "/settings": "GET (MEDIUM sensitivity)",
            "/export": "POST (HIGH sensitivity)",
            "/admin/reset-system": "POST (CRITICAL sensitivity)",
        },
    })


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or request.form
    username = data.get("username", "")
    password = data.get("password", "")
    code = data.get("code", "")

    if username != DEMO_USERNAME or not check_password_hash(DEMO_PASSWORD_HASH, password):
        return jsonify({"error": "invalid_credentials"}), 401

    if not verify_totp(DEMO_TOTP_SECRET, code):
        return jsonify({
            "error": "invalid_mfa_code",
            "hint": f"Use valid TOTP code: {totp_code(DEMO_TOTP_SECRET)}",
        }), 401

    session["authenticated"] = True
    session["username"] = username
    session["last_login_at"] = time.time()

    # Capture initial verified baseline in SessionLock
    session_lock.create_baseline(request, session)
    return jsonify({"status": "authenticated", "user": username})


@app.route("/profile")
@session_lock.protect(sensitivity=ActionSensitivity.LOW)
def profile():
    return jsonify({
        "status": "profile_accessed",
        "sensitivity": "LOW",
        "user": session.get("username"),
        "note": "Allowed even if weak client-asserted header changed.",
    })


@app.route("/settings")
@session_lock.protect(sensitivity=ActionSensitivity.MEDIUM)
def settings():
    return jsonify({
        "status": "settings_accessed",
        "sensitivity": "MEDIUM",
        "user": session.get("username"),
        "security": "Requires step-up if context drift exceeds policy threshold.",
    })


@app.route("/export", methods=["GET", "POST"])
@session_lock.protect(sensitivity=ActionSensitivity.HIGH)
def export_data():
    return jsonify({
        "status": "data_exported",
        "sensitivity": "HIGH",
        "records": 42,
        "note": "Requires fresh authenticator verification.",
    })


@app.route("/admin/reset-system", methods=["POST"])
@session_lock.protect(sensitivity=ActionSensitivity.CRITICAL)
def reset_system():
    return jsonify({
        "status": "critical_operation_executed",
        "sensitivity": "CRITICAL",
        "warning": "Restricted immediately if any evidence uncertainty exists.",
    })


@app.route("/step-up/verify", methods=["POST"])
def step_up_verify():
    code = (request.form.get("totp_code") or request.get_json(silent=True) or {}).get("code")
    if not code and request.form.get("totp_code"):
        code = request.form.get("totp_code")

    if not verify_totp(DEMO_TOTP_SECRET, code):
        return jsonify({"error": "step_up_failed", "detail": "Invalid TOTP code"}), 401

    # Refresh verified baseline with current request context
    session_lock.accept_context_after_step_up(request, session)
    return jsonify({
        "status": "step_up_success",
        "message": "Baseline refreshed with current evidence. Access restored.",
    })


@app.route("/logout", methods=["POST"])
def logout():
    session_lock.clear_baseline(session)
    session.clear()
    return jsonify({"status": "logged_out"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5001"))
    print(f"Starting Flask Evidence-Aware Host App at http://127.0.0.1:{port}")
    print(f"Demo credentials: alice / password123 | TOTP code: {totp_code(DEMO_TOTP_SECRET)}")
    app.run(host="127.0.0.1", port=port, debug=True)
