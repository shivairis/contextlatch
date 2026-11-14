"""A separate host application demonstrating SessionLock integration."""

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time

from flask import Flask, abort, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from sessionlock import (
    SessionLock,
    SQLiteSessionStore,
    load_or_create_local_secret_key,
)

app = Flask(__name__)
app.secret_key = load_or_create_local_secret_key(
    os.path.join(app.instance_path, "flask.secret"), "HOST_APP_SECRET_KEY"
)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")


def load_totp_secret():
    """Load a Base32 TOTP seed, creating a private local demo seed if needed."""
    configured = os.environ.get("SESSIONLOCK_DEMO_TOTP_SECRET")
    path = os.path.join(app.instance_path, "totp.secret")
    if configured:
        secret = configured.strip().replace(" ", "").upper()
    else:
        os.makedirs(app.instance_path, exist_ok=True)
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            os.chmod(path, 0o600)
            with open(path, "r", encoding="ascii") as secret_file:
                secret = secret_file.read().strip()
        else:
            secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
            try:
                os.write(descriptor, secret.encode("ascii"))
            finally:
                os.close(descriptor)
    try:
        decoded_secret = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
        if len(decoded_secret) < 20:
            raise ValueError("TOTP secret must contain at least 160 bits.")
    except Exception as error:
        raise ValueError("SESSIONLOCK_DEMO_TOTP_SECRET must be valid Base32 with at least 160 bits.") from error
    return secret


TOTP_SECRET = load_totp_secret()
TOTP_COUNTER_KEY = "account:member"
TOTP_FAILURE_WINDOW = 300
LOGIN_FAILURE_WINDOW = 300
LOGIN_FAILURE_LIMIT = 5
LOGIN_COUNTER_KEY = "account:integration-demo"
SESSION_IDLE_TIMEOUT_SECONDS = 15 * 60
DEMO_USERNAME = os.environ.get("SESSIONLOCK_DEMO_USERNAME", "member")
DEMO_PASSWORD = os.environ.get("SESSIONLOCK_DEMO_PASSWORD", "demo-pass")
if not DEMO_USERNAME or not DEMO_PASSWORD:
    raise ValueError("Demo username and password must not be empty.")
DEMO_PASSWORD_HASH = generate_password_hash(
    DEMO_PASSWORD,
    method="pbkdf2:sha256",
)


def totp_code(secret, timestamp=None):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    counter = int((timestamp if timestamp is not None else time.time()) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return "%06d" % (binary % 1000000)


def matching_totp_counter(secret, supplied_code):
    if (
        not supplied_code
        or len(supplied_code) != 6
        or not supplied_code.isascii()
        or not supplied_code.isdigit()
    ):
        return None
    now = time.time()
    matches = []
    for interval in (-1, 0, 1):
        counter = int(now // 30) + interval
        if counter >= 0 and hmac.compare_digest(
            totp_code(secret, counter * 30), supplied_code
        ):
            matches.append(counter)
    return max(matches) if matches else None

# A host app creates the extension and supplies its own outcome handlers.
session_lock = SessionLock(
    app,
    store=SQLiteSessionStore(os.path.join(app.instance_path, "sessionlock.sqlite3")),
)


def csrf_token():
    token = session.get("csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def protect_post_forms():
    if request.method == "POST":
        expected = session.get("csrf_token", "")
        supplied = request.form.get("csrf_token", "")
        if not expected or not supplied or not hmac.compare_digest(expected, supplied):
            abort(400, description="This form expired or could not be verified. Reload the page and try again.")


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; base-uri 'self'; form-action 'self'; "
        "frame-ancestors 'none'; object-src 'none'; script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "font-src 'self' data:; connect-src 'self'",
    )
    response.headers.setdefault(
        "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
    )
    if request.endpoint != "static":
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.errorhandler(400)
def bad_request(error):
    return render_template(
        "error.html",
        message=getattr(error, "description", "Reload the page and try again."),
    ), 400


@app.before_request
def require_host_authentication():
    if session.get("authenticated") and request.endpoint != "login":
        last_activity = session.get("last_activity_at")
        now = time.time()
        if last_activity and now - last_activity >= SESSION_IDLE_TIMEOUT_SECONDS:
            session_lock.record_event(
                session,
                "Session expired",
                "The host application ended the session after 15 minutes without activity.",
                "revoke",
            )
            session_lock.clear_baseline(session)
            session.clear()
            return redirect(url_for("login", expired="1"))
        session["last_activity_at"] = now

    if request.endpoint in ("workspace", "verify_step_up", "logout"):
        if not session.get("authenticated"):
            return redirect(url_for("login"))
        if request.endpoint == "workspace" and session.get("step_up_pending"):
            return render_template(
                "stepup.html",
                result=session.get("step_up_result", {}),
                error=None,
                events=session_lock.get_events(session),
            )


def step_up(result):
    session["step_up_pending"] = True
    session["step_up_result"] = result
    return render_template(
        "stepup.html",
        result=result,
        error=None,
        events=session_lock.get_events(session),
    )


def revoke(result):
    # SessionLock clears the Flask session before it invokes this callback.
    return render_template(
        "revoked.html",
        result=result,
    ), 403


@app.route("/", methods=["GET", "POST"])
def login():
    if session.get("authenticated"):
        return redirect(url_for("workspace"))
    error = None
    if request.method == "POST":
        attempts = session_lock.store.get_counter(
            LOGIN_COUNTER_KEY, "failed_login", LOGIN_FAILURE_WINDOW
        )
        if attempts >= LOGIN_FAILURE_LIMIT:
            error = "Sign-in is temporarily locked after five failed attempts. Wait five minutes and try again."
            return render_template(
                "login.html",
                error=error,
                totp_secret=TOTP_SECRET,
                expired=False,
                show_demo_credentials=(
                    "SESSIONLOCK_DEMO_USERNAME" not in os.environ
                    and "SESSIONLOCK_DEMO_PASSWORD" not in os.environ
                ),
                demo_username=DEMO_USERNAME,
            ), 429
        supplied_username = request.form.get("username", "")
        supplied_password = request.form.get("password", "")
        username_matches = hmac.compare_digest(
            supplied_username.encode("utf-8"), DEMO_USERNAME.encode("utf-8")
        )
        password_matches = check_password_hash(DEMO_PASSWORD_HASH, supplied_password)
        if username_matches and password_matches:
            session_lock.store.clear_counter(LOGIN_COUNTER_KEY, "failed_login")
            session.clear()
            session.update(
                authenticated=True,
                username=DEMO_USERNAME,
                last_activity_at=time.time(),
            )
            session_lock.create_baseline(request, session)
            return redirect(url_for("workspace"))
        attempts = session_lock.store.increment_counter(
            LOGIN_COUNTER_KEY, "failed_login", LOGIN_FAILURE_WINDOW
        )
        error = (
            "Sign-in is temporarily locked after five failed attempts. Wait five minutes and try again."
            if attempts >= LOGIN_FAILURE_LIMIT
            else "Those credentials were not accepted."
        )
    return render_template(
        "login.html",
        error=error,
        totp_secret=TOTP_SECRET,
        expired=request.args.get("expired") == "1",
        show_demo_credentials=(
            "SESSIONLOCK_DEMO_USERNAME" not in os.environ
            and "SESSIONLOCK_DEMO_PASSWORD" not in os.environ
        ),
        demo_username=DEMO_USERNAME,
    )


@app.route("/verify", methods=["POST"])
def verify_step_up():
    if not session.get("step_up_pending") or not session.get("step_up_result"):
        return redirect(url_for("workspace"))

    attempts = session_lock.store.get_counter(
        TOTP_COUNTER_KEY, "failed_totp", TOTP_FAILURE_WINDOW
    )
    if attempts >= 5:
        return render_template(
            "stepup.html",
            result=session["step_up_result"],
            error="Five incorrect codes within five minutes temporarily lock verification. Wait for that window to expire.",
            events=session_lock.get_events(session),
        ), 429

    matched_counter = matching_totp_counter(
        TOTP_SECRET, request.form.get("code", "").strip()
    )
    if (
        matched_counter is not None
        and session_lock.store.consume_totp_counter(TOTP_COUNTER_KEY, matched_counter)
    ):
        session_lock.store.clear_counter(TOTP_COUNTER_KEY, "failed_totp")
        session.pop("step_up_pending", None)
        session.pop("step_up_result", None)
        session_lock.accept_context_after_step_up(request, session)
        return redirect(url_for("workspace"))

    attempts = session_lock.store.increment_counter(
        TOTP_COUNTER_KEY, "failed_totp", TOTP_FAILURE_WINDOW
    )
    result = session["step_up_result"]
    session_lock.record_event(
        session,
        "TOTP verification failed",
        "Attempt %d of 5; submitted code was not stored." % attempts,
        "revoke" if attempts >= 5 else "step",
    )
    if attempts == 5:
        session_lock.record_event(
            session,
            "Step-up temporarily locked",
            "Five incorrect codes within five minutes. No submitted code was stored.",
            "revoke",
        )
    return render_template(
        "stepup.html",
        result=result,
        error=(
            "Five incorrect codes within five minutes temporarily lock verification. Wait for that window to expire."
            if attempts >= 5
            else "That code was not accepted. Enter the current code from your authenticator app."
        ),
        events=session_lock.get_events(session),
    ), 429 if attempts >= 5 else 401


@app.route("/workspace")
@session_lock.protect(on_step_up=step_up, on_revoke=revoke)
def workspace():
    return render_template(
        "workspace.html",
        result=g.sessionlock,
        events=session_lock.get_events(session),
    )


@app.route("/logout", methods=["POST"])
def logout():
    session_lock.record_event(
        session,
        "Session ended",
        "The user signed out of the host application.",
        "neutral",
    )
    session_lock.clear_baseline(session)
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
