"""Runnable FastAPI Host Application with Evidence-Aware Session Defense.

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
import struct
import time
from typing import Dict, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from sessionlock import (
    ActionSensitivity,
    DecisionResult,
    FastAPISessionLock,
    SQLiteSessionStore,
)

app = FastAPI(
    title="FastAPI Evidence-Aware Host Application",
    description="Example enterprise host application protected by SessionLock middleware",
    version="2.0.0",
)

# Demo Database & Storage
db_path = os.path.join(os.path.dirname(__file__), "fastapi_sessionlock.sqlite3")
store = SQLiteSessionStore(db_path)

# Host Server-Side Session Registry (In production, stored in Redis/Postgres/DB)
SERVER_SESSIONS: Dict[str, Dict] = {}
REVOKED_SESSIONS = set()

DEMO_TOTP_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
DEMO_USERNAME = "alice"
DEMO_PASSWORD = "password123"


def totp_code(secret: str, timestamp: Optional[float] = None) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    counter = int((timestamp if timestamp is not None else time.time()) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return "%06d" % (binary % 1000000)


def verify_totp(secret: str, code: str) -> bool:
    if not code or len(code) != 6 or not code.isdigit():
        return False
    now = time.time()
    for offset in (-1, 0, 1):
        if hmac.compare_digest(totp_code(secret, now + offset * 30), code):
            return True
    return False


# Host Session Resolvers and Callbacks
def resolve_host_session(request: Request) -> Optional[Dict]:
    auth_header = request.headers.get("Authorization") or ""
    session_id = request.headers.get("X-Session-ID") or request.cookies.get("session_id")
    if auth_header.startswith("Bearer "):
        session_id = auth_header[7:].strip()

    if not session_id or session_id in REVOKED_SESSIONS:
        return None
    return SERVER_SESSIONS.get(session_id)


def invalidate_host_session(request: Request) -> None:
    session_id = request.headers.get("X-Session-ID") or request.cookies.get("session_id")
    if session_id:
        REVOKED_SESSIONS.add(session_id)
        SERVER_SESSIONS.pop(session_id, None)


async def host_step_up_handler(request: Request, result: DecisionResult):
    return JSONResponse(
        status_code=401,
        content={
            "error": "step_up_required",
            "message": "Step-up MFA verification required for this operation.",
            "reason": result.reason,
            "reason_codes": [c.value for c in result.reason_codes],
            "action_sensitivity": result.action_sensitivity.value,
            "demo_totp_code": totp_code(DEMO_TOTP_SECRET),
        },
        headers={"WWW-Authenticate": "SessionLock-StepUp"},
    )


async def host_restrict_handler(request: Request, result: DecisionResult):
    return JSONResponse(
        status_code=403,
        content={
            "error": "action_restricted",
            "message": "Action restricted due to evidence uncertainty on high-impact operation.",
            "reason": result.reason,
            "reason_codes": [c.value for c in result.reason_codes],
            "action_sensitivity": result.action_sensitivity.value,
        },
        headers={"X-SessionLock-Action": "Restricted"},
    )


async def host_revoke_handler(request: Request, result: DecisionResult):
    invalidate_host_session(request)
    return JSONResponse(
        status_code=403,
        content={
            "error": "session_revoked",
            "message": "Session terminated due to high-assurance compromise / stolen-cookie replay evidence.",
            "reason": result.reason,
            "reason_codes": [c.value for c in result.reason_codes],
        },
        headers={"X-SessionLock-Action": "Revoked"},
    )


# Attach Evidence-Aware Middleware Adapter
session_lock = FastAPISessionLock(
    store=store,
    session_resolver=resolve_host_session,
    session_invalidator=invalidate_host_session,
    on_step_up=host_step_up_handler,
    on_restrict=host_restrict_handler,
    on_revoke=host_revoke_handler,
    trusted_proxy_hops=int(os.environ.get("SESSIONLOCK_TRUSTED_PROXY_HOPS", "0")),
)


class LoginRequest(BaseModel):
    username: str
    password: str
    code: str


class StepUpRequest(BaseModel):
    code: str


@app.get("/")
@session_lock.protect(sensitivity=ActionSensitivity.PUBLIC)
async def index():
    return {
        "app": "FastAPI Evidence-Aware Demo App",
        "demo_credentials": {
            "username": DEMO_USERNAME,
            "password": DEMO_PASSWORD,
            "totp_code": totp_code(DEMO_TOTP_SECRET),
        },
        "routes": {
            "POST /login": "Authenticate username, password, and TOTP; returns session_id",
            "GET /profile": "LOW sensitivity: tolerated weak client-asserted changes",
            "GET /settings": "MEDIUM sensitivity: requires step-up when context drifts",
            "POST /export": "HIGH sensitivity: requires fresh step-up verification",
            "POST /admin/reset-system": "CRITICAL sensitivity: restricted under evidence drift",
            "POST /step-up/verify": "Verify TOTP and refresh session baseline",
            "POST /logout": "Terminate session and clear baseline",
        },
    }


@app.post("/login")
async def login(req: LoginRequest, request: Request, response: Response):
    if req.username != DEMO_USERNAME or req.password != DEMO_PASSWORD:
        raise HTTPException(status_code=401, detail="Invalid username or password")

    if not verify_totp(DEMO_TOTP_SECRET, req.code):
        raise HTTPException(
            status_code=401,
            detail=f"Invalid TOTP code. Demo code is {totp_code(DEMO_TOTP_SECRET)}",
        )

    session_id = f"sess_{hashlib.sha256(os.urandom(16)).hexdigest()[:24]}"
    session_data = {
        "session_id": session_id,
        "sessionlock_id": session_id,
        "username": req.username,
        "authenticated": True,
        "created_at": time.time(),
    }
    SERVER_SESSIONS[session_id] = session_data

    # Capture initial verified baseline in SessionLock
    session_lock.create_baseline(request, session_data)
    response.set_cookie(key="session_id", value=session_id, httponly=True, samesite="lax")

    return {
        "status": "authenticated",
        "session_id": session_id,
        "user": req.username,
        "message": "Baseline captured. Use session_id in X-Session-ID header or cookie.",
    }


@app.get("/profile")
@session_lock.protect(sensitivity=ActionSensitivity.LOW)
async def profile(request: Request):
    session_data = resolve_host_session(request)
    return {
        "status": "profile_accessed",
        "sensitivity": "LOW",
        "user": session_data.get("username") if session_data else None,
        "note": "Allowed even if client-asserted User-Agent changed without network drift.",
    }


@app.get("/settings")
@session_lock.protect(sensitivity=ActionSensitivity.MEDIUM)
async def settings(request: Request):
    session_data = resolve_host_session(request)
    return {
        "status": "settings_accessed",
        "sensitivity": "MEDIUM",
        "user": session_data.get("username") if session_data else None,
        "note": "Step-up challenge triggered if context drift exceeds policy threshold.",
    }


@app.post("/export")
@session_lock.protect(sensitivity=ActionSensitivity.HIGH)
async def export_data(request: Request):
    session_data = resolve_host_session(request)
    return {
        "status": "data_exported",
        "sensitivity": "HIGH",
        "records_exported": 150,
        "user": session_data.get("username") if session_data else None,
    }


@app.post("/admin/reset-system")
@session_lock.protect(sensitivity=ActionSensitivity.CRITICAL)
async def reset_system(request: Request):
    return {
        "status": "critical_operation_executed",
        "sensitivity": "CRITICAL",
        "note": "Immediately restricted if any evidence uncertainty is detected.",
    }


@app.post("/step-up/verify")
async def step_up_verify(req: StepUpRequest, request: Request):
    session_data = resolve_host_session(request)
    if not session_data:
        raise HTTPException(status_code=401, detail="No active session found")

    if not verify_totp(DEMO_TOTP_SECRET, req.code):
        raise HTTPException(status_code=401, detail="Invalid TOTP step-up code")

    # Refresh verified baseline with current request context
    session_lock.accept_context_after_step_up(request, session_data)
    return {
        "status": "step_up_success",
        "message": "Baseline refreshed with current evidence. Access restored.",
    }


@app.post("/logout")
async def logout(request: Request, response: Response):
    session_data = resolve_host_session(request)
    if session_data:
        key = session_lock.session_key(session_data)
        store.delete_baseline(key)
        invalidate_host_session(request)
    response.delete_cookie(key="session_id")
    return {"status": "logged_out"}


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", "5002"))
    print(f"Starting FastAPI Evidence-Aware Host App at http://127.0.0.1:{port}")
    print(f"Demo credentials: alice / password123 | TOTP: {totp_code(DEMO_TOTP_SECRET)}")
    uvicorn.run(app, host="127.0.0.1", port=port)
