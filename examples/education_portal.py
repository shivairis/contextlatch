"""Standalone education portal protected by the ContextLatch host adapter."""

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
from starlette.middleware.sessions import SessionMiddleware

from contextlatch import ContextLatchMiddleware, OrganizationControlClient, SessionContextGate


logger = logging.getLogger("contextlatch.education-portal")
PROJECT_ROOT = Path(__file__).resolve().parents[1]
INSTANCE = Path(os.environ.get("CONTEXTLATCH_INSTANCE", PROJECT_ROOT / "instance"))
DATABASE = Path(os.environ.get("CONTEXTLATCH_EDU_DATABASE", INSTANCE / "education-portal.sqlite3"))
CONSOLE_URL = os.environ.get("CONTEXTLATCH_CONTROL_URL", "http://127.0.0.1:8000").rstrip("/")
APP_ID = os.environ.get("CONTEXTLATCH_APP_ID", "")
APP_KEY = os.environ.get("CONTEXTLATCH_APP_KEY", "")
USERNAME = os.environ.get("CONTEXTLATCH_EDU_USERNAME", "student")
PASSWORD = os.environ.get("CONTEXTLATCH_EDU_PASSWORD", "study-demo-only")
COOKIE_KEY = os.environ.get("CONTEXTLATCH_EDU_COOKIE_KEY", "")
COOKIE_KEY_PATH = INSTANCE / "education-portal-cookie.secret"
TOTP_SECRET_PATH = INSTANCE / "education-portal-totp.secret"
HTTPS_COOKIES = bool(os.environ.get("RENDER")) or os.environ.get(
    "CONTEXTLATCH_EDU_HTTPS", "0"
).lower() in {"1", "true", "yes"}


def _private_secret(path, generator):
    INSTANCE.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        value = path.read_text(encoding="ascii").strip()
    else:
        value = generator()
        try:
            os.write(descriptor, value.encode("ascii"))
        finally:
            os.close(descriptor)
    if path.stat().st_mode & 0o077:
        os.chmod(path, 0o600)
    return value


if not COOKIE_KEY:
    COOKIE_KEY = _private_secret(COOKIE_KEY_PATH, lambda: secrets.token_urlsafe(48))
if len(COOKIE_KEY) < 32:
    raise RuntimeError("CONTEXTLATCH_EDU_COOKIE_KEY must contain at least 32 characters.")
TOTP_SECRET = os.environ.get("CONTEXTLATCH_EDU_TOTP_SECRET", "").strip()
if not TOTP_SECRET:
    TOTP_SECRET = _private_secret(
        TOTP_SECRET_PATH,
        lambda: base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("="),
    )
try:
    base64.b32decode(TOTP_SECRET + "=" * (-len(TOTP_SECRET) % 8))
except Exception as error:
    raise RuntimeError("CONTEXTLATCH_EDU_TOTP_SECRET must be a valid Base32 value.") from error
DATABASE.parent.mkdir(parents=True, exist_ok=True)


def _connect():
    database = sqlite3.connect(str(DATABASE), timeout=10)
    database.row_factory = sqlite3.Row
    database.execute("PRAGMA foreign_keys=ON")
    return database


COURSES = (
    ("cs101", "Computer Science", "Foundations of Computing", "Prof. Meera Rao", 82, "#6b7ed8"),
    ("ma102", "Mathematics", "Discrete Mathematics", "Dr. Arjun Nair", 76, "#d28c55"),
    ("ph103", "Physics", "Applied Physics", "Prof. Sara Thomas", 89, "#4f9d83"),
    ("ee104", "Electronics", "Digital Systems", "Dr. Kiran Shah", 91, "#9a72bd"),
)
PAPERS = (
    {
        "id": "cs101-midterm",
        "course_id": "cs101",
        "title": "Foundations · Mid-semester",
        "kind": "MID-SEMESTER",
        "date": "2026-10-18",
        "duration": 30,
        "questions": [
            {"id": "q1", "prompt": "Which structure follows the last-in, first-out rule?", "options": ["Queue", "Stack", "Tree", "Graph"], "answer": 1},
            {"id": "q2", "prompt": "What is the worst-case time complexity of binary search on a sorted array?", "options": ["O(1)", "O(log n)", "O(n)", "O(n log n)"], "answer": 1},
            {"id": "q3", "prompt": "Which representation is commonly used for a sparse graph?", "options": ["Adjacency list", "Dense matrix only", "Stack frame", "Hash collision"], "answer": 0},
        ],
    },
    {
        "id": "ma102-practice",
        "course_id": "ma102",
        "title": "Discrete Mathematics · Practice set",
        "kind": "PRACTICE",
        "date": "2026-10-12",
        "duration": 25,
        "questions": [
            {"id": "q1", "prompt": "How many elements are in the power set of a 3-element set?", "options": ["3", "6", "8", "9"], "answer": 2},
            {"id": "q2", "prompt": "A relation that is reflexive, symmetric, and transitive is an…", "options": ["Equivalence relation", "Partial function", "Directed path", "Injective map"], "answer": 0},
            {"id": "q3", "prompt": "What is the contrapositive of P implies Q?", "options": ["Q implies P", "Not P implies not Q", "Not Q implies not P", "P and not Q"], "answer": 2},
        ],
    },
    {
        "id": "ph103-final",
        "course_id": "ph103",
        "title": "Applied Physics · Previous paper",
        "kind": "END-SEMESTER",
        "date": "2026-09-26",
        "duration": 35,
        "questions": [
            {"id": "q1", "prompt": "The SI unit of magnetic flux is…", "options": ["Tesla", "Weber", "Henry", "Gauss"], "answer": 1},
            {"id": "q2", "prompt": "Which quantity is conserved in an ideal isolated collision?", "options": ["Momentum", "Kinetic energy in every collision", "Temperature", "Volume"], "answer": 0},
            {"id": "q3", "prompt": "The dimensions of Planck's constant are…", "options": ["MLT⁻¹", "ML²T⁻¹", "ML²T⁻²", "M⁰L⁰T⁰"], "answer": 1},
        ],
    },
)


with _connect() as database:
    database.execute("PRAGMA journal_mode=WAL")
    database.executescript(
        """
        CREATE TABLE IF NOT EXISTS edu_sessions (
            sid_hash TEXT PRIMARY KEY,
            state TEXT NOT NULL,
            created_at REAL NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS edu_authenticator (
            username TEXT PRIMARY KEY,
            last_counter INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS edu_courses (
            course_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            title TEXT NOT NULL,
            instructor TEXT NOT NULL,
            mark INTEGER NOT NULL,
            color TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS edu_papers (
            paper_id TEXT PRIMARY KEY,
            course_id TEXT NOT NULL REFERENCES edu_courses(course_id),
            title TEXT NOT NULL,
            kind TEXT NOT NULL,
            exam_date TEXT NOT NULL,
            duration INTEGER NOT NULL,
            questions TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS edu_attempts (
            attempt_id TEXT PRIMARY KEY,
            sid_hash TEXT NOT NULL,
            paper_id TEXT NOT NULL REFERENCES edu_papers(paper_id),
            score INTEGER NOT NULL,
            total INTEGER NOT NULL,
            answers TEXT NOT NULL,
            submitted_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS edu_paper_access (
            access_id TEXT PRIMARY KEY,
            sid_hash TEXT NOT NULL,
            paper_id TEXT NOT NULL REFERENCES edu_papers(paper_id),
            opened_at REAL NOT NULL
        );
        """
    )
    database.execute("INSERT OR IGNORE INTO edu_authenticator(username,last_counter) VALUES(?,?)", (USERNAME, -1))
    for course in COURSES:
        database.execute(
            "INSERT OR IGNORE INTO edu_courses(course_id,name,title,instructor,mark,color) VALUES(?,?,?,?,?,?)",
            course,
        )
    for paper in PAPERS:
        database.execute(
            "INSERT OR IGNORE INTO edu_papers(paper_id,course_id,title,kind,exam_date,duration,questions) VALUES(?,?,?,?,?,?,?)",
            (
                paper["id"], paper["course_id"], paper["title"], paper["kind"],
                paper["date"], paper["duration"], json.dumps(paper["questions"], separators=(",", ":")),
            ),
        )


def _sid_hash(sid):
    return hmac.new(COOKIE_KEY.encode("utf-8"), sid.encode("utf-8"), hashlib.sha256).hexdigest()


def _totp_counter(code):
    if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit():
        return None
    key = base64.b32decode(TOTP_SECRET + "=" * (-len(TOTP_SECRET) % 8))
    current = int(time.time() // 30)
    for counter in (current - 1, current, current + 1):
        if counter < 0:
            continue
        digest = hmac.new(key, counter.to_bytes(8, "big"), hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        number = int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF
        if hmac.compare_digest(f"{number % 1_000_000:06d}", code):
            return counter
    return None


def _valid_totp(code):
    counter = _totp_counter(code)
    if counter is None:
        return False
    with _connect() as database:
        row = database.execute("SELECT last_counter FROM edu_authenticator WHERE username=?", (USERNAME,)).fetchone()
        if not row or counter <= row["last_counter"]:
            return False
        database.execute("UPDATE edu_authenticator SET last_counter=? WHERE username=?", (counter, USERNAME))
    return True


gate = SessionContextGate(enable_client_sensor=True)
app = FastAPI(title="Campus Learning Portal", version="1.0.0")
_control_client = None
_control_client_error = None
_control_client_lock = asyncio.Lock()


def _client():
    global _control_client, _control_client_error
    if not APP_ID or not APP_KEY:
        raise RuntimeError("This portal is not connected yet. Register it in ContextLatch Organization and configure its server-side app ID and key.")
    if _control_client is None:
        try:
            _control_client = OrganizationControlClient(CONSOLE_URL, APP_ID, APP_KEY, cache_seconds=1)
            _control_client_error = None
        except ValueError as error:
            _control_client_error = str(error)
            raise RuntimeError("The portal's ContextLatch connection settings are invalid.") from error
    return _control_client


async def _resolve_host_session(request):
    sid = request.session.get("sid")
    if not sid:
        return None
    with _connect() as database:
        row = database.execute(
            "SELECT sid_hash,state,revoked,created_at FROM edu_sessions WHERE sid_hash=?",
            (_sid_hash(sid),),
        ).fetchone()
    if not row or row["revoked"] or time.time() - row["created_at"] > 3600:
        request.session.clear()
        return None
    return {"id": row["sid_hash"], **json.loads(row["state"])}


async def _revoke_host_session(record, request):
    with _connect() as database:
        database.execute("UPDATE edu_sessions SET revoked=1 WHERE sid_hash=?", (record["id"],))
    request.session.clear()


async def _organization_control(request):
    control = await asyncio.to_thread(_client().get_control)
    if control["control_mode"] == "step_up" and request.session.get("org_step_up_version") == control["control_version"]:
        return {"control_mode": "monitor", "control_version": control["control_version"]}
    return control


async def _acknowledge_control(request, record, control, status, message):
    await asyncio.to_thread(_client().acknowledge, control["control_version"], status, message)


async def _revoke_all_sessions(request, record, control):
    with _connect() as database:
        database.execute("UPDATE edu_sessions SET revoked=1")
    request.session.clear()


async def _report_decision(request, record, decision):
    event_id = getattr(request.state, "contextlatch_event_id", None) or uuid.uuid4().hex
    changed = [
        signal for signal in decision.get("changes", [])
        if signal in {"ip", "browser", "operating_system", "transport", "client_sensor"}
    ]
    try:
        await asyncio.to_thread(
            _client().report_decision,
            event_id,
            request.url.path.strip("/").replace("/", ".")[:80] or "portal.home",
            decision["decision"],
            changed,
        )
    except Exception:
        logger.exception("Could not report the education portal's minimized ContextLatch decision.")
        raise


def _should_protect(request):
    return request.url.path.startswith("/api/portal/") and request.url.path != "/api/portal/status"


def _action_sensitivity(request):
    return "high" if request.method.upper() in {"POST", "PUT", "PATCH", "DELETE"} else "normal"


app.add_middleware(
    ContextLatchMiddleware,
    session_resolver=_resolve_host_session,
    revoke_session=_revoke_host_session,
    gate=gate,
    on_decision=_report_decision,
    should_protect=_should_protect,
    action_sensitivity=_action_sensitivity,
    organization_control=_organization_control,
    organization_ack=_acknowledge_control,
    revoke_all_sessions=_revoke_all_sessions,
    excluded_paths=("/api/auth/login", "/api/auth/step-up", "/api/auth/logout"),
)
app.add_middleware(
    SessionMiddleware,
    secret_key=COOKIE_KEY,
    session_cookie="campus_portal_session",
    max_age=3600,
    same_site="lax",
    https_only=HTTPS_COOKIES,
)


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=6, max_length=6)


class StepUpBody(BaseModel):
    code: str = Field(min_length=6, max_length=6)


class AttemptBody(BaseModel):
    paper_id: str = Field(min_length=1, max_length=64)
    answers: dict[str, int]
    csrf_token: str = Field(min_length=32, max_length=128)


def _check_csrf(request, token):
    expected = request.session.get("csrf", "")
    if not expected or not hmac.compare_digest(expected, token):
        raise HTTPException(status_code=403, detail="Your form session expired. Reload the portal and try again.")


def _require_session(request):
    sid = request.session.get("sid")
    if not sid:
        raise HTTPException(status_code=401, detail="Sign in to the campus portal first.")
    with _connect() as database:
        row = database.execute("SELECT * FROM edu_sessions WHERE sid_hash=?", (_sid_hash(sid),)).fetchone()
    if not row or row["revoked"] or time.time() - row["created_at"] > 3600:
        request.session.clear()
        raise HTTPException(status_code=401, detail="This portal session is no longer active. Sign in again.")
    return {"id": row["sid_hash"], **json.loads(row["state"])}


def _public_question_paper(row):
    questions = json.loads(row["questions"])
    return {
        "paper_id": row["paper_id"],
        "course_id": row["course_id"],
        "title": row["title"],
        "kind": row["kind"],
        "exam_date": row["exam_date"],
        "duration_minutes": int(row["duration"]),
        "questions": [
            {"id": question["id"], "prompt": question["prompt"], "options": question["options"]}
            for question in questions
        ],
    }


@app.get("/", response_class=HTMLResponse)
def portal_home():
    page = Path(__file__).with_name("education_portal.html").read_text(encoding="utf-8")
    return HTMLResponse(page, headers={"Cache-Control": "no-store"})


@app.get("/api/config")
def portal_config(request: Request):
    peer = request.client.host if request.client else ""
    try:
        import ipaddress
        if not ipaddress.ip_address(peer).is_loopback:
            raise HTTPException(status_code=404, detail="Not found.")
    except ValueError:
        raise HTTPException(status_code=404, detail="Not found.")
    return {
        "username": USERNAME,
        "password": PASSWORD,
        "totp_secret": TOTP_SECRET,
        "warning": "Local demonstration credentials only. The courses, marks, and papers are original sample data.",
    }


@app.get("/api/portal/status")
async def portal_status(request: Request):
    try:
        control = await asyncio.to_thread(_client().get_control)
        connected = True
        connection_error = None
    except Exception as error:
        control = None
        connected = False
        connection_error = str(error)
    authenticated = False
    student = None
    csrf_token = ""
    if request.session.get("sid"):
        try:
            _require_session(request)
            authenticated = True
            student = USERNAME
            csrf_token = request.session.get("csrf", "")
        except HTTPException:
            pass
    return {
        "service": "online",
        "authenticated": authenticated,
        "student": student,
        "csrf_token": csrf_token,
        "connected": connected,
        "connection_error": connection_error,
        "app_id": APP_ID or None,
        "control_mode": control.get("control_mode") if control else None,
        "control_version": control.get("control_version") if control else None,
    }


@app.post("/api/auth/login")
def portal_login(body: LoginBody, request: Request):
    if not (hmac.compare_digest(body.username, USERNAME) and hmac.compare_digest(body.password, PASSWORD)):
        raise HTTPException(status_code=401, detail="Student credentials are invalid.")
    if not _valid_totp(body.code):
        raise HTTPException(status_code=401, detail="Authenticator code is invalid or already used.")
    record = {}
    gate.capture_request_after_auth(record, request)
    sid = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    with _connect() as database:
        database.execute(
            "INSERT INTO edu_sessions(sid_hash,state,created_at) VALUES(?,?,?)",
            (_sid_hash(sid), json.dumps(record, separators=(",", ":")), time.time()),
        )
    request.session.clear()
    request.session.update({"sid": sid, "csrf": csrf})
    return {"authenticated": True, "student": USERNAME, "csrf_token": csrf}


@app.post("/api/auth/step-up")
def portal_step_up(body: StepUpBody, request: Request):
    record = _require_session(request)
    _check_csrf(request, request.headers.get("x-csrf-token", ""))
    if not _valid_totp(body.code):
        raise HTTPException(status_code=401, detail="Authenticator code is invalid or already used.")
    gate.refresh_request_after_step_up(record, request)
    try:
        control = _client().get_control()
        if control["control_mode"] == "step_up":
            request.session["org_step_up_version"] = control["control_version"]
    except Exception:
        logger.exception("Could not confirm organization control while completing portal step-up.")
        raise HTTPException(status_code=503, detail="The ContextLatch connection could not be confirmed. Retry after reconnecting.")
    session_id = record.pop("id")
    with _connect() as database:
        database.execute(
            "UPDATE edu_sessions SET state=? WHERE sid_hash=? AND revoked=0",
            (json.dumps(record, separators=(",", ":")), session_id),
        )
    return {"verified": True, "csrf_token": request.session["csrf"]}


@app.post("/api/auth/logout")
def portal_logout(request: Request):
    record = _require_session(request)
    _check_csrf(request, request.headers.get("x-csrf-token", ""))
    with _connect() as database:
        database.execute("UPDATE edu_sessions SET revoked=1 WHERE sid_hash=?", (record["id"],))
    request.session.clear()
    return {"authenticated": False}


@app.get("/api/portal/dashboard")
def portal_dashboard(request: Request):
    record = _require_session(request)
    with _connect() as database:
        courses = database.execute("SELECT * FROM edu_courses ORDER BY course_id").fetchall()
        attempts = database.execute(
            """SELECT a.attempt_id,a.score,a.total,a.submitted_at,p.title,p.course_id
               FROM edu_attempts a JOIN edu_papers p ON p.paper_id=a.paper_id
               WHERE a.sid_hash=? ORDER BY a.submitted_at DESC LIMIT 10""",
            (record["id"],),
        ).fetchall()
        paper_count = database.execute("SELECT COUNT(*) FROM edu_papers").fetchone()[0]
    return {
        "student": {"name": USERNAME.replace("-", " ").title(), "program": "B.Tech · Computer Science", "semester": "Semester 5"},
        "courses": [dict(course) for course in courses],
        "papers_available": paper_count,
        "attempts": [dict(attempt) for attempt in attempts],
        "average_mark": round(sum(course["mark"] for course in courses) / max(1, len(courses))),
        "contextlatch_protected": True,
    }


@app.get("/api/portal/papers")
def portal_papers(request: Request, course_id: str = ""):
    _require_session(request)
    with _connect() as database:
        if course_id:
            rows = database.execute(
                "SELECT p.*,c.name AS course_name FROM edu_papers p JOIN edu_courses c ON c.course_id=p.course_id WHERE p.course_id=? ORDER BY p.exam_date DESC",
                (course_id,),
            ).fetchall()
        else:
            rows = database.execute(
                "SELECT p.*,c.name AS course_name FROM edu_papers p JOIN edu_courses c ON c.course_id=p.course_id ORDER BY p.exam_date DESC"
            ).fetchall()
    return {
        "papers": [
            {**_public_question_paper(row), "course_name": row["course_name"]}
            for row in rows
        ]
    }


@app.get("/api/portal/papers/{paper_id}")
def portal_get_paper(paper_id: str, request: Request):
    record = _require_session(request)
    with _connect() as database:
        row = database.execute("SELECT * FROM edu_papers WHERE paper_id=?", (paper_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Question paper not found.")
        database.execute(
            "INSERT INTO edu_paper_access(access_id,sid_hash,paper_id,opened_at) VALUES(?,?,?,?)",
            (uuid.uuid4().hex, record["id"], paper_id, time.time()),
        )
        return _public_question_paper(row)


@app.post("/api/portal/attempts")
def portal_submit_attempt(body: AttemptBody, request: Request):
    record = _require_session(request)
    _check_csrf(request, body.csrf_token)
    with _connect() as database:
        row = database.execute("SELECT * FROM edu_papers WHERE paper_id=?", (body.paper_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Question paper not found.")
        questions = json.loads(row["questions"])
        valid_question_ids = {question["id"] for question in questions}
        if set(body.answers) != valid_question_ids or any(
            isinstance(answer, bool) or not isinstance(answer, int) or answer < 0 or answer > 3
            for answer in body.answers.values()
        ):
            raise HTTPException(status_code=422, detail="Answer every question using one of its listed choices.")
        score = sum(body.answers[question["id"]] == question["answer"] for question in questions)
        attempt_id = uuid.uuid4().hex[:12].upper()
        submitted_at = time.time()
        database.execute(
            "INSERT INTO edu_attempts(attempt_id,sid_hash,paper_id,score,total,answers,submitted_at) VALUES(?,?,?,?,?,?,?)",
            (
                attempt_id, record["id"], body.paper_id, score, len(questions),
                json.dumps(body.answers, separators=(",", ":"), sort_keys=True), submitted_at,
            ),
        )
    return {
        "attempt_id": attempt_id,
        "score": score,
        "total": len(questions),
        "percentage": round(score / len(questions) * 100),
        "submitted_at": submitted_at,
        "message": "Your practice attempt was scored and saved to the portal database.",
    }


@app.get("/api/portal/attempts")
def portal_attempts(request: Request):
    record = _require_session(request)
    with _connect() as database:
        rows = database.execute(
            """SELECT a.attempt_id,a.score,a.total,a.submitted_at,p.title,p.course_id,c.name AS course_name
               FROM edu_attempts a JOIN edu_papers p ON p.paper_id=a.paper_id
               JOIN edu_courses c ON c.course_id=p.course_id
               WHERE a.sid_hash=? ORDER BY a.submitted_at DESC""",
            (record["id"],),
        ).fetchall()
    return {"attempts": [dict(row) for row in rows]}


@app.get("/api/health")
def health():
    with _connect() as database:
        database.execute("SELECT 1").fetchone()
    return {"status": "ok", "service": "education-portal"}


@app.exception_handler(HTTPException)
async def http_error_handler(request: Request, error: HTTPException):
    return JSONResponse(status_code=error.status_code, content={"detail": error.detail}, headers=error.headers)
