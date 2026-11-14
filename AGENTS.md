# SessionLock — Agent Instructions

This is a Flask application-layer session-security prototype (capstone project). The single Flask app at `app.py` is both the protected host application and the decision dashboard. The reusable backend is the `sessionlock` Python package.

## Run the app (local demo)

```bash
cd ~/sessionlock-source
source venv/bin/activate
python3 -m pip install --upgrade .
python3 app.py
```
Opens at `http://127.0.0.1:5000`. Default credentials: `admin` / `admin123` (unless `SESSIONLOCK_UI_USERNAME`/`SESSIONLOCK_UI_PASSWORD` are set). TOTP seed shown on sign-in page.

## Key commands

| Task | Command |
|------|---------|
| Run unit tests | `venv/bin/python -m unittest discover -s tests -v` |
| Run replay lab (stolen-cookie demo) | `venv/bin/python scripts/replay_lab.py` |
| Run attack lab (9 policy scenarios) | `venv/bin/python scripts/attack_lab.py` |
| Measure request overhead | `venv/bin/python scripts/evaluate.py --requests 500` |
| ML pipeline status | `venv/bin/python scripts/ml_pipeline.py --status` |
| Train ML model | `venv/bin/python scripts/ml_pipeline.py --train` |
| Export telemetry CSV | `venv/bin/python scripts/ml_pipeline.py --export out.csv` |

## Architecture highlights

- **Entrypoint**: `app.py` creates `ContextLatch` (alias for `SessionLock`) with `SQLiteSessionStore`.
- **SessionLock package** (`sessionlock/__init__.py`): Core logic — baseline capture, drift scoring, step-up/revoke decisions, verified-variation learning.
- **Storage** (`sessionlock/storage.py`): `InMemorySessionStore` (tests), `SQLiteSessionStore` (WAL mode, 30-day retention, 50k event cap).
- **Signals**: Default `ip` (weight 0.60) + `user_agent` (0.40). Optional: `country`, `asn`, `tls_channel`, `tls_fingerprint` (policy triggers via `step_up_on_change`, no score weight).
- **Thresholds**: allow < 0.30, step-up < 0.70, else revoke.
- **Verified-variation learning**: After 3 successful TOTP verifications for a changed signal in 30 days, its score contribution is reduced for that account — but a fresh TOTP is still required.
- **TLS channel**: Observed HTTP/TLS protocol+cipher (or `sessionlock.tls_fingerprint` from trusted middleware). Never trusts client headers.
- **Country/ASN**: Default via IPWho.is HTTPS (cached 12h in SQLite). Optional local MaxMind `.mmdb` via `SESSIONLOCK_GEOIP_DATABASE_PATH` / `SESSIONLOCK_ASN_DATABASE_PATH`.
- **Proxy handling**: `SESSIONLOCK_TRUSTED_PROXY_HOPS` and `SESSIONLOCK_TRUSTED_PROTO_PROXY_HOPS` configure `ProxyFix`. App must not be directly reachable around the proxy.

## Environment variables (local vs production)

| Variable | Local default | Production requirement |
|----------|---------------|------------------------|
| `SESSIONLOCK_ENV` | `local` | Must be `production` |
| `SESSIONLOCK_SECRET_KEY` | Auto-generated in `instance/flask.secret` | ≥64 chars, explicit |
| `SESSIONLOCK_UI_USERNAME` | `admin` | Explicit |
| `SESSIONLOCK_UI_PASSWORD` | `admin123` | ≥12 chars, explicit |
| `SESSIONLOCK_UI_TOTP_SECRET` | Auto-generated in `instance/totp.secret` | Base32, ≥160 bits, explicit |
| `SESSIONLOCK_DATABASE_PATH` | `instance/sessionlock.sqlite3` | Absolute path, explicit |
| `SESSIONLOCK_COOKIE_SECURE` | `false` | Must be `true` (HTTPS) |
| `SESSIONLOCK_IP_INTELLIGENCE_ENABLED` | `true` | Optional |
| `SESSIONLOCK_TLS_CONTEXT_ENABLED` | `false` | Optional |

Production mode refuses to start on Flask's dev server; use `gunicorn app:app` after `pip install '.[production]'`.

## Testing

- Run all: `venv/bin/python -m unittest discover -s tests -v` (41 tests, ~1.5 s)
- Test modules: `test_sessionlock_policy.py`, `test_evidence_engine.py`, `test_demo_app_flow.py`, `test_fastapi_adapter.py`, `test_audit_storage.py`, `test_storage_telemetry.py`, `test_ml_pipeline.py`, `test_context_simulation.py`
- Tests use `InMemorySessionStore` or temporary `SQLiteSessionStore`; deterministic, no external calls.
- `scripts/replay_lab.py`, `scripts/attack_lab.py`, and `scripts/evaluate.py` each create temp databases; the attack lab requires a fresh database per run (accumulated verified-variation profiles would otherwise change scenario outcomes).

## ML / Research pipeline

- Shadow anomaly detector (`sessionlock/ml/detector.py`) — advisory only, not used for decisions.
- Features: `sessionlock/ml/features.py` (`FEATURE_NAMES`).
- Data requirements: `sessionlock/ml/dataset.py` (`DataRequirements.get_specification()`).
- Run `scripts/ml_pipeline.py --status` to see telemetry counts and model state.

## Important constraints

- **Same-context cookie replay is accepted** — this is a documented limitation (no cryptographic device binding).
- **Localhost country/ASN = app host's public egress IP**, not the browser's location (uses IPWho.is no-arg endpoint for private IPs).
- **Signal weights are normalized to 1.0** internally; host-provided weights are relative.
- **`context_provider` must return all configured signals** (weights + `step_up_on_change`) or raise.
- **TOTP time-steps are single-use** (stored per-account counter); replay rejected.
- **Events per session**: max 100. **Total events/telemetry/variations**: max 50k each. **Retention**: 30 days.
- **Idle timeout**: 15 min (`SESSIONLOCK_IDLE_TIMEOUT_SECONDS`). **Absolute max**: 8 hours.
- **CSRF protection** on all POST forms (token in session, checked in `before_request`).
- **Security headers** set in `after_request` (CSP, HSTS-equivalent, etc.).
- **Rate limiting**: 5 failed login/step-up attempts per 5 min window.

## Files to ignore (generated)

- `venv/`, `__pycache__/`, `*.pyc`, `sessionlock_prototype.egg-info/`, `instance/*.sqlite3*`, `instance/*.secret`

## Presentation flow (for demo)

1. Sign in with password + TOTP → baseline captured.
2. Dashboard shows Allow (score 0.00).
3. Export events → requires fresh TOTP (login TOTP doesn't count).
4. Override User-Agent in Chrome DevTools → reload → Step-up → enter new TOTP → baseline refreshed.
5. Run `scripts/replay_lab.py` in another terminal for controlled replay demo.

## Do not claim

- Production-ready, browser-wide protection, identity proofing, attack detection accuracy, or that context changes prove compromise.
- This is a **local capstone prototype for one Flask app**.