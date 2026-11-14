# SessionLock application-layer prototype

SessionLock is an application-layer session-security component for Flask apps. Its single presentation app is both the protected host application and the decision dashboard: after sign-in, it captures request context, checks every protected request, and shows the resulting allow, step-up, or revoke decision. The reusable Python extension is the backend; the dashboard displays the decisions made by that backend. `examples/integration_demo/` is an optional developer reference, not another part of the presentation app.

Docs: [CAPSTONE_PLAN.md](CAPSTONE_PLAN.md) (scope, research question, threat model) · [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (request lifecycle, decision rules, storage schema) · [PRESENTATION_GUIDE.md](PRESENTATION_GUIDE.md) (live demo, examiner Q&A) · [EVALUATION.md](EVALUATION.md) (recorded local results).

## Developer workflow

A `Makefile` wraps the common tasks (requires an existing `./venv`):

```bash
make help       # list targets
make test       # 41 unit/integration tests (~1.5 s)
make replay     # controlled stolen-cookie replay lab
make attack     # controlled attack lab (9 policy scenarios, fresh DB per run)
make eval       # local request-time measurement (500 pairs)
make package    # build wheel and verify all subpackages are included
make run        # start the demo app at http://127.0.0.1:5000
```

`.github/workflows/ci.yml` runs the test suite on Python 3.9 / 3.11 / 3.13,
both controlled labs, a timing run, and a wheel build + clean-install import
check on every push and pull request.

The extension defaults to comparing the remote IP address and browser `User-Agent`, with weights of 0.60 and 0.40, and prototype thresholds: allow below 0.30, step-up below 0.70, otherwise revoke. A host app can provide additional signals through a `context_provider`, with configurable weights and display labels. A host can also mark a signal as `step_up_on_change`; such a signal requires verification without adding a second drift-score contribution. Host apps supply their own step-up and revoke response handlers.

The presentation app adds IP-derived country and ASN, plus the observed HTTP/TLS channel, as policy triggers. Its default network resolver uses IPWho.is over HTTPS with SQLite caching; local MaxMind databases can override mapped client values.

The demo learns per-account context variability only after a successful authenticator check. If the same signal changes and is verified three times in a rolling 30-day period, later changes to that signal contribute less to that account's personalized policy score. The configured thresholds are applied to that score. A familiar change still requires a fresh TOTP check; this learning can turn an automatic revoke into a challenge, but never into silent access. Failed or unverified requests do not train the profile. In the running app, the profile key is a keyed hash derived from the Flask signing secret; old observations are removed after 30 days, with a 50,000-observation cap. This is an explicit prototype policy, not a claim that three past verifications prove a future request is safe.

## Integrate with a Flask application

The `sessionlock` Python package provides `SessionLock`. The apps show the complete local integration. The central pattern is:

```python
from flask import g, render_template
from sessionlock import SessionLock

session_lock = SessionLock(app)

# After the host application authenticates the user:
session_lock.create_baseline(request, session)

# Decorate each protected host-application view:
@app.route("/account")
@session_lock.protect
def account():
    result = g.sessionlock  # ALLOW decision and context comparison
    return render_template("account.html", result=result)
```

The application remains responsible for authenticating the user and implementing the verification flow. If callbacks are omitted, non-ALLOW decisions return HTTP 403. For custom responses, pass `on_step_up` and `on_revoke` functions to the decorator; each receives the decision result. `InMemorySessionStore` is still available for simple single-process examples. `SQLiteSessionStore` persists baselines and events locally, keeps at most 100 events per session, removes records after 30 days, and caps the database at 50,000 events. For multi-machine production deployments, use a shared persistent store implementing the same storage methods.

To add a signal, the host app provides a mapping from `context_provider` and a matching weight. Weights are normalized to total 1.0. For example, a host device-trust middleware could attach validated posture at `request.environ["trusted.device_posture"]`:

```python
def collect_context(request):
    return {
        "ip": request.remote_addr or "Unavailable",
        "user_agent": request.headers.get("User-Agent", "Unknown"),
        "device_posture": request.environ.get("trusted.device_posture"),
    }

session_lock = SessionLock(
    app,
    context_provider=collect_context,
    weights={"ip": 0.45, "user_agent": 0.25, "device_posture": 0.30},
    signal_labels={"device_posture": "Device posture"},
)
```

The main app also demonstrates an optional country rule. A host can initialize `MaxMindCountryResolver` with its downloaded local `.mmdb` file, add the lookup to its context provider, then configure `step_up_on_change=("country",)`:

```python
from sessionlock.geolocation import MaxMindCountryResolver

country_lookup = MaxMindCountryResolver("/path/to/GeoLite2-Country.mmdb")

def collect_context(request):
    return {
        "ip": request.remote_addr or "Unavailable",
        "user_agent": request.headers.get("User-Agent", "Unknown"),
        "country": country_lookup(request.remote_addr),
    }

session_lock = SessionLock(
    app,
    context_provider=collect_context,
    signal_labels={
        "ip": "Network address",
        "user_agent": "Browser User-Agent",
        "country": "IP country code",
    },
    step_up_on_change=("country",),
)
```

This country value is compared with the baseline and displayed, while IP remains the weighted network signal.

Use only signals validated by trusted application or infrastructure components. A client-provided header can be forged and should not be treated as proof of device identity.

For a sensitive route, require a recent successful step-up in addition to the drift decision:

```python
@app.route("/account/export")
@session_lock.protect(
    on_step_up=render_step_up,
    on_revoke=render_revoked,
    require_recent_step_up_seconds=5 * 60,
)
def export_account_data():
    return create_export()
```

The host's successful verifier calls `session_lock.accept_context_after_step_up(request, session)`. The extension records the verification time in that signed browser session and records changed context signals as verified variability; a sensitive action prompts again after the configured window.

The dashboard's **Export events** action downloads the current authenticated session's recorded events as CSV. Its backend route requires authenticator verification within the last five minutes and returns to the export after successful verification.

### Country, ASN, and TLS channel signals

The presentation app enables country and ASN lookup by default. It uses IPWho.is over HTTPS and caches results in the app's SQLite database for 12 hours. A public request IP is sent to IPWho.is for resolution. On `127.0.0.1` or a private-network request, the app uses the provider's no-argument endpoint to resolve the **app host's public egress network**; those values describe the server's network, not the local browser's physical location. IP geolocation is approximate, and country/ASN are policy triggers rather than extra weighted score contributions. The provider documents a free tier and its limits in the [IPWho.is API documentation](https://ipwhois.io/documentation); review its [privacy policy](https://ipwhois.io/privacy) before using it with real users.

For a deployment that must keep IP lookup local, install the optional GeoIP dependency, download MaxMind GeoLite databases, and set their paths before launching:

```bash
cd ~/sessionlock-demo
source venv/bin/activate
python3 -m pip install -e '.[geoip]'
export SESSIONLOCK_GEOIP_DATABASE_PATH="$HOME/Downloads/GeoLite2-Country.mmdb"
export SESSIONLOCK_ASN_DATABASE_PATH="$HOME/Downloads/GeoLite2-ASN.mmdb"
python3 app.py
```

MaxMind requires an account/license key to download GeoLite; see its current [GeoLite download instructions](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/). Keep `.mmdb` files out of source control and observe MaxMind's attribution and license terms. Set `SESSIONLOCK_IP_INTELLIGENCE_ENABLED=false` to disable the external IPWho.is fallback. With no external lookup and no local database match, the app displays `Unavailable` and does not invent country or ASN data.

The local Flask run observes `127.0.0.1`; therefore its IP drift signal cannot simulate a visitor moving countries. To demonstrate a country transition, the deployed app must receive requests from public client IPs, typically through a known reverse proxy. Set `SESSIONLOCK_TRUSTED_PROXY_HOPS` to the exact forwarding count and block direct access around that proxy. Never trust arbitrary `X-Forwarded-For` headers.

The app also compares the observed connection channel on every protected request: `HTTP` in the local development server, or HTTPS plus negotiated protocol/cipher when the WSGI server exposes the TLS socket. This is connection metadata, not a unique browser fingerprint. If TLS ends at a reverse proxy, configure `SESSIONLOCK_TRUSTED_PROTO_PROXY_HOPS` for the known `X-Forwarded-Proto` chain. A deployment can additionally provide a validated `sessionlock.tls_fingerprint` WSGI value from trusted TLS middleware and enable `SESSIONLOCK_TLS_CONTEXT_ENABLED=true`; client-supplied headers are never accepted as TLS evidence. Flask alone cannot reconstruct the original TLS ClientHello after a proxy terminates the connection.

## Run the single end-to-end demo

The app at port 5000 is the presentation build: password plus authenticator sign-in, baseline capture after both factors succeed, protected dashboard, live context comparison, risk decision, event log, TOTP step-up, and session revocation all use the same Flask app and the same SQLite-backed SessionLock package. Start this one app for the Dean presentation.

In Terminal, install the package update and start SessionLock:

```bash
cd ~/sessionlock-demo
source venv/bin/activate
python3 -m pip install --upgrade .
python3 app.py
```

After stopping an already-running copy, you can also double-click **Start SessionLock.command** in this folder. It uses the existing `venv` when present, installs the project only if Flask is missing, and keeps the local server logs in the Terminal window.

Open <http://127.0.0.1:5000>. Default sign-in is `admin` / `admin123`, unless `SESSIONLOCK_UI_USERNAME` and `SESSIONLOCK_UI_PASSWORD` are set. The sign-in screen provides a local TOTP setup key; add it to an authenticator app. You must enter a current six-digit code after your password before SessionLock creates the login baseline.

### Controlled stolen-cookie replay lab

Run this local evaluation separately from the presentation server:

```bash
cd ~/sessionlock-demo
source venv/bin/activate
python3 scripts/replay_lab.py
```

It signs into the Flask app using an isolated test account and authenticator, copies the test client's signed session cookie in memory, and uses a temporary SQLite database. It verifies two cases: a copied cookie with matching context is still accepted, while the same cookie with changed IP and browser context is revoked and the original session is also rejected afterward. This is an in-process controlled demonstration, not a live attacker, browser-cookie extraction, or a security effectiveness measurement.

To rerun the functional checks and local timing measurement, use the commands in [EVALUATION.md](EVALUATION.md). The timing script uses Flask's in-process client and is not a network or production benchmark.

### Dean presentation flow

1. Enter the account password, then a current authenticator code. Only after both checks pass does SessionLock capture the actual request IP address and browser User-Agent as the baseline.
2. Show the decision, observed context, drift score, and events on the dashboard. When the request matches its baseline, the real decision is Allow and no adaptive code field is shown.
3. Select **Export events**. If the login TOTP was less than five minutes ago, the app still asks for a distinct unused code because login does not count as recent step-up. Enter a new code; the Flask backend checks it and returns the CSV.
4. To demonstrate adaptive step-up, use desktop Chrome in the same browser profile and same signed-in tab. In Chrome DevTools, override the User-Agent and reload the protected dashboard. With default weights, a changed User-Agent contributes 0.40 drift and the backend shows the step-up page. Wait for a new TOTP time-step if needed, then enter the current code. SessionLock refreshes the baseline and records that verified variation.
5. Run the controlled replay lab above in a separate Terminal window to show same-context acceptance and changed-context revocation.

On localhost, the source IP is loopback and normally remains constant, so the adaptive browser example uses an actual changed browser header and real TOTP verification. After three verified changes to a signal in 30 days, the profile can reduce its contribution to the personalized score, but still requires another TOTP for that changed signal. The local dashboard's country/ASN display describes the app host's public egress network. To demonstrate a real visitor country change, run the app in a reachable environment that sees public client IPs; a VPN changes the observed exit country, which is only approximate IP geolocation and not proof of physical location. The Codex embedded browser does not expose Chrome DevTools; open the same local app in desktop Chrome for the User-Agent demonstration. The replay lab is the separate controlled demonstration for cookie replay. A copied cookie replayed with unchanged IP and User-Agent is not detected by this prototype; a changed observed context can trigger step-up or revocation.

Sign-in and TOTP attempts are rate-limited; forms use CSRF tokens; TOTP time-steps cannot be replayed; and sessions expire after the configured idle limit (15 minutes by default) or the eight-hour maximum lifetime. Static asset requests do not extend the idle timer. Dynamic app responses are marked no-store and the app sends a content security policy and other browser security headers. The TOTP seed, SQLite database, and signing key are local files under `instance/`, with restrictive local file permissions. Baselines and recorded events are removed after 30 days; each session retains at most 100 events and the database retains at most 50,000 total events.

`examples/integration_demo/` remains an optional developer reference showing the package integrated into a separate host app. It is not needed to run or present the main application.

## Run on macOS (including Apple silicon)

Python 3.9 or newer is suitable, including on Apple silicon. The optional `geoip` extra supports the same Python range. Stop a running copy with Control+C before restarting it. The Flask development server binds to `127.0.0.1` on your Mac and is for local evaluation.

### Production configuration guardrails

The app has a strict `SESSIONLOCK_ENV=production` profile to prevent accidentally using local defaults. It requires explicitly configured signing key, account credentials, TOTP seed, and an absolute SQLite database path; it enables HTTPS-only cookies and refuses to start with Flask's development server. Install the WSGI server with `python3 -m pip install '.[production]'`, then run behind a correctly configured HTTPS reverse proxy with `gunicorn --bind 127.0.0.1:8000 app:app`.

Required settings are `SESSIONLOCK_SECRET_KEY` (at least 64 characters), `SESSIONLOCK_UI_USERNAME`, `SESSIONLOCK_UI_PASSWORD` (at least 12 characters), `SESSIONLOCK_UI_TOTP_SECRET` (Base32 with at least 160 bits; provision it to the authenticator securely before use), and `SESSIONLOCK_DATABASE_PATH` (an absolute path on persistent storage). Optional settings include `SESSIONLOCK_IDLE_TIMEOUT_SECONDS`, `SESSIONLOCK_ABSOLUTE_TIMEOUT_SECONDS`, `SESSIONLOCK_IP_INTELLIGENCE_ENABLED`, `SESSIONLOCK_GEOIP_DATABASE_PATH`, `SESSIONLOCK_ASN_DATABASE_PATH`, `SESSIONLOCK_TLS_CONTEXT_ENABLED`, `SESSIONLOCK_TRUSTED_PROXY_HOPS`, and `SESSIONLOCK_TRUSTED_PROTO_PROXY_HOPS`. Only set proxy counts for known proxy chains, and block direct access to the app server so a client cannot forge forwarded values.

These guardrails do **not** make the capstone prototype a reviewed production security product. It still uses one configured demo account and one shared TOTP seed. A real deployment needs an account-specific identity and authenticator lifecycle, trusted context sources, an explicit privacy and retention policy, operational monitoring, backups, and an independent security review. The IP and User-Agent inputs remain risk signals, not proof of identity.
