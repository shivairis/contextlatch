# SessionLock presentation guide

## Explain the project in one sentence

SessionLock is a Flask application-layer component that compares requests in an authenticated browser session with the context captured at sign-in, then lets the host application allow the request, ask for fresh authenticator verification, or end the session.

## Explain the pieces

There is one app to open for the presentation: the Flask app at `http://127.0.0.1:5000`. Its dashboard displays decisions made by the `sessionlock` backend package. The optional integration example is a developer reference; it is not a second product or another page to present.

```text
Password succeeds, then TOTP succeeds
      ↓
SessionLock stores a per-session context baseline in SQLite
      ↓
Each protected Flask route compares its current request with that baseline
      ↓
Allow ─────────────── request continues
Step-up ───────────── host verifies a fresh TOTP code, then refreshes baseline
Revoke ────────────── host ends the session
```

The demo uses the actual Flask request IP and browser `User-Agent`. The app owns password login and TOTP verification; SessionLock supplies the context comparison and policy decision. In another Flask project, its developer would install the package, capture a baseline after that app's sign-in, decorate its protected routes, and connect its own verification and revoke handlers.

## Five-minute live demonstration

Before the meeting, start the app, open it in desktop Chrome, and add the TOTP seed shown on the sign-in page to the authenticator app. Keep the same Chrome profile and signed-in tab throughout.

1. **Sign in and show the baseline.** Enter the account password, then a current authenticator code. Point out that the app creates the baseline only after both factors pass. Show the actual network address and browser `User-Agent`, IP-derived country/ASN with its displayed source, the observed HTTP channel on localhost, zero drift for a matching request, the current decision, and event timeline. Explain that localhost's country/ASN describe the app host's public egress network.
2. **Show a sensitive action.** Select **Export events**. The app requests a fresh, unused authenticator time-step, checks it on the Flask backend, refreshes the baseline, and returns the event CSV. Wait for the authenticator code to change after each successful check; accepted time-steps cannot be replayed.
3. **Show adaptive step-up.** In Chrome DevTools, override the browser `User-Agent` for the same tab and reload the dashboard. The request carries the changed header; initially it contributes 0.40 drift and requests TOTP verification. Enter a new current authenticator code. The backend records the verified change, refreshes the baseline, and returns to the dashboard. After three successful checks for the same changed signal within 30 days, the dashboard identifies it as familiar; another change still requires TOTP.
4. **Show revoke.** The decision policy revokes when weighted drift reaches 0.70. The automated checks cover that branch and the idle timeout. The localhost demo does not invent a second network or claim that it observed a real takeover.
5. **Run the controlled replay demonstration.** In a separate Terminal window, run `python3 scripts/replay_lab.py` from the project with its virtual environment active. It uses Flask test clients and a temporary database: same-context cookie replay is accepted, while changed IP plus User-Agent is revoked and the original session is rejected afterward. This is controlled test evidence, not a live attack or browser-cookie extraction.

Every accepted TOTP time-step is single-use across sign-in and step-up. The five-minute recent-verification window also protects the event export. If a prior check falls within that window, use **Verify identity** to demonstrate another challenge after the next time-step becomes available.

## What to say about country and network changes

Country and ASN are resolved from observed IP context by the backend. In the local `127.0.0.1` demo, the dashboard labels them as the app host's public egress network; they do not represent the user's physical location. A public deployment resolves the observed client IP. The lookup is approximate and may be performed by IPWho.is over HTTPS unless local MaxMind databases are configured. A true visitor country-change demonstration needs a reachable deployment receiving real public client IPs through a correctly configured trusted proxy.

The TLS row shows the observed HTTP/TLS channel. In the local Flask server it is HTTP; an HTTPS WSGI deployment can expose its negotiated TLS protocol and cipher. Explain that this is connection metadata, not a unique browser fingerprint. A client fingerprint requires trusted TLS infrastructure to capture it before TLS termination and pass it to Flask through a trusted WSGI value.

## Questions an examiner may ask

**Is this a browser or does it protect every website automatically?**  
No. It is an application-layer component integrated into this Flask app. A developer must integrate it with the host app's authenticated session and protected routes. Other framework adapters would be separate work.

**What does the drift score mean?**  
The observed score is the configured sum of weights for changed signals: IP 0.60 and `User-Agent` 0.40 by default. After the same signal has changed and been verified by TOTP three times in 30 days, that account's later changes to it contribute less to the personalized policy score. The thresholds are applied to that score. A familiar changed signal still forces a TOTP challenge. Country, ASN, and TLS channel changes can also require step-up without adding another weighted contribution.

**Does a changed IP or `User-Agent` prove an attack?**  
No. These are risk signals. A VPN or network change can change an IP, and a client can change its `User-Agent`. The system asks for another factor or ends the session according to its configured policy; it does not identify an attacker.

**What makes the verification real?**  
The user enters a time-based six-digit code. The Flask backend checks it against the configured TOTP secret at login and step-up, rate-limits failed attempts, rejects a time-step it has already accepted, and records the result without storing the submitted code.

**Does this stop every stolen-cookie replay?**  
No. The controlled lab shows that a copied cookie with the same observed IP and `User-Agent` is accepted. If the replay changes both signals, the protected route revokes the session; after the server-side baseline is removed, the original cookie is rejected on its next request. These signals do not prove identity, and same-context replay remains a limitation.

**How far along is this toward production?**  
It is a local capstone prototype, not a production-ready service. A real deployment needs per-user account and authenticator management, HTTPS and managed secrets, a shared durable store if there are multiple app workers, privacy and retention decisions, operational monitoring, and an independent security review.

## Evidence and honest claims

The automated suite checks password-plus-TOTP login, context policy, profile storage, and protected Flask routes using controlled inputs. `scripts/replay_lab.py` runs cookie-copy cases against isolated Flask test clients. The local in-process timing run in `EVALUATION.md` is not browser-to-server latency. These results do not measure real-world attack detection, accuracy, false-positive rates, or production performance.
