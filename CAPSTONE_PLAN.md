# SessionLock Capstone Plan

## Proposed title

**Risk-Adaptive Session Protection for a Flask Web Application**

## Project scope

This capstone develops and evaluates SessionLock inside one Flask web application. The existing local app is the prototype and demonstration environment. SessionLock is the reusable application-layer component; the dashboard is the host app's view of its backend decisions.

This project does not claim to secure every web framework, browser, or production deployment. The prototype uses the request IP address and browser `User-Agent`; both are imperfect context signals. `User-Agent` is controlled by the client, and network addresses can change for legitimate reasons.

## Problem statement

Many applications authenticate a person at sign-in and then accept the same session until logout or timeout. A changed request context during that session may warrant another check. The project investigates how one Flask application can compare selected request signals with a session baseline and choose a proportionate response.

## Aim and research question

**Aim:** Design, integrate, and evaluate a risk-adaptive session protection component for one Flask application.

**Research question:** In a controlled single-application evaluation, can SessionLock apply its documented allow, step-up, and revoke policy when protected request context changes, use only authenticator-verified user variability to personalize that policy, and make the added request-processing cost measurable?

The evaluation measures policy behavior against defined inputs. It does not claim that a changed browser header proves an account takeover or that the prototype detects real attackers.

## System behavior

1. The demo requires a password and a valid, unused TOTP code before it creates an authenticated session and captures the baseline.
2. The `@session_lock.protect` integration checks the context of each protected request against that baseline.
3. The default score weights are 0.60 for IP and 0.40 for `User-Agent`. The thresholds are allow below 0.30, step-up below 0.70, and revoke at or above 0.70. Country and ASN are resolved by default through a cached IPWho.is HTTPS lookup (or optional local MaxMind databases) and can require step-up without counting the same IP movement twice. The app also compares its observed HTTP/TLS channel; this is negotiated connection metadata, not a unique browser fingerprint. An optional fingerprint value is accepted only from trusted server middleware.
4. After three successful TOTP checks for a changed signal in the previous 30 days, the account profile treats further changes to that signal as verified variability and reduces its policy-score contribution. A changed familiar signal still requires a fresh TOTP check. Unfamiliar signal changes retain their configured contribution; the regular thresholds apply to the personalized score. Only successful verification updates this profile.
5. Step-up uses a time-based authenticator code validated by the Flask backend. A successful check refreshes the baseline and starts a five-minute recent-verification window for the sensitive event-log export. Failed attempts are rate-limited and logged without storing the submitted code.
6. Baselines, a bounded event history, TOTP replay state, and the 30-day verified-variation profile are stored locally in SQLite for this single-machine prototype.

## Architecture

```text
Browser request
      |
      v
Single Flask application: authentication and protected routes
      |
      v
SessionLock extension
  ├─ Context provider: IP, User-Agent, country, ASN, and observed TLS channel
  ├─ SQLite: baseline, events, TOTP replay state, verified-variation profile
  └─ Personalized drift policy: allow / step-up / revoke
      |
      ├─ Allow: protected route continues
      ├─ Step-up: host app verifies a TOTP code
      └─ Revoke: host app ends the session
      |
      v
Session security dashboard and per-session event timeline
```

## Evaluation plan

Use clearly labelled, controlled requests to check that observed inputs produce the documented policy result. The dashboard's live browser demonstration uses the actual request header; deterministic evaluation inputs are test data and must not be described as real incidents.

| Case | Context compared with baseline | Expected policy result |
| --- | --- | --- |
| Stable session | IP and User-Agent unchanged | Allow, score 0.00 |
| Browser change | User-Agent changed, IP unchanged | Step-up, score 0.40 |
| Network change | IP changed, User-Agent unchanged | Step-up, score 0.60 |
| Multiple changes | IP and User-Agent changed | Revoke, score 1.00 |
| Country policy | Public IP maps to a different country in the configured local database | Step-up policy applies; country is not double-counted in the score |
| No baseline | Baseline missing for the session | Revoke |
| Valid step-up | Current unused TOTP time-step | Accept and refresh baseline |
| Replayed step-up | A TOTP time-step already accepted | Reject |
| Password-only login | Correct password without a TOTP check | Do not authenticate or capture a baseline |
| Sensitive export | No TOTP verification in the previous five minutes | Step-up before CSV download; continue to export after success |
| Cookie replay, unchanged context | Copied signed Flask session cookie, original IP and User-Agent | Accepted; documents the same-context replay limitation |
| Cookie replay, changed context | Copied cookie with changed IP and User-Agent, in an isolated test client | Revoke copied session; the original cookie is rejected after its server baseline is removed |
| Verified variation profile | Same changed signal verified successfully three times | Adjust its contribution to the policy score, while still requiring a fresh TOTP on the next change |

Report actual results only after running the evaluation. Capture:

- Policy agreement with the expected decision for each controlled case.
- TOTP acceptance, rejection, replay rejection, and lockout behavior.
- Request latency with SessionLock enabled and disabled, including median and 95th percentile.
- State persistence across application restarts and the observed behavior when a session expires.
- Usability notes: whether an evaluator can identify the current decision, reason, changed signals, and next action.

## Threat model and limitations

- **In scope:** A controlled evaluation of a Flask session after configured request-context signals change, including the backend's allow, step-up, and revoke branches.
- **Out of scope:** Browser-wide protection, arbitrary-framework integrations, identity proofing, malware detection, and claims of confirmed account compromise.
- **Signal quality:** IP, country mapping, ASN, TLS channel, and `User-Agent` provide clues, not verified identity. A client can alter `User-Agent`; IP changes can be caused by NAT, VPNs, or network mobility. IP country lookup is approximate. On localhost, country and ASN describe the app host's public egress network, not the browser's physical location.
- **Cookie replay:** The controlled lab demonstrates that a copied cookie replayed with the same observed context is still accepted. The prototype does not cryptographically bind sessions to a device and does not establish that a changed context was caused by an attacker. It tests changed context against its server-side baseline and rejects later requests when that baseline has been removed.
- **Adaptive profile:** Verified variability is a heuristic based on prior successful TOTP checks. It is scoped to the one demo account and signals; it is not a statistically validated user model and has not been evaluated for false positives or attacker evasion.
- **Country and ASN lookup:** By default the app sends the public IP being resolved to IPWho.is over HTTPS and caches the response locally for 12 hours. For local requests, it looks up the app host's public egress address. Local MaxMind databases can be used instead for observed public client IPs; a real visitor country transition still requires a reachable app that sees public client addresses. Do not trust arbitrary forwarded-IP headers.
- **TLS signal:** The default signal compares HTTP versus HTTPS and, when exposed by the server, negotiated TLS protocol/cipher. It is not a unique browser fingerprint. A reverse proxy can terminate TLS before Flask sees the handshake; a client fingerprint requires trusted infrastructure to capture and inject a validated value.
- **Privacy:** IP and browser context are personal data in some settings. The default country/ASN provider receives the public IP being resolved. A deployment needs a retention period, access controls, a documented purpose, and a choice between this provider and local databases.
- **Prototype deployment:** The local Flask server, local demo account, TOTP provisioning, and SQLite file are for evaluation. Production use needs a production WSGI server, HTTPS, managed secrets, an application-appropriate account and authenticator lifecycle, and operational monitoring.

## Deliverables for final review

1. The single Flask app with SessionLock integrated into its protected routes.
2. A concise threat model and architecture diagram.
3. A reproducible evaluation report with controlled policy results, one local request-time measurement, and stated limitations (`EVALUATION.md`).
4. A live demonstration: password → login TOTP → baseline → stable request → context drift → backend step-up → TOTP → refreshed baseline; plus the isolated replay-lab outcomes.
5. A user guide and setup instructions for the chosen single-app environment.

## Presentation claim

Present SessionLock as an application-layer Flask prototype with a reusable middleware-style extension and one protected host app. Describe the controlled replay and policy behavior, including the same-context replay limitation. Do not describe it as a production-ready platform, a browser security product, or a system that protects arbitrary apps automatically.
