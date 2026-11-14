# SessionLock architecture

This document describes how a request becomes an enforcement decision. The
complementary documents are [CAPSTONE_PLAN.md](../CAPSTONE_PLAN.md) (scope,
research question, threat model) and [PRESENTATION_GUIDE.md](../PRESENTATION_GUIDE.md)
(live demo and examiner Q&A).

## Request lifecycle

```mermaid
flowchart TD
    A[HTTP request] --> B{Authenticated session?}
    B -- no --> C[Host app login: password + TOTP]
    C --> D[create_baseline: capture signal context]
    D --> P
    B -- yes --> P[EvidenceCollector.collect]
    P --> P1[IP evidence<br/>server-observed / trusted-proxy-derived]
    P --> P2[User-Agent evidence<br/>client-asserted]
    P --> P3[TLS channel evidence<br/>server-observed]
    P --> P4[Country + ASN evidence<br/>externally inferred, cached]
    P --> P5[Host context_provider<br/>optional extra signals]
    P1 & P2 & P3 & P4 & P5 --> E[SignalContext]
    E --> G{Action sensitivity}
    G -- PUBLIC --> A1[ALLOW]
    G --> V[EvidenceAwarePolicyEngine.evaluate<br/>compare vs stored baseline]
    V --> R1{Decision}
    R1 -- ALLOW --> A1
    R1 -- STEP_UP --> S[Host verifies fresh TOTP<br/>accept_context_after_step_up<br/>baseline refreshed]
    S --> A1
    R1 -- RESTRICT --> R2[Action denied<br/>session stays alive]
    R1 -- REVOKE --> R3[delete_baseline<br/>invalidate session<br/>all later requests rejected]
    A1 --> T[(SQLite: events,<br/>telemetry, audit, variations)]
```

## Module map

| Module | Role |
| --- | --- |
| `sessionlock/core/evidence.py` | Data model: `EvidenceItem`, `SignalContext`, provenance categories (`server_observed`, `trusted_proxy_derived`, `client_asserted`, `externally_inferred`, `unavailable`) and validation status. |
| `sessionlock/core/collector.py` | Framework-neutral extraction: proxy-hop-validated IP, client-asserted User-Agent, observed TLS channel, external country/ASN, host `context_provider`. |
| `sessionlock/core/policy.py` | `EvidenceAwarePolicyEngine`: drift scoring, provenance-aware rules, sensitivity tiers, reason codes, fail-safe evaluation. |
| `sessionlock/core/sensitivity.py` | `ActionSensitivity` tiers: PUBLIC, LOW, MEDIUM, HIGH, CRITICAL. |
| `sessionlock/adapters/base.py` | Shared lifecycle: store wiring, opaque account-key hashing (HMAC-SHA256), abstract `protect`. |
| `sessionlock/adapters/flask.py` | Flask integration: `@session_lock.protect`, `create_baseline`, step-up acceptance, verified-variation learning, event recording. |
| `sessionlock/adapters/fastapi.py` | FastAPI integration: decorator and `Depends(lock.guard(...))` forms, host callbacks for step-up / restrict / revoke. |
| `sessionlock/storage.py` | `InMemorySessionStore` (tests) and `SQLiteSessionStore` (WAL, retention, caps, schema migration). |
| `sessionlock/geolocation.py` | IPWho.is HTTPS resolver with SQLite cache; optional local MaxMind `.mmdb` resolvers. |
| `sessionlock/ml/` | Shadow anomaly detector (advisory only), feature extractor, dataset requirements. |
| `app.py` | Presentation host app: password + TOTP login, protected routes, dashboard, step-up, CSV export, simulation endpoints. |

## Decision rules

The engine receives the baseline `SignalContext`, the current `SignalContext`,
the action sensitivity, and the account's familiar (verified-variation) signals.

1. **Missing baseline** → `REVOKE` (or `ALLOW` for PUBLIC routes).
2. Each signal is compared; changed signals contribute their normalized weight
   to the observed drift score. Signals previously verified three times in
   30 days ("familiar") contribute **0** to the effective score but still force
   a step-up when they change.
3. Provenance of each changed signal is classified:
   - `server_observed` / `trusted_proxy_derived` (e.g. IP, TLS channel)
   - `client_asserted` (e.g. User-Agent)
4. Sensitivity-aware branches:

| Changed evidence | LOW | MEDIUM | HIGH | CRITICAL |
| --- | --- | --- | --- | --- |
| Client-asserted only | ALLOW | STEP_UP | STEP_UP | RESTRICT |
| Server-observed only | STEP_UP | STEP_UP | REVOKE if score ≥ 0.70 | REVOKE if score ≥ 0.70 |
| Both provenances | score < 0.70 → STEP_UP, else **REVOKE** | same | same | same |

5. Policy triggers (`step_up_on_change` signals such as country/ASN changes)
   and familiar-signal changes override any `ALLOW` to `STEP_UP`.
6. HIGH/CRITICAL actions with unchanged context still require a step-up
   verified within the last 5 minutes.
7. **Fail-safe:** any exception during evaluation returns `STEP_UP` (or
   `RESTRICT` for HIGH+) with reason code `FAIL_SAFE_RESTRICTION` — a protected
   request is never silently allowed because of an internal error.

Weights are normalized to 1.0 at configuration time. Default weights:
`ip` 0.60, `user_agent` 0.40. Default thresholds: allow < 0.30,
step-up < 0.70, otherwise revoke (subject to the provenance rules above).

## Storage schema (SQLite)

| Table | Purpose | Cap |
| --- | --- | --- |
| `sessionlock_baselines` | Per-session captured context (values + full evidence records) | 30-day retention |
| `sessionlock_events` | Per-session decision/event timeline for the dashboard | 100 per session, 50k total |
| `sessionlock_telemetry` | One row per evaluated request for research/ML | 50k total, 30-day retention |
| `sessionlock_audit` | Policy audit records (decision, reason codes, drift) | 50k total |
| `sessionlock_verified_variations` | Per-account verified-change timestamps driving familiar-signal learning | 50k total, 30-day window, ≥3 → familiar |
| `sessionlock_totp_counters` | Per-account accepted TOTP time-steps (replay prevention) | one row per account |
| `sessionlock_counters` | Rate-limit counters (login / step-up attempts) | sliding window |
| `sessionlock_active_sessions` | Latest decision status per session for the dashboard | one row per session |

The database runs in WAL mode with a 5 s busy timeout and performs an automatic
schema migration on first open.

## Trust model

- **Never trusted:** client-supplied `X-Forwarded-For` (unless a known proxy
  chain is configured), client-supplied TLS headers, User-Agent as identity.
- **Server-observed:** socket IP, negotiated TLS channel.
- **Externally inferred:** country/ASN from IP — approximate, freshness-checked
  (12 h), and used as a step-up *trigger* rather than a score contribution.
- **Verified:** TOTP codes (single-use time-steps), which are the only input
  allowed to refresh a baseline or train the personalization profile.

## Extension points

- `context_provider(request) -> dict` — add host-validated signals with
  matching weights and optional `step_up_on_change` membership.
- `on_step_up` / `on_revoke` / `on_restrict` — host-owned response handlers.
- `store` — any object implementing the storage interface for shared or
  multi-process deployments.
- `network_resolver` — plug in a different IP intelligence source.
- `anomaly_detector` — attach the shadow ML detector (advisory output only).
