# SessionLock local evaluation

**Run date:** 27 October 2026
**Environment:** Python 3.13.7, macOS arm64 (Apple silicon)
**Scope:** Single Flask prototype; temporary local SQLite databases; in-process test clients
**Version:** 0.14.0 (IPWho.is country/ASN enrichment and TLS-channel signal included)

**Record status:** This record supersedes the earlier pre-0.14 run. All results below were
produced on the run date above by the commands shown, on this machine.

## Functional checks

Command:

```bash
venv/bin/python -m unittest discover -s tests -v
```

**Result: 41 tests passed (1.5 s).** The suite covers:

- Password-plus-TOTP sign-in; password alone never captures a baseline.
- Default weights (IP 0.60 / User-Agent 0.40) and thresholds (0.30 / 0.70).
- Changed browser and network request headers; step-up and baseline refresh.
- High-drift revocation; missing-baseline revoke; public-route allow.
- TOTP replay prevention and recent-verification gating for the CSV export.
- Country step-up policy without double-counting; ASN resolver formatting and loopback handling.
- Per-account verified-variation learning (score reduction that never skips step-up) and 30-day expiry.
- Evidence engine: provenance classes, untrusted proxy header handling, stale external evidence,
  fail-safe evaluation errors, action-sensitivity branches.
- Storage: in-memory and SQLite telemetry, schema migration, retention caps, persistence.
- Flask demo app flow; FastAPI adapter (allow / step-up / restrict / revoke / post-revoke rejection).
- ML feature extraction, dataset specifications, and shadow-detector behaviour.

The request changes in these checks are controlled test inputs. They verify the implemented
policy and framework integrations; they are not real takeover attempts or incident evidence.

## Controlled stolen-cookie replay lab

Command:

```bash
venv/bin/python scripts/replay_lab.py
```

Observed result (27 October 2026):

- Password and TOTP sign-in succeeded; the app captured a baseline after both factors.
- A copied signed Flask cookie replayed with the same context reached the protected dashboard (**HTTP 200**).
- The copied cookie replayed with a changed IP and `User-Agent` was revoked (**HTTP 403**).
- The original client's cookie was rejected on its next request after the shared server-side baseline had been deleted (**HTTP 403**).

The lab uses two Flask test clients in one process and a temporary SQLite database. It neither
accesses a real browser cookie nor runs a live attack. Same-context replay remains accepted,
which is a demonstrated limitation. The changed-context result confirms the configured backend
policy response; it does not measure real-world detection accuracy or attacker identification.

## Controlled attack and policy lab (FastAPI host)

Command:

```bash
venv/bin/python scripts/attack_lab.py
```

Observed result (27 October 2026): **9 / 9 scenarios passed**, repeated across three
consecutive runs with identical outcomes.

| # | Scenario | Expected enforcement |
| --- | --- | --- |
| 1 | Matching context on a medium-sensitivity route | ALLOW (200) |
| 2 | User-Agent drift on low vs medium routes | LOW allow; MEDIUM step-up (401) |
| 3 | X-Forwarded-For spoofing with trusted_proxy_hops=0 | Header ignored; ALLOW (200) |
| 4 | Trusted-proxy ingestion (hops=1) | STEP_UP (401) |
| 5 | Critical action under drifted evidence | RESTRICT (403), session survives |
| 6 | Invalid TOTP during step-up | Rejected (401) |
| 7 | Valid TOTP step-up | Baseline refreshed; ALLOW (200) |
| 8 | Stolen-cookie replay with changed IP + User-Agent | REVOKE (403), session invalidated |
| 9 | Request after revocation | REJECTED (403), no baseline |

**Determinism fix (0.14):** earlier versions of this lab reused the example app's persistent
SQLite database, so verified-variation profiles accumulated by previous runs could dampen a
signal's score and change a scenario's outcome (observed: case 8 degraded from revoke to
step-up after three prior runs recorded `user_agent` as a verified variation). Each run now
creates a fresh temporary database, and the summary line reports the computed pass rate.

## Local request-time measurement

Command:

```bash
venv/bin/python scripts/evaluate.py --requests 500
```

The script compares a minimal Flask route with a protected route, alternates request order,
and uses the same test client and captured baseline. The protected route evaluates the
unchanged local IP and browser context, reads the SQLite baseline, and records the result.
Each run creates and deletes its own temporary database.

| Measurement (500 pairs) | Control route | SessionLock route |
| --- | ---: | ---: |
| Median response time | 0.155 ms | 3.989 ms |
| 95th percentile | 0.184 ms | 4.640 ms |

The median difference in this run was **3.833 ms**; the protected route median was
**25.65×** the minimal control route median. This is one local in-process measurement,
not browser-to-server latency. It includes Flask test-client overhead, evidence collection,
policy evaluation, and local SQLite event writes. The protected route also performs the
country/ASN lookup path introduced in 0.14 (cached; on failure it degrades to `Unavailable`).
Re-run the script on the target machine before using these numbers in another environment.

## Not evaluated

- A live IPWho.is request against a real public client IP, a real country transition, or
  an HTTPS/TLS-channel deployment.
- Detection accuracy, false-positive rates, attack resistance, or security effectiveness.
  The controlled labs only exercise same-context and changed-context cases.
- Statistical validity of the three-verified-change personalization rule.
- Network latency, concurrent load, cloud deployment, or multiple application hosts.
- Production account enrollment, key management, backups, monitoring, or security review.

Present SessionLock as a local capstone prototype for one Flask app. The measurements above
support the documented controlled flows; they do not establish production readiness, prove
that a context change is an attack, or show that same-context stolen-cookie replay can be
detected.
