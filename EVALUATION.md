# SessionLock local evaluation

**Run date:** 29 September 2026  
**Environment:** Python 3.9.6, macOS arm64  
**Scope:** Single Flask prototype with a temporary local SQLite database

**Record status:** The results below are the earlier local run, before version 0.14's default IPWho.is enrichment and TLS-channel signal. They are historical evidence for the listed controlled flows; they do not verify the new external lookup path or represent a live public-IP geolocation run.

## Functional checks

Command:

```bash
venv/bin/python -m unittest discover -s tests -v
```

**Historical result: 15 tests passed.** The checks cover password-plus-TOTP sign-in and verify that password alone does not capture a baseline; default weights and thresholds; changed browser and network request headers; step-up and baseline refresh; high-drift revocation; TOTP replay prevention; recent verification for CSV export; country policy behavior; ASN resolver formatting and loopback handling with a stubbed reader; per-account verified-variation learning and expiry; idle expiry; SQLite persistence; schema migration; and record retention.

The request changes in these checks are controlled test inputs. They verify the implemented policy and Flask integration; they are not real takeover attempts or incident evidence.

## Controlled stolen-cookie replay lab

Command:

```bash
venv/bin/python scripts/replay_lab.py
```

Observed result:

- Password and TOTP sign-in succeeded; the app captured a baseline after both factors.
- A copied signed Flask cookie replayed with the same context reached the protected dashboard (**HTTP 200**).
- The copied cookie replayed with a changed IP and `User-Agent` was revoked (**HTTP 403**).
- The original client's cookie was rejected on its next request after the shared server-side baseline had been deleted (**HTTP 403**).

The lab uses two Flask test clients in one process and a temporary SQLite database. It neither accesses a real browser cookie nor runs a live attack. Same-context replay remains accepted, which is a demonstrated limitation. The changed-context result confirms the configured backend policy response; it does not measure real-world detection accuracy or attacker identification.

## Local request-time measurement

Command:

```bash
venv/bin/python scripts/evaluate.py --requests 500
```

The script compares a minimal Flask route with a protected route, alternates request order, and uses the same test client and captured baseline. The protected route evaluates the unchanged local IP and browser context, reads the SQLite baseline, and records the result. Each run creates and deletes its own temporary database.

| Measurement | Control route | SessionLock route |
| --- | ---: | ---: |
| Median response time | 0.201 ms | 1.389 ms |
| 95th percentile | 0.300 ms | 2.090 ms |

The median difference in this run was **1.188 ms**; the protected route median was **6.90×** the minimal control route median. This is one local in-process measurement, not browser-to-server latency. It includes Flask test-client overhead and local SQLite event writes. Re-run the script on the target machine before using these numbers in another environment.

## Not evaluated

- A live IPWho.is request, a real public-IP or country transition, or the TLS-channel branch in version 0.14.
- Detection accuracy, false-positive rates, attack resistance, or security effectiveness. The controlled cookie lab only exercises same-context and changed-context cases.
- Statistical validity of the three-verified-change personalization rule.
- Network latency, concurrent load, cloud deployment, or multiple application hosts.
- Production account enrollment, key management, backups, monitoring, or security review.

Present SessionLock as a local capstone prototype for one Flask app. The historical measurements support the earlier documented rules; they do not establish production readiness, prove that a context change is an attack, or show that same-context stolen-cookie replay can be detected. Refresh the evaluation record after measuring version 0.14 before presenting metrics for its added network lookup and TLS-channel paths.
