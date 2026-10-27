"""Evidence-Aware Session Defense — Attack & Security Evaluation Lab.

A separately launched, local-only test harness that executes controlled
security scenarios against SessionLock-protected host applications.

Evaluates evidence provenance, freshness, action sensitivity, and
server-side policy decisions: ALLOW, STEP_UP, RESTRICT, and REVOKE.

All traffic is generated in-process or bound to localhost test accounts only.
No external network calls, real user credentials, or real cookies are used.

Each run uses an isolated temporary SQLite database so that verified-variation
profiles accumulated by earlier runs can never skew a scenario's outcome.
"""

import argparse
import atexit
import json
import os
import shutil
import sys
import tempfile
import time
from typing import Any, Dict

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from fastapi.testclient import TestClient

import examples.fastapi_app.main as fastapi_main
from examples.fastapi_app.main import (
    DEMO_PASSWORD,
    DEMO_TOTP_SECRET,
    DEMO_USERNAME,
    SERVER_SESSIONS,
    app as fastapi_app,
    session_lock as fastapi_lock,
    totp_code,
)
from sessionlock.storage import SQLiteSessionStore


def print_header(title: str):
    print("\n" + "=" * 78)
    print(f" {title}")
    print("=" * 78)


def print_case_result(
    case_num: int,
    name: str,
    description: str,
    evidence_summary: str,
    policy_reason: str,
    decision: str,
    http_status: int,
    route_executed: bool,
    passed: bool,
    response: Any = None,
):
    status_icon = "✓ PASSED" if passed else "✗ FAILED"
    print(f"\n[Case {case_num}] {name}  [{status_icon}]")
    print(f"  Description:       {description}")
    print(f"  Evidence Source:   {evidence_summary}")
    print(f"  Policy Reason:     {policy_reason}")
    print(f"  Decision:          {decision}")
    print(f"  HTTP Result:       {http_status}")
    print(f"  Route Code Ran:    {'YES' if route_executed else 'NO (BLOCKED BY MIDDLEWARE)'}")
    if not passed and response is not None:
        try:
            print(f"  Response body:     {json.dumps(response.json())[:400]}")
        except Exception:
            pass
    print("  Classification:    [CONTROLLED TEST DATA · LOCALHOST ONLY]")


def run_attack_lab():
    print_header("SESSIONLOCK / CONTEXTLATCH ATTACK & EVALUATION LAB")
    print("Mode: In-Process Controlled Security Harness (FastAPI & Core Engine)")
    print("Scope: Local test accounts only. Demonstrating Evidence-Aware Defense.")

    # Isolate every run in a fresh temporary SQLite database. The example app's
    # persistent database accumulates verified-variation profiles over repeated
    # runs; a "familiar" signal has a dampened score contribution and would
    # otherwise make later runs produce different decisions for identical input.
    lab_db_dir = tempfile.mkdtemp(prefix="sessionlock-attack-lab-")
    atexit.register(shutil.rmtree, lab_db_dir, True)
    fresh_store = SQLiteSessionStore(os.path.join(lab_db_dir, "attack_lab.sqlite3"))
    fastapi_main.store = fresh_store
    fastapi_lock.store = fresh_store

    client = TestClient(fastapi_app)
    results = []

    # -------------------------------------------------------------------------
    # CASE 1: Baseline Authentication & Normal Request
    # -------------------------------------------------------------------------
    login_resp = client.post(
        "/login",
        json={
            "username": DEMO_USERNAME,
            "password": DEMO_PASSWORD,
            "code": totp_code(DEMO_TOTP_SECRET),
        },
        headers={"User-Agent": "SecOps-Workstation/1.0", "X-Forwarded-For": ""},
    )
    session_id = login_resp.json().get("session_id")
    auth_headers = {"X-Session-ID": session_id, "User-Agent": "SecOps-Workstation/1.0"}

    med_resp = client.get("/settings", headers=auth_headers)
    passed_1 = med_resp.status_code == 200 and med_resp.json().get("status") == "settings_accessed"
    print_case_result(
        case_num=1,
        name="Normal Request with Consistent Server-Observed Evidence",
        description="Legitimate authenticated user accessing medium-sensitivity route with matching socket IP and User-Agent.",
        evidence_summary="IP: server_observed (socket) · User-Agent: client_asserted (matching baseline)",
        policy_reason="Context matches captured baseline.",
        decision="ALLOW",
        http_status=med_resp.status_code,
        route_executed=(med_resp.status_code == 200),
        passed=passed_1,
        response=med_resp,
    )
    results.append(passed_1)

    # -------------------------------------------------------------------------
    # CASE 2: Client-Asserted Header Drift (User-Agent) on LOW vs MEDIUM Route
    # -------------------------------------------------------------------------
    # On LOW sensitivity (e.g. /profile):
    low_drift_headers = {
        "X-Session-ID": session_id,
        "User-Agent": "Mozilla/5.0 (iPhone; CPU OS 17_0) Mobile/15E148",
    }
    low_resp = client.get("/profile", headers=low_drift_headers)

    # On MEDIUM sensitivity (e.g. /settings):
    med_drift_resp = client.get("/settings", headers=low_drift_headers)
    med_body = med_drift_resp.json().get("detail", med_drift_resp.json())
    passed_2 = (
        low_resp.status_code == 200
        and med_drift_resp.status_code == 401
        and med_body.get("error") == "step_up_required"
    )
    print_case_result(
        case_num=2,
        name="Client-Asserted Signal Drift (User-Agent)",
        description="Weak client-asserted header modified. System allows low-sensitivity read without annoying verification, but challenges medium-sensitivity.",
        evidence_summary="IP: server_observed (matching) · User-Agent: client_asserted (modified, unvalidated)",
        policy_reason="Browser client-asserted header changed; verification required for medium sensitivity.",
        decision="LOW: ALLOW · MEDIUM: STEP_UP (Never Revokes Alone)",
        http_status=med_drift_resp.status_code,
        route_executed=False,
        passed=passed_2,
        response=med_drift_resp,
    )
    results.append(passed_2)

    # -------------------------------------------------------------------------
    # CASE 3: Forwarded-IP Spoofing Against Untrusted Proxy
    # -------------------------------------------------------------------------
    # Attacker attempts to spoof X-Forwarded-For while app is configured with trusted_proxy_hops=0
    spoof_headers = {
        "X-Session-ID": session_id,
        "User-Agent": "SecOps-Workstation/1.0",
        "X-Forwarded-For": "198.51.100.99, 10.0.0.1",
    }
    spoof_resp = client.get("/settings", headers=spoof_headers)
    passed_3 = spoof_resp.status_code == 200
    print_case_result(
        case_num=3,
        name="Forwarded-IP Header Spoofing (Untrusted Proxy)",
        description="Attacker injects fake X-Forwarded-For header. Middleware correctly ignores header because proxy hops=0.",
        evidence_summary="IP: server_observed (socket address accepted; X-Forwarded-For ignored as untrusted)",
        policy_reason="Untrusted proxy header ignored; socket address evaluated against baseline.",
        decision="ALLOW (Spoofed header disregarded)",
        http_status=spoof_resp.status_code,
        route_executed=True,
        passed=passed_3,
        response=spoof_resp,
    )
    results.append(passed_3)

    # -------------------------------------------------------------------------
    # CASE 4: Validated Trusted Proxy Ingestion
    # -------------------------------------------------------------------------
    fastapi_lock.collector.trusted_proxy_hops = 1
    # Now that proxy hops=1, the forwarded header is validated and derived:
    proxy_headers = {
        "X-Session-ID": session_id,
        "User-Agent": "SecOps-Workstation/1.0",
        "X-Forwarded-For": "203.0.113.88",
    }
    proxy_resp = client.get("/settings", headers=proxy_headers)
    # Because client IP changed from socket testclient to 203.0.113.88 via trusted proxy, step-up is triggered
    passed_4 = proxy_resp.status_code == 401
    fastapi_lock.collector.trusted_proxy_hops = 0  # Restore default
    print_case_result(
        case_num=4,
        name="Validated Trusted-Proxy Ingestion",
        description="Proxy chain is explicitly configured (hops=1). Middleware ingests upstream client IP with TRUSTED_PROXY_DERIVED provenance.",
        evidence_summary="IP: trusted_proxy_derived (hops=1 validated) · Value: 203.0.113.88",
        policy_reason="Server network address changed via trusted proxy; verification required.",
        decision="STEP_UP",
        http_status=proxy_resp.status_code,
        route_executed=False,
        passed=passed_4,
        response=proxy_resp,
    )
    results.append(passed_4)

    # -------------------------------------------------------------------------
    # CASE 5: Sensitive Action Under Uncertain Evidence (RESTRICT)
    # -------------------------------------------------------------------------
    # Attempting CRITICAL action (/admin/reset-system) with drifted client header
    crit_resp = client.post("/admin/reset-system", headers=low_drift_headers)
    crit_body = crit_resp.json().get("detail", crit_resp.json())
    passed_5 = crit_resp.status_code == 403 and crit_body.get("error") == "action_restricted"
    print_case_result(
        case_num=5,
        name="Critical Route Under Uncertain Evidence (RESTRICT)",
        description="Administrative system reset requested while client-asserted header is drifted. System restricts the action without destroying session.",
        evidence_summary="ActionSensitivity: CRITICAL · User-Agent: client_asserted deviation",
        policy_reason="Critical operation restricted due to client-asserted header discrepancy.",
        decision="RESTRICT",
        http_status=crit_resp.status_code,
        route_executed=False,
        passed=passed_5,
        response=crit_resp,
    )
    results.append(passed_5)

    # -------------------------------------------------------------------------
    # CASE 6: Failed Step-Up Verification
    # -------------------------------------------------------------------------
    bad_stepup_resp = client.post(
        "/step-up/verify",
        json={"code": "000000"},
        headers={"X-Session-ID": session_id},
    )
    passed_6 = bad_stepup_resp.status_code == 401
    print_case_result(
        case_num=6,
        name="Failed Step-Up Verification",
        description="User submits invalid 6-digit TOTP code during step-up challenge.",
        evidence_summary="MFA: failed TOTP validation · Code: 000000",
        policy_reason="Invalid TOTP step-up code; challenge remains unmet.",
        decision="STEP_UP (Rejected)",
        http_status=bad_stepup_resp.status_code,
        route_executed=False,
        passed=passed_6,
        response=bad_stepup_resp,
    )
    results.append(passed_6)

    # -------------------------------------------------------------------------
    # CASE 7: Successful Step-Up Verification & Baseline Refresh
    # -------------------------------------------------------------------------
    good_stepup_resp = client.post(
        "/step-up/verify",
        json={"code": totp_code(DEMO_TOTP_SECRET)},
        headers=low_drift_headers,
    )
    after_stepup_resp = client.get("/settings", headers=low_drift_headers)
    passed_7 = good_stepup_resp.status_code == 200 and after_stepup_resp.status_code == 200
    print_case_result(
        case_num=7,
        name="Successful Step-Up Verification & Baseline Refresh",
        description="Valid TOTP code supplied. Middleware refreshes session baseline with current device context and restores access.",
        evidence_summary="MFA: validated · New User-Agent recorded into verified baseline",
        policy_reason="Step-up verified; session baseline refreshed with current evidence.",
        decision="ALLOW",
        http_status=after_stepup_resp.status_code,
        route_executed=True,
        passed=passed_7,
        response=after_stepup_resp,
    )
    results.append(passed_7)

    # -------------------------------------------------------------------------
    # CASE 8: Multi-Signal Cross-Network Cookie Replay (REVOKE)
    # -------------------------------------------------------------------------
    # Classic stolen cookie attack: Attacker has copied session_id, but makes request
    # with different User-Agent from a different network socket.
    # We simulate this by changing the baseline IP to an external network and replaying:
    sess_obj = SERVER_SESSIONS[session_id]
    base_record = fastapi_lock.store.get_baseline(session_id)
    base_record["context"]["ip"] = "198.51.100.1"  # Baseline on corporate network
    if "evidence" in base_record and "items" in base_record["evidence"]:
        base_record["evidence"]["items"]["ip"]["value"] = "198.51.100.1"
    fastapi_lock.store.save_baseline(session_id, base_record)

    replay_headers = {
        "X-Session-ID": session_id,
        "User-Agent": "AttackerAutomation/2.4 (Kali Linux)",
    }
    replay_resp = client.get("/settings", headers=replay_headers)
    replay_body = replay_resp.json().get("detail", replay_resp.json())
    passed_8 = (
        replay_resp.status_code == 403
        and replay_body.get("error") == "session_revoked"
        and session_id not in SERVER_SESSIONS
    )
    print_case_result(
        case_num=8,
        name="Stolen-Cookie Cross-Network Replay (REVOKE)",
        description="Session token replayed with concurrent network-address change AND client header change. Severely exceeds drift threshold; triggers immediate revocation.",
        evidence_summary="IP: server_observed (changed: 198.51.100.1 -> testclient) · User-Agent: changed",
        policy_reason="Configured drift reached revoke threshold: Network address changed, Browser User-Agent changed.",
        decision="REVOKE",
        http_status=replay_resp.status_code,
        route_executed=False,
        passed=passed_8,
        response=replay_resp,
    )
    results.append(passed_8)

    # -------------------------------------------------------------------------
    # CASE 9: Verification That Revoked Session Is Completely Dead
    # -------------------------------------------------------------------------
    subsequent_resp = client.get("/settings", headers=auth_headers)
    passed_9 = subsequent_resp.status_code == 403
    print_case_result(
        case_num=9,
        name="Post-Revocation Rejection Verification",
        description="Victim or attacker attempts to reuse revoked session token. Server rejects request immediately without baseline.",
        evidence_summary="Session ID: Terminated server-side and baseline deleted from SQLite",
        policy_reason="No baseline is available for this session.",
        decision="REVOKE",
        http_status=subsequent_resp.status_code,
        route_executed=False,
        passed=passed_9,
        response=subsequent_resp,
    )
    results.append(passed_9)

    # Summary
    print_header("ATTACK LAB EVALUATION SUMMARY")
    total_cases = len(results)
    passed_cases = sum(1 for r in results if r)
    pass_pct = (100.0 * passed_cases / total_cases) if total_cases else 0.0
    print(f"Total Scenarios Tested: {total_cases}")
    print(f"Scenarios Passed:       {passed_cases} / {total_cases} ({pass_pct:.0f}% as expected)")
    print(f"Isolation:              fresh temporary SQLite database per run")
    print("\nEvidence-Aware Gating vs Fixed-Weight Drift:")
    print("  • Spoofed headers ignored without trusted proxy")
    print("  • Weak client signals alone do NOT cause unsafe revokes")
    print("  • Low-sensitivity routes reduce unnecessary step-up challenges")
    print("  • Critical operations restricted before destructive execution")
    print("  • Multi-signal compromise definitively revoked")
    print("=" * 78 + "\n")


if __name__ == "__main__":
    run_attack_lab()
