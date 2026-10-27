"""Integration tests for FastAPISessionLock adapter."""

import time
import unittest

from fastapi import Depends, FastAPI, Request, Response
from fastapi.testclient import TestClient

from sessionlock.adapters.fastapi import FastAPISessionLock
from sessionlock.core.evidence import (
    EvidenceItem,
    ProvenanceCategory,
    SignalContext,
    ValidationStatus,
)
from sessionlock.core.sensitivity import ActionSensitivity
from sessionlock.storage import InMemorySessionStore


class FastAPISessionLockTests(unittest.TestCase):
    def setUp(self):
        self.app = FastAPI(title="FastAPI SessionLock Integration Demo")
        self.store = InMemorySessionStore()

        # Simulated server-side session registry
        self.server_sessions = {}
        self.revoked_sessions = set()

        def resolve_session(request: Request):
            session_id = request.headers.get("X-Session-ID") or request.cookies.get("session_id")
            if not session_id or session_id in self.revoked_sessions:
                return None
            return self.server_sessions.get(session_id)

        def invalidate_session(request: Request):
            session_id = request.headers.get("X-Session-ID") or request.cookies.get("session_id")
            if session_id:
                self.revoked_sessions.add(session_id)
                self.server_sessions.pop(session_id, None)

        self.lock = FastAPISessionLock(
            store=self.store,
            session_resolver=resolve_session,
            session_invalidator=invalidate_session,
            trusted_proxy_hops=0,
        )

        app = self.app
        lock = self.lock

        @app.get("/public")
        @lock.protect(sensitivity=ActionSensitivity.PUBLIC)
        def public_endpoint():
            return {"status": "public_ok"}

        @app.get("/low")
        @lock.protect(sensitivity=ActionSensitivity.LOW)
        def low_sensitivity_endpoint():
            return {"status": "low_ok"}

        @app.get("/medium")
        @lock.protect(sensitivity=ActionSensitivity.MEDIUM)
        def medium_sensitivity_endpoint():
            return {"status": "medium_ok"}

        @app.get("/high")
        @lock.protect(sensitivity=ActionSensitivity.HIGH)
        def high_sensitivity_endpoint():
            return {"status": "high_ok"}

        @app.post("/critical")
        @lock.protect(sensitivity=ActionSensitivity.CRITICAL)
        def critical_sensitivity_endpoint():
            return {"status": "critical_ok"}

        self.client = TestClient(self.app)

    def _login_and_capture_baseline(self, session_id="test-session-123", username="testuser", ip="127.0.0.1", ua="FastAPITestBrowser"):
        session_data = {
            "session_id": session_id,
            "sessionlock_id": session_id,
            "username": username,
            "authenticated": True,
        }
        self.server_sessions[session_id] = session_data

        req = Request({
            "type": "http",
            "path": "/login",
            "client": (ip, 1234),
            "headers": [(b"user-agent", ua.encode("ascii"))],
            "scheme": "http",
            "server": ("testserver", 80),
        })
        self.lock.create_baseline(req, session_data)
        return session_data

    def test_public_route_always_allows_access(self):
        resp = self.client.get("/public")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json(), {"status": "public_ok"})

    def test_matching_context_allows_access_to_medium_route(self):
        self._login_and_capture_baseline(ip="testclient", ua="testclient")
        resp = self.client.get(
            "/medium",
            headers={"X-Session-ID": "test-session-123"},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json(), {"status": "medium_ok"})

    def test_client_asserted_ua_change_tolerated_on_low_but_triggers_step_up_on_medium(self):
        # Baseline captured with default TestClient user-agent
        self._login_and_capture_baseline(ip="testclient", ua="testclient")

        # Request with changed client User-Agent header:
        custom_ua = "Different Browser Header"

        # 1. On LOW sensitivity: access is ALLOWED (reduces unnecessary verification)
        low_resp = self.client.get(
            "/low",
            headers={"X-Session-ID": "test-session-123", "User-Agent": custom_ua},
        )
        self.assertEqual(low_resp.status_code, 200)
        self.assertEqual(low_resp.json(), {"status": "low_ok"})

        # 2. On MEDIUM sensitivity: STEP_UP is enforced
        med_resp = self.client.get(
            "/medium",
            headers={"X-Session-ID": "test-session-123", "User-Agent": custom_ua},
        )
        self.assertEqual(med_resp.status_code, 401)
        self.assertIn("SessionLock-StepUp", med_resp.headers.get("WWW-Authenticate", ""))
        self.assertEqual(med_resp.json().get("detail", {}).get("error"), "step_up_required")

    def test_step_up_verification_refreshes_baseline_and_restores_access(self):
        self._login_and_capture_baseline(ip="testclient", ua="testclient")
        new_ua = "Verified Mobile Device"

        # Verify step-up via adapter helper
        req = Request({
            "type": "http",
            "path": "/verify",
            "headers": [(b"user-agent", new_ua.encode("ascii"))],
            "client": ("testclient", 1234),
            "scheme": "http",
            "server": ("testserver", 80),
        })
        session_data = self.server_sessions["test-session-123"]
        self.lock.accept_context_after_step_up(req, session_data)

        # Access with new UA should now be ALLOWED
        resp = self.client.get(
            "/medium",
            headers={"X-Session-ID": "test-session-123", "User-Agent": new_ua},
        )
        self.assertEqual(resp.status_code, 200)

    def test_drifted_context_on_critical_action_triggers_restriction(self):
        self._login_and_capture_baseline(ip="testclient", ua="testclient")
        new_ua = "Unknown Browser"

        resp = self.client.post(
            "/critical",
            headers={"X-Session-ID": "test-session-123", "User-Agent": new_ua},
        )
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.headers.get("X-SessionLock-Action"), "Restricted")
        self.assertEqual(resp.json().get("detail", {}).get("error"), "action_restricted")

    def test_multi_signal_cross_network_replay_revokes_session(self):
        self._login_and_capture_baseline(ip="10.0.0.1", ua="OriginalBrowser")

        # Request from completely different socket IP and UA
        # Note: In test client, default client host is 'testclient'.
        # Since baseline was 10.0.0.1, server-observed IP is different AND UA is different:
        resp = self.client.get(
            "/medium",
            headers={"X-Session-ID": "test-session-123", "User-Agent": "AttackerBrowser"},
        )
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.headers.get("X-SessionLock-Action"), "Revoked")
        self.assertIn("test-session-123", self.revoked_sessions)

        # Baseline must be deleted from store
        self.assertIsNone(self.store.get_baseline("test-session-123"))

        # Subsequent requests must be rejected
        second_resp = self.client.get(
            "/medium",
            headers={"X-Session-ID": "test-session-123"},
        )
        self.assertEqual(second_resp.status_code, 403)


if __name__ == "__main__":
    unittest.main()
