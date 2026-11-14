"""Tests for audit storage, session tracking, and privacy minimization."""

import os
import tempfile
import time
import unittest

from sessionlock.storage import InMemorySessionStore, SQLiteSessionStore


class AuditStorageTests(unittest.TestCase):
    def test_in_memory_store_persists_and_queries_audit_records(self):
        store = InMemorySessionStore()
        store.record_audit(
            "sess-1",
            {
                "action_sensitivity": "high",
                "decision": "STEP_UP",
                "risk_tier": "MEDIUM",
                "policy_version": "2.0.0",
                "reason_codes": ["CLIENT_ASSERTED_DEVIATION"],
                "evidence_summary": {"ip": {"val": "127.0.0.1", "cat": "server_observed"}},
            },
        )
        store.record_audit(
            "sess-2",
            {
                "action_sensitivity": "low",
                "decision": "ALLOW",
                "risk_tier": "LOW",
                "policy_version": "2.0.0",
                "reason_codes": ["MATCH_STRONG_EVIDENCE"],
                "evidence_summary": {},
            },
        )
        records = store.get_audit_records(limit=10)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["decision"], "ALLOW")
        self.assertEqual(records[1]["decision"], "STEP_UP")

        filtered = store.get_audit_records(decision="STEP_UP")
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["session_key"], "sess-1")

    def test_sqlite_store_persists_and_queries_audit_records(self):
        with tempfile.TemporaryDirectory(prefix="sessionlock-audit-test-") as directory:
            db_path = os.path.join(directory, "audit.sqlite3")
            store = SQLiteSessionStore(db_path)

            now = time.time()
            store.record_audit(
                "session-abc",
                {
                    "timestamp": now,
                    "action_sensitivity": "critical",
                    "decision": "RESTRICT",
                    "risk_tier": "HIGH",
                    "policy_version": "2.0.0",
                    "reason_codes": ["CRITICAL_ACTION_RESTRICTED"],
                    "evidence_summary": {"ip": {"val": "10.0.0.1"}},
                },
            )

            # Reopen to test disk persistence
            reopened = SQLiteSessionStore(db_path)
            records = reopened.get_audit_records(limit=10)
            self.assertEqual(len(records), 1)
            rec = records[0]
            self.assertEqual(rec["session_key"], "session-abc")
            self.assertEqual(rec["decision"], "RESTRICT")
            self.assertEqual(rec["action_sensitivity"], "critical")
            self.assertIn("CRITICAL_ACTION_RESTRICTED", rec["reason_codes"])

    def test_active_session_tracking_and_idle_expiration(self):
        with tempfile.TemporaryDirectory(prefix="sessionlock-active-test-") as directory:
            db_path = os.path.join(directory, "active.sqlite3")
            store = SQLiteSessionStore(db_path)

            now = time.time()
            store.upsert_active_session("sess-1", "acc-1", "ALLOW", "ACTIVE", now=now)
            store.upsert_active_session("sess-2", "acc-2", "STEP_UP", "STEP_UP_REQUIRED", now=now - 2000)

            sessions = store.get_active_sessions()
            self.assertEqual(len(sessions), 2)
            self.assertEqual(sessions[0]["session_key"], "sess-1")

            # Expire sessions idle for more than 1000s
            store.expire_sessions(max_idle_seconds=1000, now=now)
            updated = store.get_active_sessions()
            sess_map = {s["session_key"]: s["status"] for s in updated}
            self.assertEqual(sess_map["sess-1"], "ACTIVE")
            self.assertEqual(sess_map["sess-2"], "EXPIRED")


if __name__ == "__main__":
    unittest.main()
