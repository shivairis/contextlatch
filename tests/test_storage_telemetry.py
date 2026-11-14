import os
import tempfile
import time
import unittest

from sessionlock.storage import SQLiteSessionStore, InMemorySessionStore


class StorageTelemetryTests(unittest.TestCase):
    def test_sqlite_store_records_and_retrieves_telemetry(self):
        with tempfile.TemporaryDirectory(prefix="sessionlock-telemetry-test-") as directory:
            db_path = os.path.join(directory, "telemetry.sqlite3")
            store = SQLiteSessionStore(db_path)

            now = time.time()
            record1 = {
                "session_key": "sess-1",
                "account_key": "acct-1",
                "timestamp": now - 10,
                "ip_hash": "a1b2c3d4",
                "ua_hash": "e5f6a7b8",
                "country": "US",
                "asn": "AS15169",
                "tls_channel": "HTTPS",
                "ip_changed": False,
                "ua_changed": False,
                "country_changed": False,
                "asn_changed": False,
                "tls_changed": False,
                "heuristic_score": 0.0,
                "observed_score": 0.0,
                "decision": "ALLOW",
                "risk": "LOW",
                "is_step_up": False,
                "is_verified_variation": False,
                "ml_anomaly_score": 0.05,
            }
            record2 = {
                "session_key": "sess-1",
                "account_key": "acct-1",
                "timestamp": now,
                "ip_hash": "c3d4e5f6",
                "ua_hash": "e5f6a7b8",
                "country": "CA",
                "asn": "AS15169",
                "tls_channel": "HTTPS",
                "ip_changed": True,
                "ua_changed": False,
                "country_changed": True,
                "asn_changed": False,
                "tls_changed": False,
                "heuristic_score": 0.6,
                "observed_score": 0.6,
                "decision": "STEP_UP",
                "risk": "MEDIUM",
                "is_step_up": True,
                "is_verified_variation": False,
                "ml_anomaly_score": 0.58,
            }

            store.record_telemetry(record1)
            store.record_telemetry(record2)

            telemetry = store.get_telemetry(limit=10)
            self.assertEqual(len(telemetry), 2)
            self.assertEqual(telemetry[0]["decision"], "STEP_UP")
            self.assertEqual(telemetry[1]["decision"], "ALLOW")

            summary = store.get_telemetry_summary()
            self.assertEqual(summary["total_observations"], 2)
            self.assertEqual(summary["allow_count"], 1)
            self.assertEqual(summary["step_up_count"], 1)
            self.assertEqual(summary["revoke_count"], 0)

            # Test export
            exported = store.export_telemetry_records(limit=10)
            self.assertEqual(len(exported), 2)

    def test_in_memory_store_supports_telemetry(self):
        store = InMemorySessionStore()
        store.record_telemetry({"decision": "ALLOW", "timestamp": time.time()})
        store.record_telemetry({"decision": "REVOKE", "timestamp": time.time()})
        summary = store.get_telemetry_summary()
        self.assertEqual(summary["total_observations"], 2)
        self.assertEqual(summary["allow_count"], 1)
        self.assertEqual(summary["revoke_count"], 1)


if __name__ == "__main__":
    unittest.main()
