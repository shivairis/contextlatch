import base64
import hashlib
import hmac
import importlib
import os
import struct
import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient


PORTAL_TOTP = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"


def _totp(secret, timestamp=None):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int((time.time() if timestamp is None else timestamp) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return "{:06d}".format(number % 1_000_000)


class FakeOrganizationControl:
    def __init__(self):
        self.control_mode = "monitor"
        self.control_version = 1
        self.acknowledgements = []
        self.decisions = []

    def get_control(self):
        return {
            "app_id": "education-portal-test",
            "control_mode": self.control_mode,
            "control_version": self.control_version,
        }

    def acknowledge(self, version, status, message):
        self.acknowledgements.append((version, status, message))
        return {"accepted": True}

    def report_decision(self, event_id, route, decision, changed_signals):
        self.decisions.append((event_id, route, decision, changed_signals))
        return {"accepted": True}


class EducationPortalIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix="contextlatch-education-portal-")
        settings = {
            "CONTEXTLATCH_INSTANCE": cls.directory.name,
            "CONTEXTLATCH_EDU_DATABASE": str(Path(cls.directory.name) / "portal.sqlite3"),
            "CONTEXTLATCH_EDU_COOKIE_KEY": "education-portal-test-cookie-key-never-use-in-production",
            "CONTEXTLATCH_EDU_TOTP_SECRET": PORTAL_TOTP,
            "CONTEXTLATCH_EDU_USERNAME": "integration-student",
            "CONTEXTLATCH_EDU_PASSWORD": "education-test-password",
            "CONTEXTLATCH_CONTROL_URL": "http://127.0.0.1:8000",
            "CONTEXTLATCH_APP_ID": "education-portal-test",
            "CONTEXTLATCH_APP_KEY": "education-portal-test-app-key-long-enough",
        }
        cls.previous_environment = {key: os.environ.get(key) for key in settings}
        os.environ.update(settings)
        try:
            cls.portal = importlib.import_module("examples.education_portal")
        finally:
            for key, value in cls.previous_environment.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        cls.control = FakeOrganizationControl()
        cls.portal._control_client = cls.control
        cls.client = TestClient(cls.portal.app)

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def test_portal_auth_academic_data_and_organization_controls(self):
        status = self.client.get("/api/portal/status")
        self.assertEqual(status.status_code, 200)
        self.assertTrue(status.json()["connected"])
        self.assertEqual(status.json()["app_id"], "education-portal-test")
        self.assertEqual(status.json()["console_url"], "http://127.0.0.1:8000")

        login = self.client.post(
            "/api/auth/login",
            json={
                "username": "integration-student",
                "password": "education-test-password",
                "code": _totp(PORTAL_TOTP),
            },
        )
        self.assertEqual(login.status_code, 200, login.text)
        csrf = login.json()["csrf_token"]

        dashboard = self.client.get("/api/portal/dashboard")
        self.assertEqual(dashboard.status_code, 200, dashboard.text)
        self.assertTrue(dashboard.json()["contextlatch_protected"])
        self.assertGreater(dashboard.json()["papers_available"], 0)
        self.assertTrue(self.control.acknowledgements)
        self.assertTrue(self.control.decisions)

        self.control.control_mode = "step_up"
        self.control.control_version += 1
        blocked = self.client.get("/api/portal/dashboard")
        self.assertEqual(blocked.status_code, 428)
        self.assertEqual(
            blocked.json()["detail"]["code"],
            "ORGANIZATION_STEP_UP_REQUIRED",
        )
        step_up = self.client.post(
            "/api/auth/step-up",
            json={"code": _totp(PORTAL_TOTP, time.time() + 30)},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(step_up.status_code, 200, step_up.text)
        csrf = step_up.json()["csrf_token"]
        self.assertEqual(self.client.get("/api/portal/dashboard").status_code, 200)

        papers = self.client.get("/api/portal/papers")
        self.assertEqual(papers.status_code, 200)
        paper_id = papers.json()["papers"][0]["paper_id"]
        paper = self.client.get("/api/portal/papers/" + paper_id)
        self.assertEqual(paper.status_code, 200)
        answers = {question["id"]: 0 for question in paper.json()["questions"]}

        self.control.control_mode = "restrict_sensitive"
        self.control.control_version += 1
        restricted = self.client.post(
            "/api/portal/attempts",
            json={"paper_id": paper_id, "answers": answers, "csrf_token": csrf},
        )
        self.assertEqual(restricted.status_code, 403)
        self.assertEqual(
            restricted.json()["detail"]["code"],
            "ORGANIZATION_ACTION_RESTRICTED",
        )

        self.control.control_mode = "monitor"
        self.control.control_version += 1
        attempt = self.client.post(
            "/api/portal/attempts",
            json={"paper_id": paper_id, "answers": answers, "csrf_token": csrf},
        )
        self.assertEqual(attempt.status_code, 200, attempt.text)
        results = self.client.get("/api/portal/attempts")
        self.assertEqual(results.status_code, 200)
        self.assertEqual(len(results.json()["attempts"]), 1)

        self.control.control_mode = "revoke_sessions"
        self.control.control_version += 1
        revoked = self.client.get("/api/portal/dashboard")
        self.assertEqual(revoked.status_code, 401)
        self.assertEqual(revoked.json()["detail"]["code"], "SESSION_REVOKED")
        self.assertEqual(self.client.get("/api/portal/attempts").status_code, 401)


if __name__ == "__main__":
    unittest.main()
