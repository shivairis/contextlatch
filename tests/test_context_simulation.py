import os
import re
import tempfile
import unittest

_test_directory = tempfile.TemporaryDirectory(prefix="sessionlock-sim-test-")
_test_environment = {
    "SESSIONLOCK_ENV": "local",
    "SESSIONLOCK_SECRET_KEY": "sessionlock-sim-test-key-only",
    "SESSIONLOCK_UI_USERNAME": "test-admin",
    "SESSIONLOCK_UI_PASSWORD": "test-password-only",
    "SESSIONLOCK_UI_TOTP_SECRET": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
    "SESSIONLOCK_DATABASE_PATH": os.path.join(_test_directory.name, "sim.sqlite3"),
    "SESSIONLOCK_GEOIP_DATABASE_PATH": "",
    "SESSIONLOCK_TRUSTED_PROXY_HOPS": "1",
}
_previous_environment = {key: os.environ.get(key) for key in _test_environment}
os.environ.update(_test_environment)

import app as demo_app  # noqa: E402

for _key, _old_value in _previous_environment.items():
    if _old_value is None:
        os.environ.pop(_key, None)
    else:
        os.environ[_key] = _old_value


class ContextSimulationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        demo_app.app.config.update(TESTING=True)

    def setUp(self):
        self.client = demo_app.app.test_client()
        isolated_database = os.path.join(
            _test_directory.name, self.id().rsplit(".", 1)[-1] + ".sqlite3"
        )
        demo_app.session_lock.store = demo_app.SQLiteSessionStore(isolated_database)

    @staticmethod
    def csrf_token(response):
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        if not match:
            raise AssertionError("CSRF token not found in form response")
        return match.group(1).decode("ascii")

    def sign_in(self):
        page = self.client.get("/")
        pwd_resp = self.client.post(
            "/",
            data={
                "csrf_token": self.csrf_token(page),
                "username": "test-admin",
                "password": "test-password-only",
            },
            follow_redirects=True,
        )
        login_code = demo_app.totp_code(demo_app.TOTP_SECRET)
        resp = self.client.post(
            "/login/verify",
            data={
                "csrf_token": self.csrf_token(pwd_resp),
                "code": login_code,
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        return resp

    def test_simulation_api_overrides_context_and_triggers_stepup(self):
        dashboard = self.sign_in()
        token = self.csrf_token(dashboard)

        # Simulate user-agent change
        sim_resp = self.client.post(
            "/api/simulate/context",
            data={"csrf_token": token, "action": "user_agent"},
        )
        self.assertEqual(sim_resp.status_code, 200)
        json_data = sim_resp.get_json()
        self.assertEqual(json_data["status"], "ok")

        # Now accessing dashboard should trigger step-up because User-Agent shifted
        check_resp = self.client.get("/dashboard")
        self.assertEqual(check_resp.status_code, 200)
        self.assertIn(b"Browser User-Agent changed", check_resp.data)
        self.assertIn(b"STEP-UP REQUIRED", check_resp.data)

    def test_simulation_reset_reverts_to_baseline(self):
        dashboard = self.sign_in()
        token = self.csrf_token(dashboard)

        # Simulate shift
        self.client.post(
            "/api/simulate/context",
            data={"csrf_token": token, "action": "user_agent"},
        )
        # Reset simulation
        reset_resp = self.client.post(
            "/api/simulate/reset",
            data={"csrf_token": token},
        )
        self.assertEqual(reset_resp.status_code, 200)

        # Accessing dashboard should now be normal Allow
        check_resp = self.client.get("/dashboard")
        self.assertEqual(check_resp.status_code, 200)
        self.assertIn(b"Allow decision", check_resp.data)

    def test_session_state_and_ml_status_apis(self):
        dashboard = self.sign_in()

        state_resp = self.client.get("/api/session/state")
        self.assertEqual(state_resp.status_code, 200)
        state = state_resp.get_json()
        self.assertTrue(state["authenticated"])
        self.assertEqual(state["decision"], "ALLOW")
        self.assertIn("signal_details", state)

        ml_resp = self.client.get("/api/ml/status")
        self.assertEqual(ml_resp.status_code, 200)
        ml_status = ml_resp.get_json()
        self.assertIn("model_status", ml_status)
        self.assertIn("data_requirements", ml_status)


if __name__ == "__main__":
    unittest.main()
