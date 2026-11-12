import unittest

from attack_lab.app import run_scenario


class AttackLabTests(unittest.IsolatedAsyncioTestCase):
    async def test_local_controlled_scenarios_enforce_real_middleware(self):
        expected = {
            "normal": ("ALLOW", 200, True),
            "user_agent": ("STEP_UP", 428, False),
            "missing": ("RESTRICT", 403, False),
            "stale": ("RESTRICT", 403, False),
            "lookup_unavailable": ("RESTRICT", 403, False),
            "lookup_stale": ("RESTRICT", 403, False),
            "forwarded_spoof": ("ALLOW", 200, True),
            "trusted_proxy": ("STEP_UP", 428, False),
            "revoke": ("REVOKE", 401, False),
        }
        for name, expected_result in expected.items():
            with self.subTest(scenario=name):
                result = await run_scenario(name)
                self.assertTrue(result["controlled_test_data"])
                self.assertEqual(
                    (result["decision"], result["http_status"], result["route_ran"]),
                    expected_result,
                )
        spoof = await run_scenario("forwarded_spoof")
        self.assertEqual(spoof["forwarded_header"], "ignored by default")
        unavailable = await run_scenario("lookup_unavailable")
        self.assertTrue(any(item["source"] == "unavailable" for item in unavailable["evidence"]))
        stale_lookup = await run_scenario("lookup_stale")
        self.assertTrue(any(item["source"] == "externally_inferred" and item["freshness"] == "stale" for item in stale_lookup["evidence"]))

    async def test_stepup_success_refreshes_baseline_and_retries(self):
        result = await run_scenario("stepup_success")
        self.assertEqual(result["first_http_status"], 428)
        self.assertEqual(result["http_status"], 200)
        self.assertEqual(result["decision"], "ALLOW")
        self.assertTrue(result["route_ran"])

    async def test_stepup_failure_keeps_protected_route_blocked(self):
        result = await run_scenario("stepup_failure")
        self.assertEqual(result["first_http_status"], 428)
        self.assertEqual(result["http_status"], 428)
        self.assertEqual(result["decision"], "STEP_UP")
        self.assertFalse(result["route_ran"])


if __name__ == "__main__":
    unittest.main()
