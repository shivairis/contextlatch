"""Tests for Evidence-Aware Session Defense core engine, provenance, and policy."""

import time
import unittest
from types import SimpleNamespace

from sessionlock.core.collector import EvidenceCollector
from sessionlock.core.evidence import (
    EvidenceItem,
    ProvenanceCategory,
    SignalContext,
    ValidationStatus,
)
from sessionlock.core.policy import (
    Decision,
    DecisionResult,
    EvidenceAwarePolicyEngine,
    PolicyConfig,
    ReasonCode,
    RiskTier,
)
from sessionlock.core.sensitivity import ActionSensitivity


class EvidenceEngineTests(unittest.TestCase):
    def setUp(self):
        self.config = PolicyConfig(
            weights={"ip": 0.60, "user_agent": 0.40},
            allow_below=0.30,
            step_up_below=0.70,
            recent_step_up_ttl_seconds=300.0,
            max_external_freshness_seconds=3600.0,
        )
        self.engine = EvidenceAwarePolicyEngine(self.config)

    def _make_context(self, ip="192.0.2.1", ua="Mozilla/5.0 TestBrowser", country="US", now=None):
        now = time.time() if now is None else now
        ctx = SignalContext(captured_at=now)
        ctx.add(
            EvidenceItem(
                signal="ip",
                value=ip,
                category=ProvenanceCategory.SERVER_OBSERVED,
                observed_at=now,
                validation_status=ValidationStatus.VALIDATED,
                validation_method="direct_socket",
            )
        )
        ctx.add(
            EvidenceItem(
                signal="user_agent",
                value=ua,
                category=ProvenanceCategory.CLIENT_ASSERTED,
                observed_at=now,
                validation_status=ValidationStatus.UNVALIDATED,
                validation_method="client_header",
                limitations=["Easily spoofed by client"],
            )
        )
        ctx.add(
            EvidenceItem(
                signal="country",
                value=country,
                category=ProvenanceCategory.EXTERNALLY_INFERRED,
                observed_at=now,
                validation_status=ValidationStatus.VALIDATED,
                validation_method="geoip_resolver",
                limitations=["Network-level estimate, not physical GPS"],
            )
        )
        return ctx

    def test_normal_request_with_strong_evidence_allows_access(self):
        baseline = self._make_context()
        current = self._make_context()
        result = self.engine.evaluate(baseline, current, sensitivity=ActionSensitivity.MEDIUM)

        self.assertEqual(result.decision, Decision.ALLOW)
        self.assertEqual(result.risk, RiskTier.LOW)
        self.assertEqual(result.drift_score, 0.0)
        self.assertIn(ReasonCode.MATCH_STRONG_EVIDENCE, result.reason_codes)

    def test_client_asserted_ua_change_never_revokes_session_alone(self):
        baseline = self._make_context(ua="Mozilla/5.0 BrowserA")
        current = self._make_context(ua="Mozilla/5.0 BrowserB")

        # On LOW sensitivity: tolerates client header variance without unnecessary verification
        low_res = self.engine.evaluate(baseline, current, sensitivity=ActionSensitivity.LOW)
        self.assertEqual(low_res.decision, Decision.ALLOW)
        self.assertIn(ReasonCode.CLIENT_ASSERTED_DEVIATION, low_res.reason_codes)

        # On MEDIUM sensitivity: requests step-up verification
        med_res = self.engine.evaluate(baseline, current, sensitivity=ActionSensitivity.MEDIUM)
        self.assertEqual(med_res.decision, Decision.STEP_UP)
        self.assertIn(ReasonCode.CLIENT_ASSERTED_DEVIATION, med_res.reason_codes)

        # On CRITICAL sensitivity: restricts destructive operation without revoking session
        crit_res = self.engine.evaluate(baseline, current, sensitivity=ActionSensitivity.CRITICAL)
        self.assertEqual(crit_res.decision, Decision.RESTRICT)
        self.assertIn(ReasonCode.CRITICAL_ACTION_RESTRICTED, crit_res.reason_codes)
        # Session is RESTRICTED, NOT REVOKED
        self.assertNotEqual(crit_res.decision, Decision.REVOKE)

    def test_multi_signal_server_and_client_drift_triggers_revocation(self):
        baseline = self._make_context(ip="192.0.2.1", ua="Mozilla/5.0 BrowserA")
        # Classic cross-network cookie replay: both server-observed IP and client UA change
        current = self._make_context(ip="198.51.100.50", ua="Mozilla/5.0 Hijacker")

        result = self.engine.evaluate(baseline, current, sensitivity=ActionSensitivity.MEDIUM)
        self.assertEqual(result.decision, Decision.REVOKE)
        self.assertEqual(result.risk, RiskTier.HIGH)
        self.assertIn(ReasonCode.MULTI_SIGNAL_COMPROMISE_REVOKED, result.reason_codes)

    def test_untrusted_proxy_header_is_ignored_and_socket_ip_used(self):
        collector = EvidenceCollector(trusted_proxy_hops=0)
        # Attacker injects spoofed X-Forwarded-For header
        context = collector.collect(
            remote_addr="192.0.2.1",
            headers={"X-Forwarded-For": "10.0.0.1, 203.0.113.199"},
        )
        ip_item = context.get("ip")
        self.assertEqual(ip_item.value, "192.0.2.1")
        self.assertEqual(ip_item.category, ProvenanceCategory.SERVER_OBSERVED)
        self.assertIn("Forwarded header ignored", " ".join(ip_item.limitations))

    def test_trusted_proxy_chain_extracts_and_validates_client_ip(self):
        collector = EvidenceCollector(trusted_proxy_hops=1)
        context = collector.collect(
            remote_addr="10.0.0.1",
            headers={"X-Forwarded-For": "203.0.113.44"},
        )
        ip_item = context.get("ip")
        self.assertEqual(ip_item.value, "203.0.113.44")
        self.assertEqual(ip_item.category, ProvenanceCategory.TRUSTED_PROXY_DERIVED)
        self.assertEqual(ip_item.validation_status, ValidationStatus.VALIDATED)

    def test_stale_external_evidence_is_flagged(self):
        now = time.time()
        ctx = SignalContext(captured_at=now)
        ctx.add(
            EvidenceItem(
                signal="country",
                value="US",
                category=ProvenanceCategory.EXTERNALLY_INFERRED,
                observed_at=now - 5000.0,
                freshness_seconds=5000.0,  # Exceeds max_external_freshness (3600)
            )
        )
        baseline = SignalContext(captured_at=now)
        baseline.add(
            EvidenceItem(
                signal="country",
                value="US",
                category=ProvenanceCategory.EXTERNALLY_INFERRED,
                observed_at=now,
                freshness_seconds=0.0,
            )
        )
        result = self.engine.evaluate(baseline, ctx, sensitivity=ActionSensitivity.MEDIUM)
        self.assertIn(ReasonCode.STALE_EVIDENCE, result.reason_codes)

    def test_critical_route_requires_fresh_step_up_even_if_context_matches(self):
        baseline = self._make_context()
        current = self._make_context()
        now = time.time()

        # Without fresh MFA step-up:
        res1 = self.engine.evaluate(
            baseline, current, sensitivity=ActionSensitivity.CRITICAL, last_step_up_timestamp=None, now=now
        )
        self.assertEqual(res1.decision, Decision.STEP_UP)
        self.assertIn(ReasonCode.SENSITIVE_ACTION_STEP_UP_REQUIRED, res1.reason_codes)

        # With fresh MFA step-up (e.g. 60s ago):
        res2 = self.engine.evaluate(
            baseline, current, sensitivity=ActionSensitivity.CRITICAL, last_step_up_timestamp=now - 60.0, now=now
        )
        self.assertEqual(res2.decision, Decision.ALLOW)

        # With expired MFA step-up (e.g. 400s ago > 300s TTL):
        res3 = self.engine.evaluate(
            baseline, current, sensitivity=ActionSensitivity.CRITICAL, last_step_up_timestamp=now - 400.0, now=now
        )
        self.assertEqual(res3.decision, Decision.STEP_UP)

    def test_safe_failure_behavior_when_evaluator_encounters_exception(self):
        # Pass corrupt object to trigger exception inside internal evaluation
        class CorruptContext:
            items = None

        result = self.engine.evaluate(None, CorruptContext(), sensitivity=ActionSensitivity.HIGH)
        # Must fail safe/closed: RESTRICT or STEP_UP, NEVER silent ALLOW!
        self.assertIn(result.decision, (Decision.RESTRICT, Decision.STEP_UP, Decision.REVOKE))
        self.assertNotEqual(result.decision, Decision.ALLOW)
        self.assertIn(ReasonCode.FAIL_SAFE_RESTRICTION, result.reason_codes)


if __name__ == "__main__":
    unittest.main()
