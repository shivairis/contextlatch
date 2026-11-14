"""Evidence-Aware Session Defense Policy Engine.

Combines signal provenance, freshness, and action sensitivity to make
deterministic, explainable server-side enforcement decisions:
ALLOW, STEP_UP, RESTRICT, or REVOKE.
"""

from __future__ import annotations

import logging
import math
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

from .evidence import (
    EvidenceItem,
    ProvenanceCategory,
    SignalContext,
    ValidationStatus,
)
from .sensitivity import ActionSensitivity, parse_sensitivity

logger = logging.getLogger("sessionlock.policy")


class Decision(str, Enum):
    """The four core server-side enforcement decisions."""

    ALLOW = "ALLOW"
    """Context and evidence satisfy policy requirements for the target sensitivity."""

    STEP_UP = "STEP_UP"
    """Independent verification (e.g. TOTP / MFA) is required before proceeding."""

    RESTRICT = "RESTRICT"
    """Action is denied under current evidence, but session remains alive."""

    REVOKE = "REVOKE"
    """High-assurance evidence indicates severe compromise or replay; session terminated."""


class RiskTier(str, Enum):
    """Evaluated risk classification."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ReasonCode(str, Enum):
    """Auditable machine-readable explanation codes."""

    MATCH_STRONG_EVIDENCE = "MATCH_STRONG_EVIDENCE"
    CLIENT_ASSERTED_DEVIATION = "CLIENT_ASSERTED_DEVIATION"
    SERVER_OBSERVED_DEVIATION = "SERVER_OBSERVED_DEVIATION"
    UNTRUSTED_PROXY_HEADER_IGNORED = "UNTRUSTED_PROXY_HEADER_IGNORED"
    EXTERNAL_LOOKUP_DEGRADED = "EXTERNAL_LOOKUP_DEGRADED"
    STALE_EVIDENCE = "STALE_EVIDENCE"
    MISSING_BASELINE = "MISSING_BASELINE"
    SENSITIVE_ACTION_STEP_UP_REQUIRED = "SENSITIVE_ACTION_STEP_UP_REQUIRED"
    CRITICAL_ACTION_RESTRICTED = "CRITICAL_ACTION_RESTRICTED"
    MULTI_SIGNAL_COMPROMISE_REVOKED = "MULTI_SIGNAL_COMPROMISE_REVOKED"
    POLICY_STEP_UP_TRIGGER = "POLICY_STEP_UP_TRIGGER"
    VERIFIED_VARIATION_STEP_UP = "VERIFIED_VARIATION_STEP_UP"
    FAIL_SAFE_RESTRICTION = "FAIL_SAFE_RESTRICTION"


@dataclass
class PolicyConfig:
    """Configuration for evidence-aware decision evaluation."""

    version: str = "2.0.0-evidence-aware"
    # Base signal weights for drift calculation
    weights: Dict[str, float] = field(
        default_factory=lambda: {"ip": 0.60, "user_agent": 0.40}
    )
    # Thresholds for context drift
    allow_below: float = 0.30
    step_up_below: float = 0.70
    # Step up unconditionally if these signals change
    step_up_on_change: Set[str] = field(default_factory=set)
    # Max acceptable age for external intelligence (e.g. 12 hours)
    max_external_freshness_seconds: float = 43200.0
    # Window within which a recent step-up remains valid for sensitive actions
    recent_step_up_ttl_seconds: float = 300.0
    # Signal display labels
    signal_labels: Dict[str, str] = field(
        default_factory=lambda: {
            "ip": "Network address",
            "user_agent": "Browser User-Agent",
            "country": "IP Geolocation Country",
            "asn": "Autonomous System Number",
            "tls_channel": "TLS Channel Protocol/Cipher",
            "tls_fingerprint": "TLS Client Fingerprint",
        }
    )

    def __post_init__(self):
        if not (0 <= self.allow_below < self.step_up_below <= 1.0):
            raise ValueError(
                f"Invalid thresholds: 0 <= {self.allow_below} < {self.step_up_below} <= 1.0 required."
            )
        weight_sum = sum(self.weights.values())
        if weight_sum <= 0 or not math.isfinite(weight_sum):
            raise ValueError("Total signal weights must be positive finite numbers.")
        self.weights = {k: v / weight_sum for k, v in self.weights.items()}


@dataclass
class DecisionResult:
    """The complete explainable decision output."""

    decision: Decision
    risk: RiskTier
    drift_score: float
    observed_drift: float
    action_sensitivity: ActionSensitivity
    policy_version: str
    reason_codes: List[ReasonCode]
    reason: str
    changes: List[str]
    signal_details: List[Dict[str, Any]]
    evidence_items: Dict[str, Dict[str, Any]]
    audit_record: Dict[str, Any]
    familiar_signals: List[str] = field(default_factory=list)
    ml_anomaly_score: Optional[float] = None
    ml_status: str = "disabled"
    ml_explanation: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision": self.decision.value,
            "risk": self.risk.value,
            "score": round(self.drift_score, 4),
            "observed_score": round(self.observed_drift, 4),
            "action_sensitivity": self.action_sensitivity.value,
            "policy_version": self.policy_version,
            "reason_codes": [code.value for code in self.reason_codes],
            "reason": self.reason,
            "changes": list(self.changes),
            "signal_details": list(self.signal_details),
            "signal_count": len(self.signal_details),
            "signal_matches": sum(
                1 for s in self.signal_details if not s.get("changed")
            ),
            "evidence_items": dict(self.evidence_items),
            "familiar_signals": list(self.familiar_signals),
            "audit_record": dict(self.audit_record),
            "ml_anomaly_score": self.ml_anomaly_score,
            "ml_status": self.ml_status,
            "ml_explanation": self.ml_explanation,
        }


class EvidenceAwarePolicyEngine:
    """Core evaluation engine assessing evidence provenance, freshness, and sensitivity."""

    def __init__(self, config: Optional[PolicyConfig] = None):
        self.config = config or PolicyConfig()

    def evaluate(
        self,
        baseline: Optional[SignalContext],
        current: SignalContext,
        sensitivity: ActionSensitivity = ActionSensitivity.MEDIUM,
        last_step_up_timestamp: Optional[float] = None,
        familiar_signals: Optional[Set[str]] = None,
        now: Optional[float] = None,
    ) -> DecisionResult:
        """Evaluate current request evidence against baseline under requested sensitivity.

        Guarantees safe failure: any unhandled issue fails closed to RESTRICT or STEP_UP.
        """
        now = time.time() if now is None else now
        familiar_signals = familiar_signals or set()

        try:
            return self._evaluate_internal(
                baseline=baseline,
                current=current,
                sensitivity=sensitivity,
                last_step_up_timestamp=last_step_up_timestamp,
                familiar_signals=familiar_signals,
                now=now,
            )
        except Exception as error:
            logger.error("Error during evidence policy evaluation: %s", error, exc_info=True)
            # Safe failure: never silently ALLOW a protected request when evaluation errors
            fallback_decision = (
                Decision.RESTRICT
                if sensitivity >= ActionSensitivity.HIGH
                else Decision.STEP_UP
            )
            return DecisionResult(
                decision=fallback_decision,
                risk=RiskTier.HIGH,
                drift_score=1.0,
                observed_drift=1.0,
                action_sensitivity=sensitivity,
                policy_version=self.config.version,
                reason_codes=[ReasonCode.FAIL_SAFE_RESTRICTION],
                reason=f"Safe-failure enforcement: policy evaluation error occurred ({type(error).__name__}).",
                changes=["Evaluation failure"],
                signal_details=[],
                evidence_items={},
                audit_record={
                    "policy_version": self.config.version,
                    "action_sensitivity": sensitivity.value,
                    "decision": fallback_decision.value,
                    "error": str(error),
                    "timestamp": now,
                },
            )

    def _evaluate_internal(
        self,
        baseline: Optional[SignalContext],
        current: SignalContext,
        sensitivity: ActionSensitivity,
        last_step_up_timestamp: Optional[float],
        familiar_signals: Set[str],
        now: float,
    ) -> DecisionResult:
        reason_codes: List[ReasonCode] = []
        changes: List[str] = []
        signal_details: List[Dict[str, Any]] = []

        all_signals = list(
            dict.fromkeys(
                list(self.config.weights.keys())
                + sorted(self.config.step_up_on_change)
                + list(current.items.keys())
            )
        )

        # 1. Missing baseline check
        if baseline is None or not baseline.items:
            if sensitivity == ActionSensitivity.PUBLIC:
                return DecisionResult(
                    decision=Decision.ALLOW,
                    risk=RiskTier.LOW,
                    drift_score=0.0,
                    observed_drift=0.0,
                    action_sensitivity=sensitivity,
                    policy_version=self.config.version,
                    reason_codes=[ReasonCode.MATCH_STRONG_EVIDENCE],
                    reason="Public route; access permitted without session baseline.",
                    changes=[],
                    signal_details=[],
                    evidence_items={
                        sig: current.get(sig).to_dict()
                        for sig in current.items
                        if current.get(sig)
                    },
                    audit_record={
                        "policy_version": self.config.version,
                        "action_sensitivity": sensitivity.value,
                        "decision": Decision.ALLOW.value,
                        "risk_tier": RiskTier.LOW.value,
                        "reason_codes": [ReasonCode.MATCH_STRONG_EVIDENCE.value],
                        "timestamp": now,
                    },
                )

            reason_codes.append(ReasonCode.MISSING_BASELINE)
            for sig in all_signals:
                cur_item = current.get(sig)
                signal_details.append({
                    "key": sig,
                    "label": self.config.signal_labels.get(sig, sig.replace("_", " ").title()),
                    "baseline": "Unavailable",
                    "current": cur_item.value if cur_item else "Unavailable",
                    "category": cur_item.category.value if cur_item else ProvenanceCategory.UNAVAILABLE.value,
                    "weight": self.config.weights.get(sig, 0.0),
                    "changed": True,
                    "contribution": self.config.weights.get(sig, 0.0),
                    "requires_step_up": sig in self.config.step_up_on_change,
                })
            audit = {
                "policy_version": self.config.version,
                "action_sensitivity": sensitivity.value,
                "decision": Decision.REVOKE.value,
                "risk_tier": RiskTier.HIGH.value,
                "reason_codes": [ReasonCode.MISSING_BASELINE.value],
                "timestamp": now,
            }
            return DecisionResult(
                decision=Decision.REVOKE,
                risk=RiskTier.HIGH,
                drift_score=1.0,
                observed_drift=1.0,
                action_sensitivity=sensitivity,
                policy_version=self.config.version,
                reason_codes=reason_codes,
                reason="No baseline is available for this session.",
                changes=["Baseline unavailable"],
                signal_details=signal_details,
                evidence_items={
                    sig: current.get(sig).to_dict()
                    for sig in current.items
                    if current.get(sig)
                },
                audit_record=audit,
            )

        # 2. Compare signals taking provenance into account
        server_observed_changed = False
        client_asserted_changed = False
        stale_evidence_found = False
        untrusted_proxy_header_detected = False

        total_weight = sum(self.config.weights.values())
        weighted_drift = 0.0
        observed_drift = 0.0
        policy_triggers = []
        familiar_changes = []

        for sig in all_signals:
            weight = self.config.weights.get(sig, 0.0)
            base_item = baseline.get(sig)
            cur_item = current.get(sig)

            base_val = base_item.value if base_item else None
            cur_val = cur_item.value if cur_item else None
            cur_cat = cur_item.category if cur_item else ProvenanceCategory.UNAVAILABLE

            # Check if untrusted proxy header was detected/ignored
            if cur_item and "Forwarded header ignored" in " ".join(cur_item.limitations):
                untrusted_proxy_header_detected = True

            # Staleness check
            is_stale = False
            if cur_item and cur_item.category == ProvenanceCategory.EXTERNALLY_INFERRED:
                if cur_item.is_stale(self.config.max_external_freshness_seconds):
                    is_stale = True
                    stale_evidence_found = True

            # Missing signal check: if baseline had a signal but current is missing
            if base_val is not None and cur_val is None:
                changed = True
                drift_contrib = weight
            elif base_val is None and cur_val is not None:
                changed = True
                drift_contrib = weight
            else:
                changed = (base_val != cur_val)
                drift_contrib = weight if changed else 0.0

            observed_drift += drift_contrib

            # Familiarity dampening: repeated TOTP-verified variation reduces score
            # but still requires verification on sensitive actions
            is_familiar = changed and (sig in familiar_signals)
            effective_contrib = 0.0 if is_familiar else drift_contrib
            weighted_drift += effective_contrib

            if is_familiar:
                familiar_changes.append(sig)

            # Classify change provenance
            if changed:
                label = self.config.signal_labels.get(sig, sig.replace("_", " ").title())
                changes.append(f"{label} changed")
                if cur_cat in (ProvenanceCategory.SERVER_OBSERVED, ProvenanceCategory.TRUSTED_PROXY_DERIVED):
                    server_observed_changed = True
                elif cur_cat == ProvenanceCategory.CLIENT_ASSERTED:
                    client_asserted_changed = True

                if sig in self.config.step_up_on_change:
                    policy_triggers.append(sig)

            signal_details.append({
                "key": sig,
                "label": self.config.signal_labels.get(sig, sig.replace("_", " ").title()),
                "baseline": base_val,
                "current": cur_val,
                "category": cur_cat.value,
                "validation_status": cur_item.validation_status.value if cur_item else "unvalidated",
                "weight": weight,
                "changed": changed,
                "contribution": drift_contrib,
                "effective_contribution": effective_contrib,
                "familiar": is_familiar,
                "requires_step_up": sig in self.config.step_up_on_change,
                "stale": is_stale,
                "limitations": cur_item.limitations if cur_item else [],
            })

        # Bound drift score
        final_score = min(max(weighted_drift, 0.0), 1.0)
        observed_drift = min(max(observed_drift, 0.0), 1.0)

        # 3. Determine Reason Codes
        if untrusted_proxy_header_detected:
            reason_codes.append(ReasonCode.UNTRUSTED_PROXY_HEADER_IGNORED)

        if stale_evidence_found:
            reason_codes.append(ReasonCode.STALE_EVIDENCE)

        if not changes:
            reason_codes.append(ReasonCode.MATCH_STRONG_EVIDENCE)
        else:
            if server_observed_changed:
                reason_codes.append(ReasonCode.SERVER_OBSERVED_DEVIATION)
            if client_asserted_changed:
                reason_codes.append(ReasonCode.CLIENT_ASSERTED_DEVIATION)
            if any(
                s.get("category") == ProvenanceCategory.EXTERNALLY_INFERRED.value and s.get("changed")
                for s in signal_details
            ):
                reason_codes.append(ReasonCode.EXTERNAL_LOOKUP_DEGRADED)

        if policy_triggers:
            reason_codes.append(ReasonCode.POLICY_STEP_UP_TRIGGER)

        if familiar_changes:
            reason_codes.append(ReasonCode.VERIFIED_VARIATION_STEP_UP)

        # 4. Evidence-Aware Multi-Tier Decision Logic
        # Initial risk tier based on drift score
        if final_score < self.config.allow_below:
            risk = RiskTier.LOW
        elif final_score < self.config.step_up_below:
            risk = RiskTier.MEDIUM
        else:
            risk = RiskTier.HIGH

        if server_observed_changed and risk == RiskTier.LOW:
            risk = RiskTier.MEDIUM

        # Public routes are always allowed
        if sensitivity == ActionSensitivity.PUBLIC:
            decision = Decision.ALLOW
            reason = "Public route; access permitted without session policy gating."

        # Baseline drift classification
        elif not changes:
            # Context matches baseline
            if sensitivity == ActionSensitivity.CRITICAL:
                # Critical routes always require fresh step-up verification within window
                has_fresh_mfa = (
                    last_step_up_timestamp is not None
                    and (now - last_step_up_timestamp) < self.config.recent_step_up_ttl_seconds
                )
                if not has_fresh_mfa:
                    decision = Decision.STEP_UP
                    risk = RiskTier.MEDIUM
                    reason_codes.append(ReasonCode.SENSITIVE_ACTION_STEP_UP_REQUIRED)
                    reason = "Critical operation requires fresh MFA verification within 5 minutes."
                else:
                    decision = Decision.ALLOW
                    reason = "Context matches verified baseline with fresh step-up verification."
            elif sensitivity == ActionSensitivity.HIGH:
                has_fresh_mfa = (
                    last_step_up_timestamp is not None
                    and (now - last_step_up_timestamp) < self.config.recent_step_up_ttl_seconds
                )
                if not has_fresh_mfa:
                    decision = Decision.STEP_UP
                    risk = RiskTier.MEDIUM
                    reason_codes.append(ReasonCode.SENSITIVE_ACTION_STEP_UP_REQUIRED)
                    reason = "Sensitive action requires fresh authenticator verification."
                else:
                    decision = Decision.ALLOW
                    reason = "Context matches captured baseline with valid step-up window."
            else:
                decision = Decision.ALLOW
                reason = "Current request context matches its captured baseline. No adaptive challenge is triggered for normal requests."

        else:
            # Context HAS changed. Apply evidence-aware rules:

            # RULE A: Weak client-asserted signal changed alone (e.g. User-Agent)
            # A client-asserted signal must NEVER revoke a session on its own!
            if client_asserted_changed and not server_observed_changed:
                if sensitivity == ActionSensitivity.LOW:
                    decision = Decision.ALLOW
                    reason = (
                        "Client-asserted header changed, but server-observed network evidence matches. "
                        "Access permitted for low-sensitivity route without unnecessary verification."
                    )
                elif sensitivity in (ActionSensitivity.MEDIUM, ActionSensitivity.HIGH):
                    decision = Decision.STEP_UP
                    reason = "Browser client-asserted header changed; verification required for this action."
                else:  # CRITICAL
                    decision = Decision.RESTRICT
                    risk = RiskTier.HIGH
                    reason_codes.append(ReasonCode.CRITICAL_ACTION_RESTRICTED)
                    reason = "Critical operation restricted due to client-asserted header discrepancy."

            # RULE B: Server-observed evidence changed (e.g. peer IP relocation)
            elif server_observed_changed and not client_asserted_changed:
                if final_score >= self.config.step_up_below:
                    if sensitivity >= ActionSensitivity.HIGH:
                        decision = Decision.REVOKE
                        risk = RiskTier.HIGH
                        reason = "High server-observed network drift on sensitive route; session revoked."
                    else:
                        decision = Decision.STEP_UP
                        risk = RiskTier.MEDIUM
                        reason = "Server-observed network address changed; verification required."
                else:
                    decision = Decision.STEP_UP
                    risk = RiskTier.MEDIUM
                    reason = "Server-observed network address changed; verification required."

            # RULE C: Multi-signal compromise (both server-observed IP AND client-asserted UA changed)
            elif server_observed_changed and client_asserted_changed:
                if final_score >= self.config.step_up_below:
                    decision = Decision.REVOKE
                    risk = RiskTier.HIGH
                    reason_codes.append(ReasonCode.MULTI_SIGNAL_COMPROMISE_REVOKED)
                    reason = f"Configured drift reached the revoke threshold: {', '.join(changes)}."
                else:
                    decision = Decision.STEP_UP
                    risk = RiskTier.MEDIUM
                    reason = f"Multiple context signals changed ({', '.join(changes)}); verification required."

            # RULE D: Fallback for other changed combinations
            else:
                if final_score < self.config.allow_below:
                    decision = Decision.ALLOW
                    reason = "Minor context drift below threshold; access allowed."
                elif final_score < self.config.step_up_below:
                    decision = Decision.STEP_UP
                    reason = "Context drift exceeds allow threshold; verification required."
                else:
                    decision = Decision.REVOKE
                    reason = f"Severe context drift: {', '.join(changes)}."

            # Policy triggers and verified variations override ALLOW
            if (policy_triggers or familiar_changes) and decision == Decision.ALLOW:
                decision = Decision.STEP_UP

            # Reason priority formatting
            if decision == Decision.REVOKE:
                reason = "Configured drift reached the revoke threshold: " + ", ".join(changes) + "."
            elif policy_triggers:
                policy_labels = [
                    self.config.signal_labels.get(sig, sig.replace("_", " ").title())
                    for sig in policy_triggers
                ]
                reason = f"Changed {', '.join(policy_labels)}; recent authenticator verification is required."
            elif familiar_changes:
                reason = (
                    "Previously verified context variation was recognized for this account; "
                    "fresh authenticator verification is still required."
                )

        # Final audit compilation
        audit_record = {
            "policy_version": self.config.version,
            "action_sensitivity": sensitivity.value,
            "decision": decision.value,
            "risk_tier": risk.value,
            "drift_score": round(final_score, 4),
            "observed_drift": round(observed_drift, 4),
            "reason_codes": [code.value for code in reason_codes],
            "reason": reason,
            "changes": changes,
            "timestamp": now,
        }

        return DecisionResult(
            decision=decision,
            risk=risk,
            drift_score=final_score,
            observed_drift=observed_drift,
            action_sensitivity=sensitivity,
            policy_version=self.config.version,
            reason_codes=reason_codes,
            reason=reason,
            changes=changes,
            signal_details=signal_details,
            evidence_items={
                sig: current.get(sig).to_dict()
                for sig in current.items
                if current.get(sig)
            },
            audit_record=audit_record,
            familiar_signals=familiar_changes,
        )
