"""Flask adapter for Evidence-Aware Session Defense.

Provides first-class Flask integration via route decorators, application factory
pattern (`init_app`), and host callbacks for step-up verification and revocation.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import math
import secrets
import time
from collections.abc import Iterable, Mapping
from datetime import datetime
from functools import wraps
from typing import Any, Callable, Dict, List, Optional, Set, Union

from flask import abort, g, request, session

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
from sessionlock.core.sensitivity import ActionSensitivity, parse_sensitivity
from sessionlock.ml.features import FeatureExtractor
from sessionlock.storage import InMemorySessionStore, SQLiteSessionStore
from .base import BaseSessionLockAdapter

logger = logging.getLogger("sessionlock.flask")


class FlaskSessionLock(BaseSessionLockAdapter):
    """First-class Flask adapter for Evidence-Aware Session Defense."""

    def __init__(
        self,
        app=None,
        store=None,
        weights=None,
        thresholds=None,
        context_provider=None,
        signal_labels=None,
        step_up_on_change=None,
        anomaly_detector=None,
        trusted_proxy_hops: int = 0,
        trusted_proto_hops: int = 0,
        network_resolver: Optional[Any] = None,
        policy_config: Optional[PolicyConfig] = None,
        session_resolver: Optional[Callable[[Any], Optional[Dict[str, Any]]]] = None,
        session_invalidator: Optional[Callable[[Any], None]] = None,
        on_step_up: Optional[Callable[[Any, DecisionResult], Any]] = None,
        on_restrict: Optional[Callable[[Any, DecisionResult], Any]] = None,
        on_revoke: Optional[Callable[[Any, DecisionResult], Any]] = None,
    ):
        configured_weights = (
            {"ip": 0.60, "user_agent": 0.40} if weights is None else dict(weights)
        )
        configured_thresholds = (
            {"allow_below": 0.30, "step_up_below": 0.70}
            if thresholds is None
            else dict(thresholds)
        )
        if step_up_on_change is None:
            step_up_signals = ()
        elif isinstance(step_up_on_change, (str, bytes)) or not isinstance(
            step_up_on_change, Iterable
        ):
            raise ValueError("step_up_on_change must be an iterable of signal names.")
        else:
            step_up_signals = tuple(step_up_on_change)

        labels = signal_labels or {
            "ip": "Network address",
            "user_agent": "Browser User-Agent",
            "country": "IP Geolocation Country",
            "asn": "Autonomous System Number",
            "tls_channel": "TLS Channel Protocol/Cipher",
        }

        cfg = policy_config or PolicyConfig(
            weights=configured_weights,
            allow_below=configured_thresholds.get("allow_below", 0.30),
            step_up_below=configured_thresholds.get("step_up_below", 0.70),
            step_up_on_change=set(step_up_signals),
            signal_labels=labels,
        )

        collector = EvidenceCollector(
            trusted_proxy_hops=trusted_proxy_hops,
            trusted_proto_hops=trusted_proto_hops,
            network_resolver=network_resolver,
        )

        super().__init__(
            store=store,
            policy_config=cfg,
            collector=collector,
            session_resolver=session_resolver,
            session_invalidator=session_invalidator,
            on_step_up=on_step_up,
            on_restrict=on_restrict,
            on_revoke=on_revoke,
        )

        self.app = None
        self.weights = self.config.weights
        self.thresholds = {
            "allow_below": self.config.allow_below,
            "step_up_below": self.config.step_up_below,
        }
        self.step_up_on_change = frozenset(self.config.step_up_on_change)
        self.signal_labels = self.config.signal_labels
        self.context_provider = context_provider
        self.anomaly_detector = anomaly_detector
        self.feature_extractor = FeatureExtractor()

        if app is not None:
            self.init_app(app)

    def init_app(self, app):
        """Register the extension on a Flask application."""
        self.app = app
        self.secret_key = app.secret_key
        app.extensions["sessionlock"] = self
        return self

    @staticmethod
    def session_key(flask_session):
        """Use an opaque unique id per browser session, never an account identifier."""
        key = flask_session.get("sessionlock_id")
        if not key:
            key = secrets.token_urlsafe(24)
            flask_session["sessionlock_id"] = key
        return key

    def get_client_context(self, flask_request) -> Dict[str, Any]:
        """Collect current signals and return a simple mapping for backward compatibility."""
        sig_context = self.get_signal_context(flask_request)
        context = sig_context.to_values_dict()
        required_signals = set(self.weights) | set(self.step_up_on_change)
        missing_signals = required_signals - set(context)
        if missing_signals:
            names = ", ".join(sorted(missing_signals))
            raise ValueError("context_provider did not return configured signal(s): " + names)
        return context

    def get_signal_context(self, flask_request) -> SignalContext:
        """Collect full structured evidence SignalContext from the Flask request."""
        environ = getattr(flask_request, "environ", {})
        headers_obj = getattr(flask_request, "headers", None)
        headers = dict(headers_obj) if headers_obj is not None else {}
        remote_addr = getattr(flask_request, "remote_addr", None)

        return self.collector.collect(
            remote_addr=remote_addr,
            headers=headers,
            environ=environ,
            custom_provider=self.context_provider,
            raw_request=flask_request,
        )

    def create_baseline(self, flask_request, flask_session):
        """Capture the initial context after the host app authenticates."""
        if not flask_session.get("sessionlock_id"):
            flask_session["sessionlock_id"] = secrets.token_urlsafe(16)
        key = self.session_key(flask_session)
        sig_context = self.get_signal_context(flask_request)
        context_values = sig_context.to_values_dict()

        # Persist both backward-compatible context and structured evidence
        self.store.save_baseline(
            key,
            {
                "context": context_values,
                "evidence": sig_context.to_dict(),
                "created_at": time.time(),
            },
        )
        self.store.clear_events(key)
        self._event(key, "Baseline captured", "Initial browser and network context recorded.", "neutral")

        account = flask_session.get("username", "anonymous")
        account_key = self._account_profile_key(account)
        if hasattr(self.store, "upsert_active_session"):
            self.store.upsert_active_session(key, account_key, "ALLOW", "ACTIVE")

        return context_values

    def accept_context_after_step_up(self, flask_request, flask_session):
        """Refresh the baseline after the host app verifies the user."""
        key = self.session_key(flask_session)
        sig_context = self.get_signal_context(flask_request)
        context_values = sig_context.to_values_dict()
        previous = self.store.get_baseline(key)
        account = flask_session.get("username")

        if previous and account and hasattr(self.store, "record_verified_variations"):
            prev_context = previous.get("context", {})
            changed = [
                signal
                for signal in set(self.weights) | set(self.step_up_on_change)
                if prev_context.get(signal) != context_values.get(signal)
            ]
            if changed:
                account_key = self._account_profile_key(account)
                self.store.record_verified_variations(account_key, changed)

        flask_session["sessionlock_step_up_verified_at"] = time.time()
        self.store.save_baseline(
            key,
            {
                "context": context_values,
                "evidence": sig_context.to_dict(),
                "created_at": time.time(),
            },
        )
        self._event(
            key,
            "Step-up verified",
            "The host application verified the user and refreshed session context.",
            "allow",
        )
        account_key = self._account_profile_key(account or "anonymous")
        if hasattr(self.store, "upsert_active_session"):
            self.store.upsert_active_session(key, account_key, "ALLOW", "ACTIVE")

        return context_values

    def check_request(
        self,
        flask_request,
        flask_session,
        sensitivity: Union[str, ActionSensitivity] = ActionSensitivity.MEDIUM,
    ) -> Dict[str, Any]:
        """Compare the current request with the captured baseline under evidence policy."""
        sensitivity = parse_sensitivity(sensitivity)
        key = self.session_key(flask_session)
        baseline_record = self.store.get_baseline(key)
        current_context = self.get_signal_context(flask_request)

        # Reconstruct baseline SignalContext if present
        baseline_context = None
        if baseline_record:
            if "evidence" in baseline_record:
                baseline_context = SignalContext.from_dict(baseline_record["evidence"])
            elif "context" in baseline_record:
                # Reconstruct evidence items from legacy dict
                items = {}
                for k, v in baseline_record["context"].items():
                    items[k] = EvidenceItem(
                        signal=k,
                        value=v,
                        category=(
                            ProvenanceCategory.CLIENT_ASSERTED
                            if k == "user_agent"
                            else ProvenanceCategory.SERVER_OBSERVED
                        ),
                        observed_at=baseline_record.get("created_at", time.time()),
                        validation_status=ValidationStatus.VALIDATED,
                    )
                baseline_context = SignalContext(
                    items=items,
                    captured_at=baseline_record.get("created_at", time.time()),
                )

        account = flask_session.get("username")
        familiar_signals = set()
        account_key = self._account_profile_key(account or "anonymous")
        if account and hasattr(self.store, "get_familiar_signals"):
            familiar_signals = self.store.get_familiar_signals(account_key)

        step_up_verified_at = flask_session.get("sessionlock_step_up_verified_at")

        # Run Evidence-Aware Policy Evaluation
        eval_result: DecisionResult = self.engine.evaluate(
            baseline=baseline_context,
            current=current_context,
            sensitivity=sensitivity,
            last_step_up_timestamp=step_up_verified_at,
            familiar_signals=familiar_signals,
            now=time.time(),
        )

        # Shadow ML anomaly evaluation
        ml_score = None
        ml_status = "disabled"
        ml_explanation = {}
        if self.anomaly_detector is not None and baseline_context is not None:
            last_activity = flask_session.get("last_activity_at")
            feat_vector = self.feature_extractor.extract_vector(
                baseline_context.to_values_dict(),
                current_context.to_values_dict(),
                heuristic_score=eval_result.drift_score,
                last_activity_at=last_activity,
            )
            ml_score = self.anomaly_detector.score(feat_vector)
            ml_status = self.anomaly_detector.status
            ml_explanation = self.anomaly_detector.explain(feat_vector)
            eval_result.ml_anomaly_score = ml_score
            eval_result.ml_status = ml_status
            eval_result.ml_explanation = ml_explanation

        # Record research telemetry
        if hasattr(self.store, "record_telemetry"):
            current_vals = current_context.to_values_dict()
            ip_val = str(current_vals.get("ip", ""))
            ua_val = str(current_vals.get("user_agent", ""))
            ip_hash = hashlib.sha256(ip_val.encode("utf-8")).hexdigest()[:16]
            ua_hash = hashlib.sha256(ua_val.encode("utf-8")).hexdigest()[:16]
            base_vals = baseline_context.to_values_dict() if baseline_context else {}

            self.store.record_telemetry({
                "session_key": key,
                "account_key": account_key,
                "timestamp": time.time(),
                "ip_hash": ip_hash,
                "ua_hash": ua_hash,
                "country": current_vals.get("country"),
                "asn": current_vals.get("asn"),
                "tls_channel": current_vals.get("tls_channel"),
                "ip_changed": base_vals.get("ip") != current_vals.get("ip"),
                "ua_changed": base_vals.get("user_agent") != current_vals.get("user_agent"),
                "country_changed": base_vals.get("country") != current_vals.get("country"),
                "asn_changed": base_vals.get("asn") != current_vals.get("asn"),
                "tls_changed": base_vals.get("tls_channel") != current_vals.get("tls_channel"),
                "heuristic_score": eval_result.drift_score,
                "observed_score": eval_result.observed_drift,
                "decision": eval_result.decision.value,
                "risk": eval_result.risk.value,
                "is_step_up": eval_result.decision == Decision.STEP_UP,
                "is_verified_variation": bool(eval_result.familiar_signals),
                "ml_anomaly_score": ml_score,
            })

        # Record structured audit log
        if hasattr(self.store, "record_audit"):
            audit_record = dict(eval_result.audit_record)
            audit_record["evidence_summary"] = {
                sig: {
                    "val": item.value,
                    "cat": item.category.value,
                    "stat": item.validation_status.value,
                }
                for sig, item in current_context.items.items()
            }
            self.store.record_audit(key, audit_record)

        # Update active session index
        if hasattr(self.store, "upsert_active_session"):
            status_map = {
                Decision.ALLOW: "ACTIVE",
                Decision.STEP_UP: "STEP_UP_REQUIRED",
                Decision.RESTRICT: "RESTRICTED",
                Decision.REVOKE: "REVOKED",
            }
            self.store.upsert_active_session(
                key, account_key, eval_result.decision.value, status_map[eval_result.decision]
            )

        # Event stream entry
        tone_map = {
            Decision.ALLOW: "allow",
            Decision.STEP_UP: "step",
            Decision.RESTRICT: "revoke",
            Decision.REVOKE: "revoke",
        }
        self._event(
            key,
            "Request evaluated",
            "No context change detected." if not eval_result.changes else " · ".join(eval_result.changes),
            tone_map[eval_result.decision],
        )

        res_dict = eval_result.to_dict()
        res_dict["baseline"] = baseline_context.to_values_dict() if baseline_context else {}
        res_dict["current"] = current_context.to_values_dict()
        res_dict["thresholds"] = dict(self.thresholds)
        return res_dict

    def _account_profile_key(self, account: str) -> str:
        account_bytes = str(account).encode("utf-8")
        app_key = getattr(self.app, "secret_key", None) or self.secret_key
        if isinstance(app_key, str):
            app_key = app_key.encode("utf-8")
        if isinstance(app_key, bytes) and app_key:
            return hmac.new(app_key, account_bytes, hashlib.sha256).hexdigest()
        return hashlib.sha256(account_bytes).hexdigest()

    def calculate_drift(self, baseline: Dict[str, Any], current: Dict[str, Any]) -> float:
        """Calculate weighted drift score [0.0, 1.0] for backward compatibility."""
        score = sum(
            self.weights[signal]
            for signal in self.weights
            if baseline.get(signal) != current.get(signal)
        )
        return min(max(score, 0.0), 1.0)

    def get_risk_level(self, score: float) -> str:
        if score < self.thresholds["allow_below"]:
            return "LOW"
        if score < self.thresholds["step_up_below"]:
            return "MEDIUM"
        return "HIGH"

    def get_decision(self, score: float) -> str:
        if score < self.thresholds["allow_below"]:
            return "ALLOW"
        if score < self.thresholds["step_up_below"]:
            return "STEP_UP"
        return "REVOKE"

    def record_decision(self, flask_session, result):
        self._event(
            self.session_key(flask_session),
            "Session revoked",
            result.get("reason", "High context drift."),
            "revoke",
        )

    def clear_baseline(self, flask_session):
        self.store.delete_baseline(self.session_key(flask_session))

    def get_events(self, flask_session):
        return list(reversed(self.store.get_events(self.session_key(flask_session))))

    def record_event(self, flask_session, title, detail, tone="neutral"):
        self._event(self.session_key(flask_session), title, detail, tone)

    def _event(self, key, title, detail, tone):
        now = datetime.now().astimezone()
        self.store.add_event(
            key,
            {
                "title": title,
                "detail": detail,
                "tone": tone,
                "time": now.strftime("%H:%M:%S"),
                "timestamp": now.isoformat(timespec="seconds"),
            },
        )

    @staticmethod
    def has_recent_step_up(flask_session, max_age_seconds, now=None):
        verified_at = flask_session.get("sessionlock_step_up_verified_at")
        if not isinstance(verified_at, (int, float)) or isinstance(verified_at, bool):
            return False
        now = time.time() if now is None else now
        age = now - verified_at
        return 0 <= age < max_age_seconds

    def protect(
        self,
        view=None,
        *,
        sensitivity: Union[str, ActionSensitivity] = ActionSensitivity.MEDIUM,
        on_step_up=None,
        on_restrict=None,
        on_revoke=None,
        require_recent_step_up_seconds=None,
    ):
        """Protect a Flask view with Evidence-Aware Session Defense.

        Evaluates decision prior to route execution and handles ALLOW, STEP_UP,
        RESTRICT, and REVOKE actions via host callbacks.
        """
        parsed_sens = parse_sensitivity(sensitivity)

        if require_recent_step_up_seconds is not None and (
            isinstance(require_recent_step_up_seconds, bool)
            or not isinstance(require_recent_step_up_seconds, (int, float))
            or not math.isfinite(require_recent_step_up_seconds)
            or require_recent_step_up_seconds <= 0
        ):
            raise ValueError("require_recent_step_up_seconds must be a positive number.")

        effective_step_up_cb = on_step_up or self.on_step_up
        effective_restrict_cb = on_restrict or self.on_restrict
        effective_revoke_cb = on_revoke or self.on_revoke

        def decorate(protected_view):
            @wraps(protected_view)
            def wrapped(*args, **kwargs):
                result = self.check_request(request, session, sensitivity=parsed_sens)

                # Honor explicit require_recent_step_up_seconds override if passed
                if result["decision"] != "REVOKE" and require_recent_step_up_seconds:
                    if not self.has_recent_step_up(session, require_recent_step_up_seconds):
                        if result["decision"] == "ALLOW":
                            result = dict(result)
                            result.update(
                                decision="STEP_UP",
                                risk="MEDIUM",
                                reason="This sensitive action requires recent authenticator verification.",
                                challenge_type="sensitive_action",
                            )

                g.sessionlock = result

                # Enforcement actions:
                if result["decision"] == "STEP_UP":
                    self._event(self.session_key(session), "Step-up required", result["reason"], "step")
                    if effective_step_up_cb is not None:
                        session["sessionlock_step_up_return_to"] = request.path
                        return effective_step_up_cb(result)
                    abort(403, description="SessionLock requires additional verification.")

                if result["decision"] == "RESTRICT":
                    self._event(self.session_key(session), "Action restricted", result["reason"], "revoke")
                    if effective_restrict_cb is not None:
                        return effective_restrict_cb(result)
                    abort(403, description="SessionLock restricted this action due to evidence uncertainty.")

                if result["decision"] == "REVOKE":
                    self.record_decision(session, result)
                    self.clear_baseline(session)
                    session.clear()
                    if self.session_invalidator is not None:
                        self.session_invalidator(request)
                    if effective_revoke_cb is not None:
                        return effective_revoke_cb(result)
                    abort(403, description="SessionLock revoked this session.")

                # Decision == ALLOW: proceed to host route handler
                return protected_view(*args, **kwargs)

            return wrapped

        return decorate(view) if view is not None else decorate


# Aliases for backward compatibility
SessionLock = FlaskSessionLock
ContextLatch = FlaskSessionLock
