"""FastAPI / Starlette adapter for Evidence-Aware Session Defense.

Enforces server-side session security across async and sync FastAPI routes
with typed configuration, action sensitivity gating, and host callbacks.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import inspect
import json
import logging
import secrets
import time
from functools import wraps
from typing import Any, Callable, Dict, List, Optional, Set, Union

from fastapi import Depends, HTTPException, Request, Response, status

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
from sessionlock.storage import InMemorySessionStore, SQLiteSessionStore
from .base import BaseSessionLockAdapter

logger = logging.getLogger("sessionlock.fastapi")


class FastAPISessionLock(BaseSessionLockAdapter):
    """First-class FastAPI and Starlette adapter for Evidence-Aware Session Defense."""

    def __init__(
        self,
        store: Optional[Any] = None,
        policy_config: Optional[PolicyConfig] = None,
        collector: Optional[EvidenceCollector] = None,
        session_resolver: Optional[Callable[[Request], Optional[Dict[str, Any]]]] = None,
        session_invalidator: Optional[Callable[[Request], None]] = None,
        on_step_up: Optional[Callable[[Request, DecisionResult], Any]] = None,
        on_restrict: Optional[Callable[[Request, DecisionResult], Any]] = None,
        on_revoke: Optional[Callable[[Request, DecisionResult], Any]] = None,
        trusted_proxy_hops: int = 0,
        trusted_proto_hops: int = 0,
        network_resolver: Optional[Any] = None,
        secret_key: Optional[str] = None,
    ):
        collector = collector or EvidenceCollector(
            trusted_proxy_hops=trusted_proxy_hops,
            trusted_proto_hops=trusted_proto_hops,
            network_resolver=network_resolver,
        )
        super().__init__(
            store=store,
            policy_config=policy_config,
            collector=collector,
            session_resolver=session_resolver,
            session_invalidator=session_invalidator,
            on_step_up=on_step_up,
            on_restrict=on_restrict,
            on_revoke=on_revoke,
            secret_key=secret_key,
        )

    def session_key(self, session_data: Dict[str, Any]) -> str:
        """Resolve or assign opaque session identifier."""
        key = session_data.get("sessionlock_id") or session_data.get("session_id")
        if not key:
            key = secrets.token_urlsafe(24)
            session_data["sessionlock_id"] = key
        return key

    def get_signal_context(self, request: Request) -> SignalContext:
        """Extract structured Evidence items from a Starlette/FastAPI request."""
        client_host = request.client.host if request.client else None
        headers = dict(request.headers) if hasattr(request, "headers") else {}
        try:
            scheme = request.url.scheme
            hostname = request.url.hostname
            port = request.url.port
        except Exception:
            scope = getattr(request, "scope", {})
            scheme = scope.get("scheme", "http")
            hostname = "localhost"
            port = 80

        environ = {
            "scheme": scheme,
            "server_host": hostname,
            "server_port": port,
        }
        return self.collector.collect(
            remote_addr=client_host,
            headers=headers,
            environ=environ,
            raw_request=request,
        )

    def create_baseline(self, request: Request, session_data: Dict[str, Any]) -> Dict[str, Any]:
        """Capture verified baseline after host authentication."""
        key = self.session_key(session_data)
        sig_context = self.get_signal_context(request)
        context_values = sig_context.to_values_dict()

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

        account = session_data.get("username", "anonymous")
        account_key = self._hash_account(account)
        if hasattr(self.store, "upsert_active_session"):
            self.store.upsert_active_session(key, account_key, "ALLOW", "ACTIVE")

        return context_values

    def accept_context_after_step_up(
        self, request: Request, session_data: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Refresh baseline after host verified step-up MFA challenge."""
        key = self.session_key(session_data)
        sig_context = self.get_signal_context(request)
        context_values = sig_context.to_values_dict()
        previous = self.store.get_baseline(key)
        account = session_data.get("username")

        if previous and account and hasattr(self.store, "record_verified_variations"):
            prev_context = previous.get("context", {})
            changed = [
                sig
                for sig in set(self.config.weights.keys()) | set(self.config.step_up_on_change)
                if prev_context.get(sig) != context_values.get(sig)
            ]
            if changed:
                acc_key = self._hash_account(account)
                self.store.record_verified_variations(acc_key, changed)

        session_data["sessionlock_step_up_verified_at"] = time.time()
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
        acc_key = self._hash_account(account or "anonymous")
        if hasattr(self.store, "upsert_active_session"):
            self.store.upsert_active_session(key, acc_key, "ALLOW", "ACTIVE")

        return context_values

    def check_request(
        self,
        request: Request,
        session_data: Dict[str, Any],
        sensitivity: Union[str, ActionSensitivity] = ActionSensitivity.MEDIUM,
    ) -> DecisionResult:
        """Compare current request evidence with baseline under requested action sensitivity."""
        sensitivity = parse_sensitivity(sensitivity)
        key = self.session_key(session_data)
        baseline_record = self.store.get_baseline(key)
        current_context = self.get_signal_context(request)

        baseline_context = None
        if baseline_record:
            if "evidence" in baseline_record:
                baseline_context = SignalContext.from_dict(baseline_record["evidence"])
            elif "context" in baseline_record:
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

        account = session_data.get("username")
        acc_key = self._hash_account(account or "anonymous")
        familiar_signals = set()
        if account and hasattr(self.store, "get_familiar_signals"):
            familiar_signals = self.store.get_familiar_signals(acc_key)

        last_step_up = session_data.get("sessionlock_step_up_verified_at")

        eval_result = self.engine.evaluate(
            baseline=baseline_context,
            current=current_context,
            sensitivity=sensitivity,
            last_step_up_timestamp=last_step_up,
            familiar_signals=familiar_signals,
            now=time.time(),
        )

        # Telemetry & Audit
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

        if hasattr(self.store, "upsert_active_session"):
            status_map = {
                Decision.ALLOW: "ACTIVE",
                Decision.STEP_UP: "STEP_UP_REQUIRED",
                Decision.RESTRICT: "RESTRICTED",
                Decision.REVOKE: "REVOKED",
            }
            self.store.upsert_active_session(
                key, acc_key, eval_result.decision.value, status_map[eval_result.decision]
            )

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

        return eval_result

    def _event(self, key: str, title: str, detail: str, tone: str):
        self.store.add_event(
            key,
            {
                "title": title,
                "detail": detail,
                "tone": tone,
                "time": time.strftime("%H:%M:%S"),
                "timestamp": time.time(),
            },
        )

    def guard(
        self,
        sensitivity: Union[str, ActionSensitivity] = ActionSensitivity.MEDIUM,
        on_step_up: Optional[Callable[[Request, DecisionResult], Any]] = None,
        on_restrict: Optional[Callable[[Request, DecisionResult], Any]] = None,
        on_revoke: Optional[Callable[[Request, DecisionResult], Any]] = None,
    ) -> Callable[[Request], Any]:
        """FastAPI Dependency callable for route parameter injection (`Depends(lock.guard(...))`)."""
        parsed_sens = parse_sensitivity(sensitivity)

        async def dependency(request: Request) -> DecisionResult:
            if parsed_sens == ActionSensitivity.PUBLIC:
                result = DecisionResult(
                    decision=Decision.ALLOW,
                    risk=RiskTier.LOW,
                    drift_score=0.0,
                    observed_drift=0.0,
                    action_sensitivity=ActionSensitivity.PUBLIC,
                    policy_version=self.config.version,
                    reason_codes=[ReasonCode.MATCH_STRONG_EVIDENCE],
                    reason="Public route; access permitted without session policy gating.",
                    changes=[],
                    signal_details=[],
                    evidence_items={},
                    audit_record={},
                )
                request.state.sessionlock = result
                return result

            session_data = None
            if self.session_resolver is not None:
                if inspect.iscoroutinefunction(self.session_resolver):
                    session_data = await self.session_resolver(request)
                else:
                    session_data = self.session_resolver(request)

            if session_data is None:
                # Check request.state.session or session cookie
                session_data = getattr(request.state, "session", None)
                if session_data is None:
                    session_data = {}
                    request.state.session = session_data

            result = self.check_request(request, session_data, sensitivity=parsed_sens)
            request.state.sessionlock = result

            effective_step_up = on_step_up or self.on_step_up
            effective_restrict = on_restrict or self.on_restrict
            effective_revoke = on_revoke or self.on_revoke

            if result.decision == Decision.STEP_UP:
                if effective_step_up is not None:
                    resp = (
                        await effective_step_up(request, result)
                        if inspect.iscoroutinefunction(effective_step_up)
                        else effective_step_up(request, result)
                    )
                    if isinstance(resp, Response):
                        detail_payload = result.reason
                        try:
                            if hasattr(resp, "body") and resp.body:
                                detail_payload = json.loads(resp.body)
                        except Exception:
                            pass
                        raise HTTPException(
                            status_code=resp.status_code,
                            detail=detail_payload,
                            headers=dict(resp.headers),
                        )
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail={
                        "error": "step_up_required",
                        "reason": result.reason,
                        "reason_codes": [code.value for code in result.reason_codes],
                    },
                    headers={"WWW-Authenticate": "SessionLock-StepUp"},
                )

            if result.decision == Decision.RESTRICT:
                if effective_restrict is not None:
                    resp = (
                        await effective_restrict(request, result)
                        if inspect.iscoroutinefunction(effective_restrict)
                        else effective_restrict(request, result)
                    )
                    if isinstance(resp, Response):
                        detail_payload = result.reason
                        try:
                            if hasattr(resp, "body") and resp.body:
                                detail_payload = json.loads(resp.body)
                        except Exception:
                            pass
                        raise HTTPException(
                            status_code=resp.status_code,
                            detail=detail_payload,
                            headers=dict(resp.headers),
                        )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={
                        "error": "action_restricted",
                        "reason": result.reason,
                        "reason_codes": [code.value for code in result.reason_codes],
                    },
                    headers={"X-SessionLock-Action": "Restricted"},
                )

            if result.decision == Decision.REVOKE:
                key = self.session_key(session_data)
                self.store.delete_baseline(key)
                session_data.clear()
                if self.session_invalidator is not None:
                    if inspect.iscoroutinefunction(self.session_invalidator):
                        await self.session_invalidator(request)
                    else:
                        self.session_invalidator(request)
                if effective_revoke is not None:
                    resp = (
                        await effective_revoke(request, result)
                        if inspect.iscoroutinefunction(effective_revoke)
                        else effective_revoke(request, result)
                    )
                    if isinstance(resp, Response):
                        detail_payload = result.reason
                        try:
                            if hasattr(resp, "body") and resp.body:
                                detail_payload = json.loads(resp.body)
                        except Exception:
                            pass
                        raise HTTPException(
                            status_code=resp.status_code,
                            detail=detail_payload,
                            headers=dict(resp.headers),
                        )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={
                        "error": "session_revoked",
                        "reason": result.reason,
                        "reason_codes": [code.value for code in result.reason_codes],
                    },
                    headers={"X-SessionLock-Action": "Revoked"},
                )

            return result

        return dependency

    def protect(
        self,
        endpoint: Optional[Callable[..., Any]] = None,
        *,
        sensitivity: Union[str, ActionSensitivity] = ActionSensitivity.MEDIUM,
        on_step_up: Optional[Callable[[Request, DecisionResult], Any]] = None,
        on_restrict: Optional[Callable[[Request, DecisionResult], Any]] = None,
        on_revoke: Optional[Callable[[Request, DecisionResult], Any]] = None,
    ) -> Any:
        """Route decorator protecting a FastAPI route function directly."""
        parsed_sens = parse_sensitivity(sensitivity)

        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            is_async = inspect.iscoroutinefunction(func)
            guard_dep = self.guard(
                sensitivity=parsed_sens,
                on_step_up=on_step_up,
                on_restrict=on_restrict,
                on_revoke=on_revoke,
            )

            orig_sig = inspect.signature(func)
            orig_params = list(orig_sig.parameters.values())
            has_req = any(
                p.name == "request" or p.annotation in (Request, "Request")
                for p in orig_params
            )
            if not has_req:
                wrapper_params = [
                    inspect.Parameter(
                        "request",
                        inspect.Parameter.POSITIONAL_OR_KEYWORD,
                        annotation=Request,
                    )
                ] + orig_params
            else:
                wrapper_params = orig_params
            new_sig = orig_sig.replace(parameters=wrapper_params)

            if is_async:
                async def async_wrapped(*args, **kwargs):
                    req = kwargs.get("request")
                    if req is None:
                        for arg in args:
                            if isinstance(arg, Request):
                                req = arg
                                break
                    if req is not None:
                        await guard_dep(req)
                    if not has_req:
                        kwargs.pop("request", None)
                    return await func(*args, **kwargs)

                async_wrapped.__name__ = func.__name__
                async_wrapped.__doc__ = func.__doc__
                async_wrapped.__signature__ = new_sig
                return async_wrapped
            else:
                def sync_wrapped(*args, **kwargs):
                    req = kwargs.get("request")
                    if req is None:
                        for arg in args:
                            if isinstance(arg, Request):
                                req = arg
                                break
                    if req is not None:
                        asyncio.run(guard_dep(req))
                    if not has_req:
                        kwargs.pop("request", None)
                    return func(*args, **kwargs)

                sync_wrapped.__name__ = func.__name__
                sync_wrapped.__doc__ = func.__doc__
                sync_wrapped.__signature__ = new_sig
                return sync_wrapped

        return decorator(endpoint) if endpoint is not None else decorator
