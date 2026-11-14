"""Framework-neutral adapter interface and shared lifecycle logic."""

from __future__ import annotations

import abc
import hashlib
import hmac
import time
from typing import Any, Callable, Dict, List, Optional, Set

from sessionlock.core.collector import EvidenceCollector
from sessionlock.core.evidence import SignalContext
from sessionlock.core.policy import (
    Decision,
    DecisionResult,
    EvidenceAwarePolicyEngine,
    PolicyConfig,
)
from sessionlock.core.sensitivity import ActionSensitivity, parse_sensitivity
from sessionlock.storage import InMemorySessionStore


class BaseSessionLockAdapter(abc.ABC):
    """Abstract base adapter connecting host applications to the policy engine."""

    def __init__(
        self,
        store: Optional[Any] = None,
        policy_config: Optional[PolicyConfig] = None,
        collector: Optional[EvidenceCollector] = None,
        session_resolver: Optional[Callable[[Any], Optional[Dict[str, Any]]]] = None,
        session_invalidator: Optional[Callable[[Any], None]] = None,
        on_step_up: Optional[Callable[[Any, DecisionResult], Any]] = None,
        on_restrict: Optional[Callable[[Any, DecisionResult], Any]] = None,
        on_revoke: Optional[Callable[[Any, DecisionResult], Any]] = None,
        secret_key: Optional[str] = None,
    ):
        self.store = store if store is not None else InMemorySessionStore()
        self.config = policy_config or PolicyConfig()
        self.engine = EvidenceAwarePolicyEngine(self.config)
        self.collector = collector or EvidenceCollector()
        self.session_resolver = session_resolver
        self.session_invalidator = session_invalidator
        self.on_step_up = on_step_up
        self.on_restrict = on_restrict
        self.on_revoke = on_revoke
        self.secret_key = secret_key

    def _hash_account(self, account: str) -> str:
        """Derive an opaque pseudonymous account key via HMAC-SHA256."""
        acc_bytes = str(account).encode("utf-8")
        if self.secret_key:
            key_bytes = self.secret_key.encode("utf-8") if isinstance(self.secret_key, str) else self.secret_key
            return hmac.new(key_bytes, acc_bytes, hashlib.sha256).hexdigest()
        return hashlib.sha256(acc_bytes).hexdigest()

    @abc.abstractmethod
    def protect(
        self,
        view: Optional[Callable[..., Any]] = None,
        *,
        sensitivity: ActionSensitivity = ActionSensitivity.MEDIUM,
        on_step_up: Optional[Callable[..., Any]] = None,
        on_restrict: Optional[Callable[..., Any]] = None,
        on_revoke: Optional[Callable[..., Any]] = None,
        require_recent_step_up_seconds: Optional[float] = None,
    ) -> Any:
        """Protect a route or view with evidence-aware session defense."""
        raise NotImplementedError
