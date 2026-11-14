"""SessionLock / ContextLatch — Evidence-Aware Session Defense.

Application-layer session security middleware for Python web frameworks.
Evaluates context changes alongside signal provenance, freshness, and action
sensitivity to produce explainable server-side enforcement decisions:
ALLOW, STEP_UP, RESTRICT, or REVOKE.
"""

import os
import secrets
from typing import Any, Optional

from .adapters.base import BaseSessionLockAdapter
from .adapters.flask import FlaskSessionLock, SessionLock, ContextLatch
from .adapters.fastapi import FastAPISessionLock
from .core.collector import EvidenceCollector
from .core.evidence import (
    EvidenceItem,
    ProvenanceCategory,
    SignalContext,
    ValidationStatus,
)
from .core.policy import (
    Decision,
    DecisionResult,
    EvidenceAwarePolicyEngine,
    PolicyConfig,
    ReasonCode,
    RiskTier,
)
from .core.sensitivity import ActionSensitivity, parse_sensitivity
from .storage import InMemorySessionStore, SQLiteSessionStore


def load_or_create_local_secret_key(path: str, environment_variable: str) -> str:
    """Load or create a mode-0600 secret key for a local application."""
    configured = os.environ.get(environment_variable)
    if configured:
        return configured

    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        with open(path, "r", encoding="ascii") as secret_file:
            key = secret_file.read().strip()
        if not key:
            raise ValueError("The local secret-key file is empty: " + path)
        return key

    key = secrets.token_hex(32)
    try:
        os.write(descriptor, key.encode("ascii"))
    finally:
        os.close(descriptor)
    return key


__all__ = [
    # Primary Adapters
    "SessionLock",
    "ContextLatch",
    "FlaskSessionLock",
    "FastAPISessionLock",
    "BaseSessionLockAdapter",
    # Storage
    "SQLiteSessionStore",
    "InMemorySessionStore",
    # Core Evidence & Policy
    "ActionSensitivity",
    "parse_sensitivity",
    "ProvenanceCategory",
    "ValidationStatus",
    "EvidenceItem",
    "SignalContext",
    "Decision",
    "RiskTier",
    "ReasonCode",
    "PolicyConfig",
    "DecisionResult",
    "EvidenceAwarePolicyEngine",
    "EvidenceCollector",
    # Utilities
    "load_or_create_local_secret_key",
]
