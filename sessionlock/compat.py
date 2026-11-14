"""Compatibility layer for legacy SessionLock/ContextLatch API."""

from functools import wraps
from typing import Any, Callable, Dict, List, Optional, Set, Union
from types import SimpleNamespace

from .storage import InMemorySessionStore, SQLiteSessionStore
from .anomaly import SessionAnomalyDetector, request_features
from .geolocation import MaxMindASNResolver
from .multitenant import (
    MultiTenantStore,
    Organization,
    OrganizationMember,
    APIKey,
    User,
    Role,
    Permission,
    ROLE_PERMISSIONS,
)


class SessionLock:
    """Legacy-compatible SessionLock class for Flask/FastAPI integration."""

    def __init__(
        self,
        app: Any = None,
        *,
        store: Optional[Any] = None,
        context_provider: Optional[Callable[..., Dict[str, Any]]] = None,
        weights: Optional[Dict[str, float]] = None,
        step_up_on_change: Optional[tuple] = None,
        signal_labels: Optional[Dict[str, str]] = None,
    ):
        self.store = store or InMemorySessionStore()
        self.context_provider = context_provider or (lambda req: {"ip": "127.0.0.1", "user_agent": "test"})
        self.weights = weights or {"ip": 0.6, "user_agent": 0.4}
        self.step_up_on_change = step_up_on_change or ()
        self.signal_labels = signal_labels or {}
        self.anomaly_detector = SessionAnomalyDetector(self.store)

        if app is not None:
            self.init_app(app)

    def init_app(self, app: Any) -> None:
        """Initialize with Flask app."""
        app.extensions["sessionlock"] = self

    def create_baseline(self, request: Any, session: Dict[str, Any]) -> None:
        """Create baseline for session."""
        context = self.context_provider(request)
        session_id = session.get("session_id", "default")
        self.store.save_baseline(session_id, {"context": context})

    def check_request(self, request: Any, session: Dict[str, Any]) -> Dict[str, Any]:
        """Check request against baseline."""
        context = self.context_provider(request)
        session_id = session.get("session_id", "default")

        baseline = self.store.get_baseline(session_id)
        if not baseline:
            return {
                "decision": "REVOKE",
                "risk": "HIGH",
                "score": 1.0,
                "reason": "No baseline found",
                "observed_score": 1.0,
            }

        baseline_context = baseline.get("context", {})
        score = 0.0
        details = []

        for key, weight in self.weights.items():
            baseline_val = baseline_context.get(key)
            current_val = context.get(key)
            changed = baseline_val != current_val
            if changed:
                score += weight
            details.append({
                "key": key,
                "label": self.signal_labels.get(key, key),
                "baseline": baseline_val,
                "current": current_val,
                "changed": changed,
                "weight": weight,
                "requires_step_up": key in self.step_up_on_change,
            })

        if score >= 0.6:
            decision = "REVOKE"
            risk = "HIGH"
        elif score >= 0.4:
            decision = "STEP_UP"
            risk = "MEDIUM"
        else:
            decision = "ALLOW"
            risk = "LOW"

        if any(d["changed"] and d["requires_step_up"] for d in details):
            decision = "STEP_UP"
            if score < 0.4:
                score = 0.0

        return {
            "decision": decision,
            "risk": risk,
            "score": score,
            "observed_score": score,
            "reason": "Context changed" if score > 0 else "No changes",
            "signal_details": details,
        }

    def accept_context_after_step_up(self, request: Any, session: Dict[str, Any]) -> None:
        """Accept context changes after step-up verification."""
        context = self.context_provider(request)
        session_id = session.get("session_id", "default")
        self.store.save_baseline(session_id, {"context": context})

    def protect(
        self,
        require_recent_step_up_seconds: int = 300,
        on_step_up: Optional[Callable] = None,
        on_revoke: Optional[Callable] = None,
    ) -> Callable:
        """Decorator to protect routes."""
        def decorator(f: Callable) -> Callable:
            @wraps(f)
            def wrapped(*args: Any, **kwargs: Any) -> Any:
                from flask import request, session
                result = self.check_request(request, session)
                if result["decision"] == "STEP_UP":
                    if on_step_up:
                        return on_step_up(result)
                    return "step-up-required", 403
                elif result["decision"] == "REVOKE":
                    if on_revoke:
                        return on_revoke(result)
                    return "session-revoked", 401
                return f(*args, **kwargs)
            return wrapped
        return decorator


class FlaskSessionLock(SessionLock):
    """Flask-specific SessionLock (alias for compatibility)."""
    pass


class ContextLatch:
    """Legacy ContextLatch class - simple alias for SessionLock."""
    def __init__(self, *args: Any, **kwargs: Any):
        self._lock = SessionLock(*args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._lock, name)


class FastAPISessionLock:
    """FastAPI-specific SessionLock (stub for compatibility)."""
    def __init__(self, *args: Any, **kwargs: Any):
        self._lock = SessionLock(*args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._lock, name)


class OrganizationManager:
    """Legacy OrganizationManager compatibility wrapper around MultiTenantStore."""

    def __init__(self, database_path: str = ":memory:"):
        self.store = MultiTenantStore(database_path)

    def create_organization(
        self,
        name: str,
        slug: str,
        owner_user_id: str,
        settings: Optional[Dict[str, Any]] = None,
        plan: str = "free",
    ) -> Optional[Organization]:
        return self.store.create_organization(name, slug, owner_user_id, settings, plan)

    def get_organization(self, org_id: str) -> Optional[Organization]:
        return self.store.get_organization(org_id)

    def get_organization_by_slug(self, slug: str) -> Optional[Organization]:
        return self.store.get_organization_by_slug(slug)

    def update_organization(self, org_id: str, **kwargs) -> bool:
        return self.store.update_organization(org_id, **kwargs)

    def delete_organization(self, org_id: str) -> bool:
        return self.store.delete_organization(org_id)

    def list_organizations(self, limit: int = 100, offset: int = 0) -> List[Organization]:
        return self.store.list_organizations(limit, offset)

    # Members
    def add_member(
        self,
        organization_id: str,
        user_id: str,
        role: Role,
        invited_by: str,
    ) -> Optional[OrganizationMember]:
        return self.store.add_member(organization_id, user_id, role, invited_by)

    def get_member(self, organization_id: str, user_id: str) -> Optional[OrganizationMember]:
        return self.store.get_member(organization_id, user_id)

    def update_member_role(self, organization_id: str, user_id: str, role: Role) -> bool:
        return self.store.update_member_role(organization_id, user_id, role)

    def remove_member(self, organization_id: str, user_id: str) -> bool:
        return self.store.remove_member(organization_id, user_id)

    def list_members(self, organization_id: str) -> List[OrganizationMember]:
        return self.store.list_members(organization_id)

    # API Keys
    def create_api_key(
        self,
        organization_id: str,
        name: str,
        permissions: Set[Permission],
        created_by: str,
        expires_at: Optional[float] = None,
        rate_limit_per_minute: int = 60,
        rate_limit_per_hour: int = 1000,
        rate_limit_per_day: int = 10000,
        allowed_ips: Optional[List[str]] = None,
    ) -> Optional[APIKey]:
        return self.store.create_api_key(
            organization_id, name, permissions, created_by,
            expires_at, rate_limit_per_minute, rate_limit_per_hour,
            rate_limit_per_day, allowed_ips
        )

    def validate_api_key(self, key_prefix: str, key_secret: str) -> Optional[APIKey]:
        return self.store.validate_api_key(key_prefix, key_secret)

    def revoke_api_key(self, key_id: str) -> bool:
        return self.store.revoke_api_key(key_id)

    def list_api_keys(self, organization_id: str) -> List[APIKey]:
        return self.store.list_api_keys(organization_id)

    # Users
    def create_user(
        self,
        email: str,
        password_hash: str,
        full_name: str = "",
    ) -> Optional[User]:
        return self.store.create_user(email, password_hash, full_name)

    def get_user(self, user_id: str) -> Optional[User]:
        return self.store.get_user(user_id)

    def get_user_by_email(self, email: str) -> Optional[User]:
        return self.store.get_user_by_email(email)

    def update_user(self, user_id: str, **kwargs) -> bool:
        return self.store.update_user(user_id, **kwargs)

    # Session-Organization binding
    def bind_session_to_organization(self, session_key: str, organization_id: str, account_key: str) -> bool:
        return self.store.bind_session_to_organization(session_key, organization_id, account_key)

    def get_session_organization(self, session_key: str) -> Optional[str]:
        return self.store.get_session_organization(session_key)

    # Tenant context
    def get_tenant_context(
        self,
        organization_id: Optional[str] = None,
        user_id: Optional[str] = None,
        api_key: Optional[APIKey] = None,
    ) -> Any:
        from .multitenant import TenantContext
        return TenantContext(
            organization=self.get_organization(organization_id) if organization_id else None,
            user=self.get_user(user_id) if user_id else None,
            api_key=api_key,
        )