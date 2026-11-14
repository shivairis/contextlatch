"""Action and route sensitivity labels for evidence-aware policy gating."""

from __future__ import annotations

from enum import Enum
from typing import Union


class ActionSensitivity(str, Enum):
    """Sensitivity tier for an endpoint, view, or operation."""

    PUBLIC = "public"
    """Unauthenticated or public informational routes; no session policy gating."""

    LOW = "low"
    """Standard read-only views; low impact. Resilient against harmless client-side variance."""

    MEDIUM = "medium"
    """Standard authenticated operations with state impact or personalized data access."""

    HIGH = "high"
    """Privileged actions: sensitive data export, security preferences, or profile changes."""

    CRITICAL = "critical"
    """Maximum impact: credential resets, MFA changes, administrative commands, or data destruction."""

    @property
    def level(self) -> int:
        """Numeric rank for comparative ordering."""
        return {
            ActionSensitivity.PUBLIC: 0,
            ActionSensitivity.LOW: 1,
            ActionSensitivity.MEDIUM: 2,
            ActionSensitivity.HIGH: 3,
            ActionSensitivity.CRITICAL: 4,
        }[self]

    def __ge__(self, other: ActionSensitivity) -> bool:
        if not isinstance(other, ActionSensitivity):
            return NotImplemented
        return self.level >= other.level

    def __gt__(self, other: ActionSensitivity) -> bool:
        if not isinstance(other, ActionSensitivity):
            return NotImplemented
        return self.level > other.level

    def __le__(self, other: ActionSensitivity) -> bool:
        if not isinstance(other, ActionSensitivity):
            return NotImplemented
        return self.level <= other.level

    def __lt__(self, other: ActionSensitivity) -> bool:
        if not isinstance(other, ActionSensitivity):
            return NotImplemented
        return self.level < other.level


def parse_sensitivity(value: Union[str, ActionSensitivity, None]) -> ActionSensitivity:
    """Safely parse a sensitivity representation into an ActionSensitivity enum."""
    if value is None:
        return ActionSensitivity.MEDIUM
    if isinstance(value, ActionSensitivity):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        for member in ActionSensitivity:
            if member.value == normalized:
                return member
    raise ValueError(
        f"Invalid ActionSensitivity: {value!r}. Must be one of: "
        f"{[s.value for s in ActionSensitivity]}"
    )
