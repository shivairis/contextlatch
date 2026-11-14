"""Evidence data model with explicit provenance, freshness, and limitations.

Every observed context signal is modeled as a structured evidence item.
Confidence is represented through explicit trust and provenance categories
rather than uncalibrated synthetic numbers.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class ProvenanceCategory(str, Enum):
    """Source provenance and integrity category for context signals."""

    SERVER_OBSERVED = "server_observed"
    """Signal obtained directly from the host application's network socket or TLS stack."""

    TRUSTED_PROXY_DERIVED = "trusted_proxy_derived"
    """Signal forwarded through an explicitly verified, configured reverse-proxy hop chain."""

    CLIENT_ASSERTED = "client_asserted"
    """Signal provided directly in client HTTP headers without cryptographic or server-side proof."""

    EXTERNALLY_INFERRED = "externally_inferred"
    """Signal estimated via external geolocation/ASN databases with inherent network-level uncertainty."""

    UNAVAILABLE = "unavailable"
    """Signal could not be resolved, is suppressed, or experienced an outage."""


class ValidationStatus(str, Enum):
    """Verification state of the signal provenance."""

    VALIDATED = "validated"
    """Provenance was verified against an authoritative source or validated proxy configuration."""

    UNVALIDATED = "unvalidated"
    """Signal is unverified, client-controlled, or received from an untrusted intermediary."""

    FAILED = "failed"
    """Attempted verification failed or encountered an error."""


@dataclass(frozen=True)
class EvidenceItem:
    """A structured observation of a session context attribute with provenance metadata."""

    signal: str
    value: Any
    category: ProvenanceCategory
    observed_at: float = field(default_factory=time.time)
    freshness_seconds: float = 0.0
    validation_status: ValidationStatus = ValidationStatus.UNVALIDATED
    validation_method: str = "default"
    limitations: List[str] = field(default_factory=list)

    def is_stale(self, max_freshness_seconds: float) -> bool:
        """Check if this evidence observation exceeds maximum permissible age."""
        if max_freshness_seconds <= 0:
            return False
        return self.freshness_seconds > max_freshness_seconds

    def to_dict(self) -> Dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        return {
            "signal": self.signal,
            "value": self.value,
            "category": self.category.value,
            "observed_at": self.observed_at,
            "freshness_seconds": round(self.freshness_seconds, 2),
            "validation_status": self.validation_status.value,
            "validation_method": self.validation_method,
            "limitations": list(self.limitations),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> EvidenceItem:
        """Construct an EvidenceItem from serialized dictionary."""
        category_str = data.get("category", ProvenanceCategory.UNAVAILABLE.value)
        status_str = data.get("validation_status", ValidationStatus.UNVALIDATED.value)
        return cls(
            signal=data["signal"],
            value=data.get("value"),
            category=ProvenanceCategory(category_str),
            observed_at=float(data.get("observed_at", time.time())),
            freshness_seconds=float(data.get("freshness_seconds", 0.0)),
            validation_status=ValidationStatus(status_str),
            validation_method=data.get("validation_method", "serialized"),
            limitations=list(data.get("limitations", [])),
        )


@dataclass
class SignalContext:
    """A snapshot of all structured evidence items for a given request or baseline."""

    items: Dict[str, EvidenceItem] = field(default_factory=dict)
    captured_at: float = field(default_factory=time.time)

    def add(self, item: EvidenceItem) -> None:
        self.items[item.signal] = item

    def get(self, signal: str) -> Optional[EvidenceItem]:
        return self.items.get(signal)

    def get_value(self, signal: str, default: Any = None) -> Any:
        item = self.items.get(signal)
        return item.value if item is not None else default

    def to_values_dict(self) -> Dict[str, Any]:
        """Return simple signal_name -> value mapping for backward compatibility."""
        return {sig: item.value for sig, item in self.items.items()}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "captured_at": self.captured_at,
            "items": {sig: item.to_dict() for sig, item in self.items.items()},
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> SignalContext:
        items = {}
        for sig, item_data in data.get("items", {}).items():
            items[sig] = EvidenceItem.from_dict(item_data)
        return cls(items=items, captured_at=float(data.get("captured_at", time.time())))
