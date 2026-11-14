"""Framework-neutral evidence collector extracting signals with strict provenance."""

from __future__ import annotations

import ipaddress
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .evidence import (
    EvidenceItem,
    ProvenanceCategory,
    SignalContext,
    ValidationStatus,
)


class EvidenceCollector:
    """Extracts raw HTTP attributes and transforms them into structured evidence."""

    def __init__(
        self,
        trusted_proxy_hops: int = 0,
        trusted_proto_hops: int = 0,
        network_resolver: Optional[Any] = None,
    ):
        self.trusted_proxy_hops = max(0, int(trusted_proxy_hops))
        self.trusted_proto_hops = max(0, int(trusted_proto_hops))
        self.network_resolver = network_resolver

    def collect(
        self,
        remote_addr: Optional[str],
        headers: Dict[str, str],
        environ: Optional[Dict[str, Any]] = None,
        custom_provider: Optional[Callable[..., Dict[str, Any]]] = None,
        raw_request: Optional[Any] = None,
        now: Optional[float] = None,
    ) -> SignalContext:
        """Collect all available context signals and assemble a SignalContext."""
        now = time.time() if now is None else now
        environ = environ or {}
        context = SignalContext(captured_at=now)

        # 1. IP Evidence (Proxy-aware with strict hop validation)
        ip_evidence = self._resolve_ip_evidence(remote_addr, headers, now)
        context.add(ip_evidence)

        # 2. User-Agent Evidence (Client-asserted)
        ua_raw = headers.get("User-Agent") or headers.get("user-agent") or "Unknown"
        ua_evidence = EvidenceItem(
            signal="user_agent",
            value=ua_raw,
            category=ProvenanceCategory.CLIENT_ASSERTED,
            observed_at=now,
            freshness_seconds=0.0,
            validation_status=ValidationStatus.UNVALIDATED,
            validation_method="client_http_header",
            limitations=[
                "Supplied directly by client HTTP request.",
                "Easily forged, modified via DevTools, curl, or automated clients.",
            ],
        )
        context.add(ua_evidence)

        # 3. TLS Channel Evidence (Server-observed transport channel)
        tls_val, tls_method = self._resolve_tls_channel(environ, headers)
        tls_evidence = EvidenceItem(
            signal="tls_channel",
            value=tls_val,
            category=ProvenanceCategory.SERVER_OBSERVED,
            observed_at=now,
            freshness_seconds=0.0,
            validation_status=ValidationStatus.VALIDATED,
            validation_method=tls_method,
            limitations=[
                "Observed from server socket transport or verified proxy hop.",
                "Client-asserted headers are strictly rejected as TLS evidence.",
            ],
        )
        context.add(tls_evidence)

        # 4. Geolocation Country and ASN Evidence (Externally Inferred)
        country_evidence, asn_evidence = self._resolve_external_intelligence(
            ip_evidence.value, now
        )
        context.add(country_evidence)
        context.add(asn_evidence)

        # 5. Integrate custom provider if supplied by host
        if custom_provider is not None:
            try:
                custom_dict = (
                    custom_provider(raw_request)
                    if raw_request is not None
                    else custom_provider()
                )
                if isinstance(custom_dict, dict):
                    for sig, val in custom_dict.items():
                        if isinstance(val, EvidenceItem):
                            context.add(val)
                        elif sig in context.items:
                            existing = context.items[sig]
                            context.add(
                                EvidenceItem(
                                    signal=sig,
                                    value=val,
                                    category=existing.category,
                                    observed_at=now,
                                    freshness_seconds=0.0,
                                    validation_status=existing.validation_status,
                                    validation_method=f"host_provider_override:{existing.validation_method}",
                                    limitations=existing.limitations,
                                )
                            )
                        else:
                            # Categorize unknown custom signal
                            category = (
                                ProvenanceCategory.CLIENT_ASSERTED
                                if sig == "user_agent"
                                else ProvenanceCategory.SERVER_OBSERVED
                                if sig in ("ip", "tls_channel", "tls_fingerprint")
                                else ProvenanceCategory.EXTERNALLY_INFERRED
                                if sig in ("country", "asn")
                                else ProvenanceCategory.CLIENT_ASSERTED
                            )
                            context.add(
                                EvidenceItem(
                                    signal=sig,
                                    value=val,
                                    category=category,
                                    observed_at=now,
                                    validation_status=ValidationStatus.VALIDATED if category != ProvenanceCategory.CLIENT_ASSERTED else ValidationStatus.UNVALIDATED,
                                    validation_method="host_custom_provider",
                                    limitations=["Custom signal provided by host application."],
                                )
                            )
            except Exception as error:
                context.add(
                    EvidenceItem(
                        signal="custom_provider_error",
                        value=str(error),
                        category=ProvenanceCategory.UNAVAILABLE,
                        observed_at=now,
                        validation_status=ValidationStatus.FAILED,
                        validation_method="custom_provider_exception",
                        limitations=["Host context provider raised an exception during extraction."],
                    )
                )

        return context

    def _resolve_ip_evidence(
        self, remote_addr: Optional[str], headers: Dict[str, str], now: float
    ) -> EvidenceItem:
        socket_ip = remote_addr or "Unavailable"
        xff_raw = headers.get("X-Forwarded-For") or headers.get("x-forwarded-for")

        # CASE A: Forwarded header present, but trusted proxy hops is 0 (UNTRUSTED PROXY)
        if xff_raw and self.trusted_proxy_hops <= 0:
            return EvidenceItem(
                signal="ip",
                value=socket_ip,
                category=ProvenanceCategory.SERVER_OBSERVED,
                observed_at=now,
                freshness_seconds=0.0,
                validation_status=ValidationStatus.VALIDATED,
                validation_method="direct_socket_connection",
                limitations=[
                    "Forwarded header ignored: untrusted proxy configuration (hops=0).",
                    "Network-level socket address; does not prove physical GPS location.",
                ],
            )

        # CASE B: Trusted proxy configured and X-Forwarded-For present
        if xff_raw and self.trusted_proxy_hops > 0:
            hops = [ip.strip() for ip in xff_raw.split(",") if ip.strip()]
            if len(hops) >= self.trusted_proxy_hops:
                # The client IP is chosen according to configured trusted proxy hops
                client_ip = hops[-self.trusted_proxy_hops]
                return EvidenceItem(
                    signal="ip",
                    value=client_ip,
                    category=ProvenanceCategory.TRUSTED_PROXY_DERIVED,
                    observed_at=now,
                    freshness_seconds=0.0,
                    validation_status=ValidationStatus.VALIDATED,
                    validation_method=f"trusted_proxy_chain:hops={self.trusted_proxy_hops}",
                    limitations=[
                        "Derived via configured reverse proxy chain.",
                        "Requires strict boundary control: app must not be directly reachable around proxy.",
                    ],
                )
            else:
                # Malformed or insufficient hops
                return EvidenceItem(
                    signal="ip",
                    value=socket_ip,
                    category=ProvenanceCategory.SERVER_OBSERVED,
                    observed_at=now,
                    freshness_seconds=0.0,
                    validation_status=ValidationStatus.UNVALIDATED,
                    validation_method="insufficient_proxy_hops_fallback",
                    limitations=[
                        f"Forwarded hop count ({len(hops)}) was less than required ({self.trusted_proxy_hops}).",
                        "Fell back to socket address.",
                    ],
                )

        # CASE C: Direct connection without forwarded headers
        return EvidenceItem(
            signal="ip",
            value=socket_ip,
            category=ProvenanceCategory.SERVER_OBSERVED,
            observed_at=now,
            freshness_seconds=0.0,
            validation_status=ValidationStatus.VALIDATED,
            validation_method="direct_socket_connection",
            limitations=[
                "Network-level socket IP address.",
                "Does not identify an individual person or prove physical location.",
            ],
        )

    def _resolve_tls_channel(
        self, environ: Dict[str, Any], headers: Dict[str, str]
    ) -> Tuple[str, str]:
        # Direct TLS environment
        version = environ.get("SSL_PROTOCOL")
        cipher = environ.get("SSL_CIPHER")
        if version and cipher:
            return f"{version}:{cipher}", "direct_tls_socket"

        # Check wsgi.url_scheme or Starlette scope
        scheme = environ.get("wsgi.url_scheme") or environ.get("scheme")
        if scheme == "https":
            return "HTTPS", "transport_scheme_https"

        return "HTTP", "plain_http_transport"

    def _resolve_external_intelligence(
        self, ip_str: str, now: float
    ) -> Tuple[EvidenceItem, EvidenceItem]:
        if not self.network_resolver or not ip_str or ip_str == "Unavailable":
            return (
                EvidenceItem(
                    signal="country",
                    value="Unavailable",
                    category=ProvenanceCategory.UNAVAILABLE,
                    observed_at=now,
                    validation_status=ValidationStatus.FAILED,
                    validation_method="resolver_not_configured",
                    limitations=["External geolocation resolver is not configured or IP is unavailable."],
                ),
                EvidenceItem(
                    signal="asn",
                    value="Unavailable",
                    category=ProvenanceCategory.UNAVAILABLE,
                    observed_at=now,
                    validation_status=ValidationStatus.FAILED,
                    validation_method="resolver_not_configured",
                    limitations=["External ASN resolver is not configured or IP is unavailable."],
                ),
            )

        try:
            record = self.network_resolver.lookup(ip_str)
            country = record.get("country") or "Unavailable"
            asn = record.get("asn") or "Unavailable"
            cached = record.get("cached", False)
            source = record.get("source", "external_lookup")

            country_item = EvidenceItem(
                signal="country",
                value=country,
                category=ProvenanceCategory.EXTERNALLY_INFERRED,
                observed_at=now,
                freshness_seconds=0.0 if not cached else 3600.0,
                validation_status=ValidationStatus.VALIDATED if country != "Unavailable" else ValidationStatus.UNVALIDATED,
                validation_method=f"resolver:{source}",
                limitations=[
                    "Network routing estimate; does not prove physical user coordinates.",
                    "Loopback or private addresses reflect egress host network.",
                ],
            )
            asn_item = EvidenceItem(
                signal="asn",
                value=asn,
                category=ProvenanceCategory.EXTERNALLY_INFERRED,
                observed_at=now,
                freshness_seconds=0.0 if not cached else 3600.0,
                validation_status=ValidationStatus.VALIDATED if asn != "Unavailable" else ValidationStatus.UNVALIDATED,
                validation_method=f"resolver:{source}",
                limitations=[
                    "BGP Autonomous System Number; covers large distributed subnets.",
                ],
            )
            return country_item, asn_item

        except Exception as error:
            return (
                EvidenceItem(
                    signal="country",
                    value="Unavailable",
                    category=ProvenanceCategory.UNAVAILABLE,
                    observed_at=now,
                    validation_status=ValidationStatus.FAILED,
                    validation_method=f"lookup_failed:{type(error).__name__}",
                    limitations=["External lookup failed due to network timeout or error."],
                ),
                EvidenceItem(
                    signal="asn",
                    value="Unavailable",
                    category=ProvenanceCategory.UNAVAILABLE,
                    observed_at=now,
                    validation_status=ValidationStatus.FAILED,
                    validation_method=f"lookup_failed:{type(error).__name__}",
                    limitations=["External lookup failed due to network timeout or error."],
                ),
            )
