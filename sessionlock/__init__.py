"""ContextLatch — Enterprise Session Security & Continuous Authentication.

International-grade session defense with:
- WebAuthn/Passkey cryptographic device binding
- Multi-tenant organizations with RBAC
- ML ensemble anomaly detection (5 models)
- Behavioral profiling & adaptive baselines
- Threat intelligence (AbuseIPDB, OTX, Tor, VPN)
- Adaptive policies with contextual bandits
- Explainable AI (SHAP, counterfactuals)
- Device fingerprinting (JA3/JA4, Canvas, Audio, Biometrics)
- SIEM/SOAR integrations (Splunk, Elastic, PagerDuty, Slack, Teams, Jira)
- GDPR/SOC2/ISO27001 compliance & audit
- Feature flags, AutoML, Analytics dashboards
"""

import os
import secrets
from typing import Any, Optional

# Storage
from .storage import InMemorySessionStore, SQLiteSessionStore

# Compatibility layer (legacy API)
from .compat import (
    SessionLock,
    FlaskSessionLock,
    ContextLatch,
    FastAPISessionLock,
)

# Geolocation
from .geolocation import MaxMindASNResolver

# WebAuthn / Passkeys
from .webauthn import (
    WebAuthnManager,
    RegisteredCredential,
    RegisteredCredential as WebAuthnCredential,  # Legacy alias
    WebAuthnResult,
    AuthenticatorAttachment,
    UserVerificationRequirement,
    PublicKeyCredentialDescriptor,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialParameters,
    RegistrationChallenge,
    AuthenticationChallenge,
    COSEKey,
    WebAuthnStore,
)

# Multi-tenant
from .multitenant import (
    Organization,
    OrganizationMember,
    APIKey,
    User,
    Role,
    Permission,
    MultiTenantStore,
    TenantContext,
    ROLE_PERMISSIONS,
)

# Compatibility
from .compat import OrganizationManager

# Device Fingerprinting
from .device_fingerprint import (
    DeviceFingerprinter,
    DeviceFingerprint,
    DeviceFingerprintStore,
    TLSFingerprint,
    ClientHints,
    CanvasFingerprint,
    AudioFingerprint,
    BehavioralBiometrics,
)

# Behavioral Profiling
from .ml.behavioral_profiler import (
    BehavioralProfiler,
    BehavioralProfile,
    BehavioralProfileStore,
    create_profiler,
)

# Threat Intelligence
from .threat_intel import (
    ThreatIntelEngine,
    ThreatIndicator,
    IPReputation,
    ThreatCategory,
    ThreatLevel,
    AbuseIPDBProvider,
    AlienVaultOTXProvider,
    CustomFeedProvider,
    TorExitNodeProvider,
    VPNDetectionProvider,
    ThreatIntelProvider,
    create_default_engine,
)

# Adaptive Policy
from .adaptive_policy import (
    AdaptivePolicyEngine,
    PolicyContext,
    ThresholdBandit,
    PolicyAction,
    FeedbackType,
    PolicyDecision,
    FeedbackEvent,
    AdaptivePolicyStore,
    create_adaptive_policy,
)

# Ensemble Detection
from .ensemble_detector import (
    EnsembleAnomalyDetector,
    StatisticalDetector,
    IsolationForestDetector,
    LOFDetector,
    OneClassSVMDetector,
    BaseAnomalyModel,
    ModelResult,
    EnsembleResult,
    create_ensemble_detector,
)

# Explainable AI
from .explainable_ai import (
    FeatureImportance,
    Counterfactual,
    DecisionExplanation,
    SHAPExplainer,
    CounterfactualGenerator,
    NaturalLanguageGenerator,
    ExplainableAIDashboard,
    create_explainer,
)

# AutoML
from .automl import (
    AutoMLPipeline,
    ModelValidator,
    ModelType as AutoMLModelType,
    TrainingConfig,
    ModelMetrics,
    DriftReport,
    TrainingResult,
    create_automl_pipeline,
)

# Analytics
from .analytics_api import (
    AnalyticsEngine,
    AnalyticsAPI,
    AnalyticsQuery,
    TimeSeriesPoint,
    create_analytics_engine,
)

# Integrations
from .integrations import (
    IntegrationManager,
    SecurityEvent,
    EventCategory,
    EventSeverity,
    WebhookIntegration,
    SplunkIntegration,
    ElasticIntegration,
    PagerDutyIntegration,
    SlackIntegration,
    TeamsIntegration,
    JiraIntegration,
    IntegrationBase,
    create_integration_manager,
)

# Configuration
from .config import (
    ConfigManager,
    ConfigStore,
    FeatureFlag,
    ConfigValue,
    Environment,
    ConfigScope,
    SecretsProvider,
    EnvironmentSecretsProvider,
    VaultSecretsProvider,
    AWSSecretsProvider,
    ConfigValidator,
    get_config_manager,
    init_config_manager,
)

# Compliance
from .compliance import (
    ComplianceEngine,
    DataSubject,
    ConsentRecord,
    AuditLogEntry,
    DataProcessingRecord,
    DataSubjectRequest,
    BreachRecord,
    Regulation,
    DataCategory,
    LegalBasis,
    AuditAction,
    DataProtectionImpactAssessment,
    create_compliance_engine,
)

# Anomaly Detection (legacy/simple)
from .anomaly import (
    SessionAnomalyDetector,
    request_features,
)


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
    # Storage
    "SQLiteSessionStore",
    "InMemorySessionStore",
    # WebAuthn / Passkeys
    "WebAuthnManager",
    "RegisteredCredential",
    "WebAuthnCredential",  # Legacy alias
    "WebAuthnResult",
    "AuthenticatorAttachment",
    "UserVerificationRequirement",
    "PublicKeyCredentialDescriptor",
    "AuthenticatorSelectionCriteria",
    "PublicKeyCredentialParameters",
    "RegistrationChallenge",
    "AuthenticationChallenge",
    "COSEKey",
    "WebAuthnStore",
    # Multi-tenant
    "Organization",
    "OrganizationMember",
    "APIKey",
    "User",
    "Role",
    "Permission",
    "MultiTenantStore",
    "TenantContext",
    "ROLE_PERMISSIONS",
    # Device Fingerprinting
    "DeviceFingerprinter",
    "DeviceFingerprint",
    "DeviceFingerprintStore",
    "TLSFingerprint",
    "ClientHints",
    "CanvasFingerprint",
    "AudioFingerprint",
    "BehavioralBiometrics",
    # Behavioral Profiling
    "BehavioralProfiler",
    "BehavioralProfile",
    "BehavioralProfileStore",
    # Threat Intelligence
    "ThreatIntelEngine",
    "ThreatIndicator",
    "IPReputation",
    "ThreatCategory",
    "ThreatLevel",
    "AbuseIPDBProvider",
    "AlienVaultOTXProvider",
    "CustomFeedProvider",
    "TorExitNodeProvider",
    "VPNDetectionProvider",
    "ThreatIntelProvider",
    "create_default_engine",
    # Adaptive Policy
    "AdaptivePolicyEngine",
    "PolicyContext",
    "ThresholdBandit",
    "PolicyAction",
    "FeedbackType",
    "PolicyDecision",
    "FeedbackEvent",
    "AdaptivePolicyStore",
    # Ensemble Detection
    "EnsembleAnomalyDetector",
    "StatisticalDetector",
    "IsolationForestDetector",
    "LOFDetector",
    "OneClassSVMDetector",
    "BaseAnomalyModel",
    "ModelResult",
    "EnsembleResult",
    "create_ensemble_detector",
    # Explainable AI
    "FeatureImportance",
    "Counterfactual",
    "DecisionExplanation",
    "SHAPExplainer",
    "CounterfactualGenerator",
    "NaturalLanguageGenerator",
    "ExplainableAIDashboard",
    # AutoML
    "AutoMLPipeline",
    "ModelValidator",
    "AutoMLModelType",
    "TrainingConfig",
    "ModelMetrics",
    "DriftReport",
    "TrainingResult",
    # Analytics
    "AnalyticsEngine",
    "AnalyticsAPI",
    "AnalyticsQuery",
    "TimeSeriesPoint",
    # Integrations
    "IntegrationManager",
    "SecurityEvent",
    "EventCategory",
    "EventSeverity",
    "WebhookIntegration",
    "SplunkIntegration",
    "ElasticIntegration",
    "PagerDutyIntegration",
    "SlackIntegration",
    "TeamsIntegration",
    "JiraIntegration",
    "IntegrationBase",
    "create_integration_manager",
    # Configuration
    "ConfigManager",
    "ConfigStore",
    "FeatureFlag",
    "ConfigValue",
    "Environment",
    "ConfigScope",
    "SecretsProvider",
    "EnvironmentSecretsProvider",
    "VaultSecretsProvider",
    "AWSSecretsProvider",
    "ConfigValidator",
    "get_config_manager",
    "init_config_manager",
    # Compliance
    "ComplianceEngine",
    "DataSubject",
    "ConsentRecord",
    "AuditLogEntry",
    "DataProcessingRecord",
    "DataSubjectRequest",
    "BreachRecord",
    "Regulation",
    "DataCategory",
    "LegalBasis",
    "AuditAction",
    "DataProtectionImpactAssessment",
    "create_compliance_engine",
    # Geolocation
    "MaxMindASNResolver",
    # Anomaly Detection (legacy/simple)
    "SessionAnomalyDetector",
    "request_features",
    # Compatibility (legacy API)
    "SessionLock",
    "FlaskSessionLock",
    "ContextLatch",
    "FastAPISessionLock",
    "OrganizationManager",
    # Factory functions
    "create_profiler",
    "create_automl_pipeline",
    "create_explainer",
    "create_analytics_engine",
    "create_integration_manager",
    "create_adaptive_policy",
    # Utilities
    "load_or_create_local_secret_key",
]

__version__ = "2.0.0"
__codename__ = "ContextLatch"