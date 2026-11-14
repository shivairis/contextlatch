"""SessionLock Enterprise Background Tasks"""
import asyncio
import logging
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from celery import shared_task
from sqlalchemy import select, delete, func
from sqlalchemy.ext.asyncio import AsyncSession

from sessionlock.config import get_settings
from sessionlock.storage import get_session_factory, Session, AuditLog, Telemetry, VerifiedVariation
from sessionlock.threat_intel import ThreatIntelManager
from sessionlock.compliance import ComplianceManager
from sessionlock.automl import AutoMLManager
from sessionlock.ensemble_detector import EnsembleDetector
from sessionlock.device_fingerprint import DeviceFingerprintManager
from sessionlock.integrations import SIEMIntegrationManager
from sessionlock.webauthn import WebAuthnManager
from sessionlock.adaptive_policy import AdaptivePolicyManager

logger = logging.getLogger(__name__)
settings = get_settings()


def get_db_session() -> AsyncSession:
    """Get database session for tasks."""
    session_factory = get_session_factory()
    return session_factory()


@shared_task(bind=True, max_retries=3, default_retry_delay=60)
def update_threat_feeds(self) -> Dict[str, Any]:
    """Update all threat intelligence feeds."""
    try:
        manager = ThreatIntelManager()
        result = asyncio.run(manager.update_all_feeds())
        logger.info("threat_feeds_updated", result=result)
        return result
    except Exception as exc:
        logger.error("threat_feeds_update_failed", error=str(exc))
        raise self.retry(exc=exc)


@shared_task(bind=True, max_retries=2, default_retry_delay=300)
def run_compliance_assessments(self) -> Dict[str, Any]:
    """Run scheduled compliance assessments for all organizations."""
    try:
        manager = ComplianceManager()
        result = asyncio.run(manager.run_scheduled_assessments())
        logger.info("compliance_assessments_completed", result=result)
        return result
    except Exception as exc:
        logger.error("compliance_assessments_failed", error=str(exc))
        raise self.retry(exc=exc)


@shared_task(bind=True, max_retries=1, default_retry_delay=3600)
def retrain_ml_models(self) -> Dict[str, Any]:
    """Retrain ML models with latest data."""
    try:
        automl = AutoMLManager()
        detector = EnsembleDetector()
        results = {
            "automl": asyncio.run(automl.retrain_all_pipelines()),
            "ensemble": asyncio.run(detector.retrain()),
        }
        logger.info("ml_models_retrained", results=results)
        return results
    except Exception as exc:
        logger.error("ml_retraining_failed", error=str(exc))
        raise self.retry(exc=exc)


@shared_task(bind=True, max_retries=3, default_retry_delay=60)
def cleanup_expired_sessions(self) -> Dict[str, Any]:
    """Clean up expired and revoked sessions."""
    try:
        session_factory = get_session_factory()
        async def _cleanup():
            async with session_factory() as db:
                # Delete sessions expired more than 30 days ago
                cutoff = datetime.utcnow() - timedelta(days=30)
                result = await db.execute(
                    delete(Session).where(
                        Session.expires_at < cutoff,
                        Session.status.in_(["expired", "revoked"])
                    )
                )
                await db.commit()
                return {"deleted_sessions": result.rowcount}

        result = asyncio.run(_cleanup())
        logger.info("expired_sessions_cleaned", result=result)
        return result
    except Exception as exc:
        logger.error("session_cleanup_failed", error=str(exc))
        raise self.retry(exc=exc)


@shared_task(bind=True, max_retries=2, default_retry_delay=60)
def generate_analytics_aggregations(self) -> Dict[str, Any]:
    """Generate hourly analytics aggregations."""
    try:
        from sessionlock.analytics_api import AnalyticsManager
        manager = AnalyticsManager()
        result = asyncio.run(manager.generate_hourly_aggregations())
        logger.info("analytics_aggregations_generated", result=result)
        return result
    except Exception as exc:
        logger.error("analytics_generation_failed", error=str(exc))
        raise self.retry(exc=exc)


@shared_task(bind=True, max_retries=2, default_retry_delay=60)
def update_device_trust_scores(self) -> Dict[str, Any]:
    """Update device fingerprint trust scores based on recent activity."""
    try:
        manager = DeviceFingerprintManager()
        result = asyncio.run(manager.update_all_trust_scores())
        logger.info("device_trust_scores_updated", result=result)
        return result
    except Exception as exc:
        logger.error("device_trust_update_failed", error=str(exc))
        raise self.retry(exc=exc)


@shared_task(bind=True, max_retries=2, default_retry_delay=60)
def archive_audit_logs(self) -> Dict[str, Any]:
    """Archive old audit logs based on retention policies."""
    try:
        from sessionlock.compliance import AuditArchiver
        archiver = AuditArchiver()
        result = asyncio.run(archiver.archive_old_logs())
        logger.info("audit_logs_archived", result=result)
        return result
    except Exception as exc:
        logger.error("audit_archival_failed", error=str(exc))
        raise self.retry(exc=exc)


@shared_task(bind=True, max_retries=3, default_retry_delay=60)
def process_data_exports(self) -> Dict[str, Any]:
    """Process pending data export requests."""
    try:
        from sessionlock.compliance import DataExportProcessor
        processor = DataExportProcessor()
        result = asyncio.run(processor.process_pending_exports())
        logger.info("data_exports_processed", result=result)
        return result
    except Exception as exc:
        logger.error("data_export_failed", error=str(exc))
        raise self.retry(exc=exc)


@shared_task(bind=True, max_retries=5, default_retry_delay=30)
def retry_failed_webhooks(self) -> Dict[str, Any]:
    """Retry failed webhook deliveries."""
    try:
        manager = SIEMIntegrationManager()
        result = asyncio.run(manager.retry_failed_deliveries())
        logger.info("webhook_retries_completed", result=result)
        return result
    except Exception as exc:
        logger.error("webhook_retry_failed", error=str(exc))
        raise self.retry(exc=exc)


@shared_task(bind=True, max_retries=3, default_retry_delay=30)
def send_pending_notifications(self) -> Dict[str, Any]:
    """Send pending notifications."""
    try:
        from sessionlock.integrations import NotificationManager
        manager = NotificationManager()
        result = asyncio.run(manager.send_pending())
        logger.info("notifications_sent", result=result)
        return result
    except Exception as exc:
        logger.error("notification_send_failed", error=str(exc))
        raise self.retry(exc=exc)


@shared_task(bind=True, max_retries=1)
def evaluate_adaptive_policies(self, org_id: str, user_id: str, context: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate adaptive policies for a specific request."""
    try:
        manager = AdaptivePolicyManager()
        result = asyncio.run(manager.evaluate(org_id, user_id, context))
        return result
    except Exception as exc:
        logger.error("adaptive_policy_evaluation_failed", error=str(exc))
        raise


@shared_task(bind=True, max_retries=1)
def run_automl_pipeline(self, pipeline_id: str) -> Dict[str, Any]:
    """Run a specific AutoML pipeline."""
    try:
        automl = AutoMLManager()
        result = asyncio.run(automl.run_pipeline(pipeline_id))
        logger.info("automl_pipeline_completed", pipeline_id=pipeline_id, result=result)
        return result
    except Exception as exc:
        logger.error("automl_pipeline_failed", pipeline_id=pipeline_id, error=str(exc))
        raise self.retry(exc=exc)


@shared_task(bind=True, max_retries=2, default_retry_delay=60)
def process_webauthn_registration(self, challenge_id: str, credential_data: Dict[str, Any]) -> Dict[str, Any]:
    """Process WebAuthn registration completion."""
    try:
        manager = WebAuthnManager()
        result = asyncio.run(manager.complete_registration(challenge_id, credential_data))
        logger.info("webauthn_registration_processed", challenge_id=challenge_id, result=result)
        return result
    except Exception as exc:
        logger.error("webauthn_registration_failed", challenge_id=challenge_id, error=str(exc))
        raise self.retry(exc=exc)