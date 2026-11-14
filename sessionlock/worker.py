"""SessionLock Enterprise Celery Worker"""
import os
from celery import Celery
from celery.schedules import crontab

# Set default settings module
os.environ.setdefault("SESSIONLOCK_ENV", "production")

from sessionlock.config import get_settings

settings = get_settings()

# Create Celery app
celery_app = Celery(
    "sessionlock",
    broker=settings.redis_url,
    backend=settings.redis_url,
    include=[
        "sessionlock.tasks",
    ],
)

# Celery configuration
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_time_limit=3600,
    task_soft_time_limit=3000,
    worker_prefetch_multiplier=4,
    worker_max_tasks_per_child=1000,
    result_expires=86400,
    beat_schedule={
        # Threat intelligence feed updates (every hour)
        "update-threat-feeds": {
            "task": "sessionlock.tasks.update_threat_feeds",
            "schedule": crontab(minute=0, hour="*"),
        },
        # Compliance assessment scheduler (daily at 2 AM)
        "run-compliance-assessments": {
            "task": "sessionlock.tasks.run_compliance_assessments",
            "schedule": crontab(minute=0, hour=2),
        },
        # ML model retraining (weekly on Sunday at 3 AM)
        "retrain-ml-models": {
            "task": "sessionlock.tasks.retrain_ml_models",
            "schedule": crontab(minute=0, hour=3, day_of_week=0),
        },
        # Cleanup expired sessions (every 6 hours)
        "cleanup-expired-sessions": {
            "task": "sessionlock.tasks.cleanup_expired_sessions",
            "schedule": crontab(minute=0, hour="*/6"),
        },
        # Generate analytics aggregations (every hour)
        "generate-analytics": {
            "task": "sessionlock.tasks.generate_analytics_aggregations",
            "schedule": crontab(minute=15, hour="*"),
        },
        # Device fingerprint trust score updates (daily at 4 AM)
        "update-device-trust-scores": {
            "task": "sessionlock.tasks.update_device_trust_scores",
            "schedule": crontab(minute=0, hour=4),
        },
        # Audit log archival (daily at 1 AM)
        "archive-audit-logs": {
            "task": "sessionlock.tasks.archive_audit_logs",
            "schedule": crontab(minute=0, hour=1),
        },
        # Data export processing (every 30 minutes)
        "process-data-exports": {
            "task": "sessionlock.tasks.process_data_exports",
            "schedule": crontab(minute="*/30"),
        },
        # Webhook delivery retries (every 5 minutes)
        "retry-webhook-deliveries": {
            "task": "sessionlock.tasks.retry_failed_webhooks",
            "schedule": crontab(minute="*/5"),
        },
        # Notification sending (every minute)
        "send-pending-notifications": {
            "task": "sessionlock.tasks.send_pending_notifications",
            "schedule": crontab(minute="*"),
        },
    },
)

# Auto-discover tasks
celery_app.autodiscover_tasks(["sessionlock.tasks"])


@celery_app.task(bind=True, ignore_result=True)
def debug_task(self):
    """Debug task for testing Celery."""
    print(f"Request: {self.request!r}")


if __name__ == "__main__":
    celery_app.start()