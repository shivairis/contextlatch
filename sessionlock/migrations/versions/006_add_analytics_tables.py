"""Add Analytics & Metrics Tables

Revision ID: 006
Revises: 005
Create Date: 2024-11-14

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '006'
down_revision: Union[str, None] = '005'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Aggregated metrics table
    op.create_table(
        'aggregated_metrics',
        sa.Column('metric_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=True),
        sa.Column('metric_name', sa.String(128), nullable=False),
        sa.Column('dimension', sa.String(64), nullable=True),
        sa.Column('dimension_value', sa.String(128), nullable=True),
        sa.Column('period', sa.String(16), nullable=False),
        sa.Column('period_start', sa.DateTime(timezone=True), nullable=False),
        sa.Column('period_end', sa.DateTime(timezone=True), nullable=False),
        sa.Column('value', sa.Float(), nullable=False),
        sa.Column('count', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('min_value', sa.Float(), nullable=True),
        sa.Column('max_value', sa.Float(), nullable=True),
        sa.Column('sum_value', sa.Float(), nullable=True),
        sa.Column('metadata', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('metric_id'),
    )

    op.create_index('idx_metrics_org_id', 'aggregated_metrics', ['org_id'])
    op.create_index('idx_metrics_name', 'aggregated_metrics', ['metric_name'])
    op.create_index('idx_metrics_period', 'aggregated_metrics', ['period'])
    op.create_index('idx_metrics_period_start', 'aggregated_metrics', ['period_start'])

    # Session analytics table
    op.create_table(
        'session_analytics',
        sa.Column('analytics_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=True),
        sa.Column('date', sa.Date(), nullable=False),
        sa.Column('total_sessions', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('active_sessions', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('new_sessions', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('revoked_sessions', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('step_up_sessions', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('restricted_sessions', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('avg_risk_score', sa.Float(), nullable=False, server_default='0.0'),
        sa.Column('max_risk_score', sa.Float(), nullable=False, server_default='0.0'),
        sa.Column('unique_users', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('unique_devices', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('unique_countries', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('webauthn_sessions', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('mfa_sessions', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('top_countries', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('top_asns', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('top_user_agents', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('analytics_id'),
        sa.UniqueConstraint('org_id', 'date', name='uq_org_date_analytics'),
    )

    op.create_index('idx_session_analytics_org_id', 'session_analytics', ['org_id'])
    op.create_index('idx_session_analytics_date', 'session_analytics', ['date'])

    # Risk analytics table
    op.create_table(
        'risk_analytics',
        sa.Column('analytics_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=True),
        sa.Column('date', sa.Date(), nullable=False),
        sa.Column('risk_distribution', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('decision_distribution', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('avg_risk_by_country', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('avg_risk_by_asn', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('avg_risk_by_device', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('top_risk_factors', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('false_positive_rate', sa.Float(), nullable=True),
        sa.Column('false_negative_rate', sa.Float(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('analytics_id'),
        sa.UniqueConstraint('org_id', 'date', name='uq_org_date_risk_analytics'),
    )

    op.create_index('idx_risk_analytics_org_id', 'risk_analytics', ['org_id'])
    op.create_index('idx_risk_analytics_date', 'risk_analytics', ['date'])

    # Device analytics table
    op.create_table(
        'device_analytics',
        sa.Column('analytics_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=True),
        sa.Column('date', sa.Date(), nullable=False),
        sa.Column('total_devices', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('trusted_devices', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('untrusted_devices', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('revoked_devices', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('avg_trust_score', sa.Float(), nullable=False, server_default='0.0'),
        sa.Column('device_types', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('os_distribution', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('browser_distribution', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('analytics_id'),
        sa.UniqueConstraint('org_id', 'date', name='uq_org_date_device_analytics'),
    )

    op.create_index('idx_device_analytics_org_id', 'device_analytics', ['org_id'])
    op.create_index('idx_device_analytics_date', 'device_analytics', ['date'])

    # Compliance analytics table
    op.create_table(
        'compliance_analytics',
        sa.Column('analytics_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=False),
        sa.Column('framework_id', sa.String(64), nullable=False),
        sa.Column('date', sa.Date(), nullable=False),
        sa.Column('overall_score', sa.Float(), nullable=True),
        sa.Column('controls_passed', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('controls_failed', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('controls_pending', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('category_scores', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('open_remediations', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('completed_remediations', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('analytics_id'),
        sa.UniqueConstraint('org_id', 'framework_id', 'date', name='uq_org_framework_date_compliance'),
    )

    op.create_index('idx_compliance_analytics_org_id', 'compliance_analytics', ['org_id'])
    op.create_index('idx_compliance_analytics_framework_id', 'compliance_analytics', ['framework_id'])
    op.create_index('idx_compliance_analytics_date', 'compliance_analytics', ['date'])


def downgrade() -> None:
    op.drop_table('compliance_analytics')
    op.drop_table('device_analytics')
    op.drop_table('risk_analytics')
    op.drop_table('session_analytics')
    op.drop_table('aggregated_metrics')