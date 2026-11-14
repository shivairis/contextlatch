"""Initial SessionLock Enterprise Schema

Revision ID: 001
Revises:
Create Date: 2024-11-14

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '001'
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Sessions table
    op.create_table(
        'sessions',
        sa.Column('session_id', sa.String(64), nullable=False),
        sa.Column('user_id', sa.String(128), nullable=False),
        sa.Column('ip_address', postgresql.INET(), nullable=False),
        sa.Column('user_agent', sa.Text(), nullable=False),
        sa.Column('country', sa.String(2), nullable=True),
        sa.Column('asn', sa.String(32), nullable=True),
        sa.Column('tls_fingerprint', sa.String(64), nullable=True),
        sa.Column('risk_score', sa.Float(), nullable=False, server_default='0.0'),
        sa.Column('decision', sa.String(16), nullable=False, server_default='ALLOW'),
        sa.Column('status', sa.String(16), nullable=False, server_default='active'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoke_reason', sa.String(64), nullable=True),
        sa.Column('metadata', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('baseline', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('verified_variations', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.PrimaryKeyConstraint('session_id'),
    )

    op.create_index('idx_sessions_user_id', 'sessions', ['user_id'])
    op.create_index('idx_sessions_status', 'sessions', ['status'])
    op.create_index('idx_sessions_expires_at', 'sessions', ['expires_at'])
    op.create_index('idx_sessions_created_at', 'sessions', ['created_at'])
    op.create_index('idx_sessions_risk_score', 'sessions', ['risk_score'])

    # Session events table
    op.create_table(
        'session_events',
        sa.Column('event_id', sa.String(64), nullable=False),
        sa.Column('session_id', sa.String(64), nullable=False),
        sa.Column('user_id', sa.String(128), nullable=False),
        sa.Column('event_type', sa.String(64), nullable=False),
        sa.Column('timestamp', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('data', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('risk_score', sa.Float(), nullable=False, server_default='0.0'),
        sa.Column('decision', sa.String(16), nullable=False, server_default='ALLOW'),
        sa.PrimaryKeyConstraint('event_id'),
        sa.ForeignKeyConstraint(['session_id'], ['sessions.session_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_events_session_id', 'session_events', ['session_id'])
    op.create_index('idx_events_timestamp', 'session_events', ['timestamp'])
    op.create_index('idx_events_user_id', 'session_events', ['user_id'])

    # Audit logs table
    op.create_table(
        'audit_logs',
        sa.Column('log_id', sa.String(64), nullable=False),
        sa.Column('user_id', sa.String(128), nullable=False),
        sa.Column('action', sa.String(64), nullable=False),
        sa.Column('resource', sa.String(64), nullable=False),
        sa.Column('resource_id', sa.String(64), nullable=True),
        sa.Column('timestamp', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('ip_address', postgresql.INET(), nullable=False),
        sa.Column('user_agent', sa.Text(), nullable=False),
        sa.Column('metadata', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('severity', sa.String(16), nullable=False, server_default='info'),
        sa.PrimaryKeyConstraint('log_id'),
    )

    op.create_index('idx_audit_user_id', 'audit_logs', ['user_id'])
    op.create_index('idx_audit_timestamp', 'audit_logs', ['timestamp'])
    op.create_index('idx_audit_action', 'audit_logs', ['action'])
    op.create_index('idx_audit_severity', 'audit_logs', ['severity'])

    # Telemetry table
    op.create_table(
        'telemetry',
        sa.Column('telemetry_id', sa.String(64), nullable=False),
        sa.Column('session_id', sa.String(64), nullable=False),
        sa.Column('user_id', sa.String(128), nullable=False),
        sa.Column('data', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('timestamp', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('telemetry_id'),
        sa.ForeignKeyConstraint(['session_id'], ['sessions.session_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_telemetry_session_id', 'telemetry', ['session_id'])
    op.create_index('idx_telemetry_timestamp', 'telemetry', ['timestamp'])

    # Verified variations table
    op.create_table(
        'verified_variations',
        sa.Column('variation_id', sa.String(64), nullable=False),
        sa.Column('user_id', sa.String(128), nullable=False),
        sa.Column('signal_name', sa.String(64), nullable=False),
        sa.Column('old_value', sa.Text(), nullable=False),
        sa.Column('new_value', sa.Text(), nullable=False),
        sa.Column('verified_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('last_verified', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('variation_id'),
    )

    op.create_index('idx_variations_user_id', 'verified_variations', ['user_id'])
    op.create_index('idx_variations_signal', 'verified_variations', ['signal_name'])

    # Organizations table (multi-tenant)
    op.create_table(
        'organizations',
        sa.Column('org_id', sa.String(64), nullable=False),
        sa.Column('name', sa.String(128), nullable=False),
        sa.Column('slug', sa.String(64), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('plan', sa.String(32), nullable=False, server_default='starter'),
        sa.Column('settings', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('org_id'),
        sa.UniqueConstraint('slug'),
    )

    op.create_index('idx_orgs_slug', 'organizations', ['slug'])

    # Organization members table
    op.create_table(
        'org_members',
        sa.Column('member_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=False),
        sa.Column('user_id', sa.String(128), nullable=False),
        sa.Column('role', sa.String(32), nullable=False, server_default='member'),
        sa.Column('status', sa.String(16), nullable=False, server_default='active'),
        sa.Column('invited_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('joined_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('member_id'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='CASCADE'),
        sa.UniqueConstraint('org_id', 'user_id', name='uq_org_member'),
    )

    op.create_index('idx_org_members_org_id', 'org_members', ['org_id'])
    op.create_index('idx_org_members_user_id', 'org_members', ['user_id'])

    # API keys table
    op.create_table(
        'api_keys',
        sa.Column('key_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=False),
        sa.Column('name', sa.String(128), nullable=False),
        sa.Column('key_hash', sa.String(128), nullable=False),
        sa.Column('key_prefix', sa.String(16), nullable=False),
        sa.Column('scopes', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('last_used_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('key_id'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_api_keys_org_id', 'api_keys', ['org_id'])
    op.create_index('idx_api_keys_key_hash', 'api_keys', ['key_hash'])

    # WebAuthn credentials table
    op.create_table(
        'webauthn_credentials',
        sa.Column('credential_id', sa.String(128), nullable=False),
        sa.Column('user_id', sa.String(128), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=True),
        sa.Column('public_key', sa.Text(), nullable=False),
        sa.Column('sign_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('aaguid', sa.String(36), nullable=True),
        sa.Column('credential_name', sa.String(128), nullable=True),
        sa.Column('transports', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('attestation_type', sa.String(32), nullable=True),
        sa.Column('last_used_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('credential_id'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='SET NULL'),
    )

    op.create_index('idx_webauthn_user_id', 'webauthn_credentials', ['user_id'])
    op.create_index('idx_webauthn_org_id', 'webauthn_credentials', ['org_id'])

    # Device fingerprints table
    op.create_table(
        'device_fingerprints',
        sa.Column('device_id', sa.String(64), nullable=False),
        sa.Column('user_id', sa.String(128), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=True),
        sa.Column('fingerprint_hash', sa.String(64), nullable=False),
        sa.Column('components', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('trust_score', sa.Integer(), nullable=False, server_default='50'),
        sa.Column('trusted', sa.Boolean(), nullable=False, server_default='false'),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoke_reason', sa.String(64), nullable=True),
        sa.PrimaryKeyConstraint('device_id'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='SET NULL'),
    )

    op.create_index('idx_devices_user_id', 'device_fingerprints', ['user_id'])
    op.create_index('idx_devices_org_id', 'device_fingerprints', ['org_id'])
    op.create_index('idx_devices_fingerprint_hash', 'device_fingerprints', ['fingerprint_hash'])
    op.create_index('idx_devices_trust_score', 'device_fingerprints', ['trust_score'])

    # Threat intelligence indicators table
    op.create_table(
        'threat_indicators',
        sa.Column('indicator_id', sa.String(64), nullable=False),
        sa.Column('feed_id', sa.String(64), nullable=False),
        sa.Column('indicator_type', sa.String(32), nullable=False),
        sa.Column('value', sa.Text(), nullable=False),
        sa.Column('severity', sa.String(16), nullable=False, server_default='medium'),
        sa.Column('confidence', sa.Integer(), nullable=False, server_default='50'),
        sa.Column('tags', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('metadata', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.PrimaryKeyConstraint('indicator_id'),
    )

    op.create_index('idx_threat_feed_id', 'threat_indicators', ['feed_id'])
    op.create_index('idx_threat_type', 'threat_indicators', ['indicator_type'])
    op.create_index('idx_threat_value', 'threat_indicators', ['value'])
    op.create_index('idx_threat_severity', 'threat_indicators', ['severity'])

    # Compliance frameworks table
    op.create_table(
        'compliance_frameworks',
        sa.Column('framework_id', sa.String(64), nullable=False),
        sa.Column('name', sa.String(128), nullable=False),
        sa.Column('version', sa.String(32), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('controls', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('framework_id'),
    )

    # Compliance assessments table
    op.create_table(
        'compliance_assessments',
        sa.Column('assessment_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=False),
        sa.Column('framework_id', sa.String(64), nullable=False),
        sa.Column('status', sa.String(16), nullable=False, server_default='pending'),
        sa.Column('score', sa.Float(), nullable=True),
        sa.Column('findings', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('assessment_id'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['framework_id'], ['compliance_frameworks.framework_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_assessments_org_id', 'compliance_assessments', ['org_id'])
    op.create_index('idx_assessments_framework_id', 'compliance_assessments', ['framework_id'])

    # Policies table
    op.create_table(
        'policies',
        sa.Column('policy_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=False),
        sa.Column('name', sa.String(128), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('rules', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('version', sa.Integer(), nullable=False, server_default='1'),
        sa.Column('is_active', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('policy_id'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_policies_org_id', 'policies', ['org_id'])


def downgrade() -> None:
    # Drop tables in reverse order
    op.drop_table('policies')
    op.drop_table('compliance_assessments')
    op.drop_table('compliance_frameworks')
    op.drop_table('threat_indicators')
    op.drop_table('device_fingerprints')
    op.drop_table('webauthn_credentials')
    op.drop_table('api_keys')
    op.drop_table('org_members')
    op.drop_table('organizations')
    op.drop_table('verified_variations')
    op.drop_table('telemetry')
    op.drop_table('audit_logs')
    op.drop_table('session_events')
    op.drop_table('sessions')