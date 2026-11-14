"""Add Audit Retention & Archival Tables

Revision ID: 010
Revises: 009
Create Date: 2024-11-14

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '010'
down_revision: Union[str, None] = '009'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Audit retention policies table
    op.create_table(
        'audit_retention_policies',
        sa.Column('policy_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=False),
        sa.Column('name', sa.String(128), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('log_types', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('retention_days', sa.Integer(), nullable=False),
        sa.Column('archive_after_days', sa.Integer(), nullable=True),
        sa.Column('archive_storage', sa.String(64), nullable=True),
        sa.Column('compliance_frameworks', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('is_active', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('policy_id'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_retention_org_id', 'audit_retention_policies', ['org_id'])

    # Audit archive table
    op.create_table(
        'audit_archives',
        sa.Column('archive_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=False),
        sa.Column('policy_id', sa.String(64), nullable=False),
        sa.Column('log_type', sa.String(64), nullable=False),
        sa.Column('date_range_start', sa.DateTime(timezone=True), nullable=False),
        sa.Column('date_range_end', sa.DateTime(timezone=True), nullable=False),
        sa.Column('record_count', sa.BigInteger(), nullable=False),
        sa.Column('file_path', sa.String(512), nullable=False),
        sa.Column('file_size_bytes', sa.BigInteger(), nullable=False),
        sa.Column('checksum', sa.String(64), nullable=False),
        sa.Column('compression', sa.String(16), nullable=False, server_default='gzip'),
        sa.Column('encryption', sa.String(32), nullable=True),
        sa.Column('status', sa.String(16), nullable=False, server_default='completed'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('archive_id'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['policy_id'], ['audit_retention_policies.policy_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_archives_org_id', 'audit_archives', ['org_id'])
    op.create_index('idx_archives_policy_id', 'audit_archives', ['policy_id'])
    op.create_index('idx_archives_status', 'audit_archives', ['status'])

    # Audit access logs table
    op.create_table(
        'audit_access_logs',
        sa.Column('access_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=False),
        sa.Column('user_id', sa.String(128), nullable=False),
        sa.Column('resource_type', sa.String(64), nullable=False),
        sa.Column('resource_id', sa.String(64), nullable=True),
        sa.Column('action', sa.String(32), nullable=False),
        sa.Column('ip_address', postgresql.INET(), nullable=False),
        sa.Column('user_agent', sa.Text(), nullable=False),
        sa.Column('success', sa.Boolean(), nullable=False),
        sa.Column('failure_reason', sa.String(128), nullable=True),
        sa.Column('timestamp', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('access_id'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_audit_access_org_id', 'audit_access_logs', ['org_id'])
    op.create_index('idx_audit_access_user_id', 'audit_access_logs', ['user_id'])
    op.create_index('idx_audit_access_timestamp', 'audit_access_logs', ['timestamp'])

    # Data export requests table
    op.create_table(
        'data_export_requests',
        sa.Column('request_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=False),
        sa.Column('user_id', sa.String(128), nullable=False),
        sa.Column('request_type', sa.String(32), nullable=False),
        sa.Column('data_types', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('date_range_start', sa.DateTime(timezone=True), nullable=True),
        sa.Column('date_range_end', sa.DateTime(timezone=True), nullable=True),
        sa.Column('format', sa.String(16), nullable=False, server_default='json'),
        sa.Column('status', sa.String(16), nullable=False, server_default='pending'),
        sa.Column('file_path', sa.String(512), nullable=True),
        sa.Column('file_size_bytes', sa.BigInteger(), nullable=True),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('request_id'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_data_export_org_id', 'data_export_requests', ['org_id'])
    op.create_index('idx_data_export_user_id', 'data_export_requests', ['user_id'])
    op.create_index('idx_data_export_status', 'data_export_requests', ['status'])


def downgrade() -> None:
    op.drop_table('data_export_requests')
    op.drop_table('audit_access_logs')
    op.drop_table('audit_archives')
    op.drop_table('audit_retention_policies')