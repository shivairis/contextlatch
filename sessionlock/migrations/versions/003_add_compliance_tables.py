"""Add Compliance & Governance Tables

Revision ID: 003
Revises: 002
Create Date: 2024-11-14

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '003'
down_revision: Union[str, None] = '002'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Compliance controls table
    op.create_table(
        'compliance_controls',
        sa.Column('control_id', sa.String(64), nullable=False),
        sa.Column('framework_id', sa.String(64), nullable=False),
        sa.Column('control_code', sa.String(32), nullable=False),
        sa.Column('title', sa.String(256), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('requirement', sa.Text(), nullable=True),
        sa.Column('implementation_guidance', sa.Text(), nullable=True),
        sa.Column('testing_procedure', sa.Text(), nullable=True),
        sa.Column('category', sa.String(64), nullable=True),
        sa.Column('priority', sa.String(16), nullable=False, server_default='medium'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('control_id'),
        sa.ForeignKeyConstraint(['framework_id'], ['compliance_frameworks.framework_id'], ondelete='CASCADE'),
        sa.UniqueConstraint('framework_id', 'control_code', name='uq_framework_control'),
    )

    op.create_index('idx_controls_framework_id', 'compliance_controls', ['framework_id'])

    # Compliance evidence table
    op.create_table(
        'compliance_evidence',
        sa.Column('evidence_id', sa.String(64), nullable=False),
        sa.Column('assessment_id', sa.String(64), nullable=False),
        sa.Column('control_id', sa.String(64), nullable=False),
        sa.Column('evidence_type', sa.String(32), nullable=False),
        sa.Column('file_path', sa.String(512), nullable=True),
        sa.Column('content', sa.Text(), nullable=True),
        sa.Column('metadata', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('collected_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('verified_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('verified_by', sa.String(128), nullable=True),
        sa.PrimaryKeyConstraint('evidence_id'),
        sa.ForeignKeyConstraint(['assessment_id'], ['compliance_assessments.assessment_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['control_id'], ['compliance_controls.control_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_evidence_assessment_id', 'compliance_evidence', ['assessment_id'])
    op.create_index('idx_evidence_control_id', 'compliance_evidence', ['control_id'])

    # Compliance remediation actions table
    op.create_table(
        'compliance_remediations',
        sa.Column('remediation_id', sa.String(64), nullable=False),
        sa.Column('assessment_id', sa.String(64), nullable=False),
        sa.Column('control_id', sa.String(64), nullable=False),
        sa.Column('finding_id', sa.String(64), nullable=True),
        sa.Column('title', sa.String(256), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('status', sa.String(16), nullable=False, server_default='open'),
        sa.Column('priority', sa.String(16), nullable=False, server_default='medium'),
        sa.Column('assigned_to', sa.String(128), nullable=True),
        sa.Column('due_date', sa.DateTime(timezone=True), nullable=True),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('resolution', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('remediation_id'),
        sa.ForeignKeyConstraint(['assessment_id'], ['compliance_assessments.assessment_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['control_id'], ['compliance_controls.control_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_remediations_assessment_id', 'compliance_remediations', ['assessment_id'])
    op.create_index('idx_remediations_status', 'compliance_remediations', ['status'])

    # Compliance reports table
    op.create_table(
        'compliance_reports',
        sa.Column('report_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=False),
        sa.Column('framework_id', sa.String(64), nullable=False),
        sa.Column('assessment_id', sa.String(64), nullable=True),
        sa.Column('report_type', sa.String(32), nullable=False),
        sa.Column('title', sa.String(256), nullable=False),
        sa.Column('format', sa.String(16), nullable=False, server_default='pdf'),
        sa.Column('file_path', sa.String(512), nullable=True),
        sa.Column('status', sa.String(16), nullable=False, server_default='generating'),
        sa.Column('generated_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('report_id'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['framework_id'], ['compliance_frameworks.framework_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['assessment_id'], ['compliance_assessments.assessment_id'], ondelete='SET NULL'),
    )

    op.create_index('idx_reports_org_id', 'compliance_reports', ['org_id'])
    op.create_index('idx_reports_framework_id', 'compliance_reports', ['framework_id'])

    # Data residency table
    op.create_table(
        'data_residency',
        sa.Column('residency_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=False),
        sa.Column('region', sa.String(64), nullable=False),
        sa.Column('data_types', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('storage_location', sa.String(256), nullable=False),
        sa.Column('encryption_enabled', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('backup_enabled', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('compliance_frameworks', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('status', sa.String(16), nullable=False, server_default='active'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('residency_id'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_residency_org_id', 'data_residency', ['org_id'])
    op.create_index('idx_residency_region', 'data_residency', ['region'])


def downgrade() -> None:
    op.drop_table('data_residency')
    op.drop_table('compliance_reports')
    op.drop_table('compliance_remediations')
    op.drop_table('compliance_evidence')
    op.drop_table('compliance_controls')