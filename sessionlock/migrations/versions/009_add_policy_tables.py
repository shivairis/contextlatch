"""Add Adaptive Policy Tables

Revision ID: 009
Revises: 008
Create Date: 2024-11-14

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '009'
down_revision: Union[str, None] = '008'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Policy rules table
    op.create_table(
        'policy_rules',
        sa.Column('rule_id', sa.String(64), nullable=False),
        sa.Column('policy_id', sa.String(64), nullable=False),
        sa.Column('name', sa.String(128), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('condition', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('action', sa.String(32), nullable=False),
        sa.Column('action_params', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('priority', sa.Integer(), nullable=False, server_default='100'),
        sa.Column('is_active', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('rule_id'),
        sa.ForeignKeyConstraint(['policy_id'], ['policies.policy_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_policy_rules_policy_id', 'policy_rules', ['policy_id'])
    op.create_index('idx_policy_rules_priority', 'policy_rules', ['priority'])

    # Policy evaluations table
    op.create_table(
        'policy_evaluations',
        sa.Column('evaluation_id', sa.String(64), nullable=False),
        sa.Column('policy_id', sa.String(64), nullable=False),
        sa.Column('session_id', sa.String(64), nullable=True),
        sa.Column('user_id', sa.String(128), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=False),
        sa.Column('matched_rules', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('decision', sa.String(16), nullable=False),
        sa.Column('risk_score', sa.Float(), nullable=False),
        sa.Column('previous_decision', sa.String(16), nullable=True),
        sa.Column('previous_risk_score', sa.Float(), nullable=True),
        sa.Column('execution_time_ms', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('timestamp', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('evaluation_id'),
        sa.ForeignKeyConstraint(['policy_id'], ['policies.policy_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['session_id'], ['sessions.session_id'], ondelete='SET NULL'),
    )

    op.create_index('idx_policy_evals_policy_id', 'policy_evaluations', ['policy_id'])
    op.create_index('idx_policy_evals_session_id', 'policy_evaluations', ['session_id'])
    op.create_index('idx_policy_evals_timestamp', 'policy_evaluations', ['timestamp'])

    # Policy versions table
    op.create_table(
        'policy_versions',
        sa.Column('version_id', sa.String(64), nullable=False),
        sa.Column('policy_id', sa.String(64), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('rules_snapshot', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('created_by', sa.String(128), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('activated_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('deactivated_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('version_id'),
        sa.ForeignKeyConstraint(['policy_id'], ['policies.policy_id'], ondelete='CASCADE'),
        sa.UniqueConstraint('policy_id', 'version', name='uq_policy_version'),
    )

    op.create_index('idx_policy_versions_policy_id', 'policy_versions', ['policy_id'])

    # Policy AB tests table
    op.create_table(
        'policy_ab_tests',
        sa.Column('test_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=False),
        sa.Column('name', sa.String(128), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('control_policy_id', sa.String(64), nullable=False),
        sa.Column('treatment_policy_id', sa.String(64), nullable=False),
        sa.Column('traffic_split', sa.Float(), nullable=False, server_default='0.5'),
        sa.Column('status', sa.String(16), nullable=False, server_default='draft'),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('ended_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('results', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('winner', sa.String(16), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('test_id'),
        sa.ForeignKeyConstraint(['control_policy_id'], ['policies.policy_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['treatment_policy_id'], ['policies.policy_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_ab_tests_org_id', 'policy_ab_tests', ['org_id'])
    op.create_index('idx_ab_tests_status', 'policy_ab_tests', ['status'])

    # Policy AB test assignments table
    op.create_table(
        'policy_ab_test_assignments',
        sa.Column('assignment_id', sa.String(64), nullable=False),
        sa.Column('test_id', sa.String(64), nullable=False),
        sa.Column('user_id', sa.String(128), nullable=False),
        sa.Column('variant', sa.String(16), nullable=False),
        sa.Column('assigned_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('assignment_id'),
        sa.ForeignKeyConstraint(['test_id'], ['policy_ab_tests.test_id'], ondelete='CASCADE'),
        sa.UniqueConstraint('test_id', 'user_id', name='uq_test_user'),
    )

    op.create_index('idx_ab_assignments_test_id', 'policy_ab_test_assignments', ['test_id'])
    op.create_index('idx_ab_assignments_user_id', 'policy_ab_test_assignments', ['user_id'])


def downgrade() -> None:
    op.drop_table('policy_ab_test_assignments')
    op.drop_table('policy_ab_tests')
    op.drop_table('policy_versions')
    op.drop_table('policy_evaluations')
    op.drop_table('policy_rules')