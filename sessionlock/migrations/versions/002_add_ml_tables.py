"""Add ML/AI Tables

Revision ID: 002
Revises: 001
Create Date: 2024-11-14

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '002'
down_revision: Union[str, None] = '001'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # ML Models table
    op.create_table(
        'ml_models',
        sa.Column('model_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=True),
        sa.Column('name', sa.String(128), nullable=False),
        sa.Column('model_type', sa.String(32), nullable=False),
        sa.Column('framework', sa.String(32), nullable=False),
        sa.Column('version', sa.String(32), nullable=False),
        sa.Column('model_data', postgresql.BYTEA(), nullable=True),
        sa.Column('model_path', sa.String(256), nullable=True),
        sa.Column('hyperparameters', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('metrics', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('feature_names', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('is_active', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('is_shadow', sa.Boolean(), nullable=False, server_default='false'),
        sa.Column('trained_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('deployed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('model_id'),
    )

    op.create_index('idx_ml_models_org_id', 'ml_models', ['org_id'])
    op.create_index('idx_ml_models_type', 'ml_models', ['model_type'])
    op.create_index('idx_ml_models_active', 'ml_models', ['is_active'])

    # ML Inference logs table
    op.create_table(
        'ml_inferences',
        sa.Column('inference_id', sa.String(64), nullable=False),
        sa.Column('model_id', sa.String(64), nullable=False),
        sa.Column('session_id', sa.String(64), nullable=True),
        sa.Column('user_id', sa.String(128), nullable=True),
        sa.Column('input_features', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('prediction', sa.String(16), nullable=False),
        sa.Column('confidence', sa.Float(), nullable=False),
        sa.Column('shap_values', postgresql.JSONB(), nullable=True),
        sa.Column('latency_ms', sa.Integer(), nullable=False),
        sa.Column('timestamp', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('inference_id'),
        sa.ForeignKeyConstraint(['model_id'], ['ml_models.model_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_inferences_model_id', 'ml_inferences', ['model_id'])
    op.create_index('idx_inferences_session_id', 'ml_inferences', ['session_id'])
    op.create_index('idx_inferences_timestamp', 'ml_inferences', ['timestamp'])

    # AutoML trials table
    op.create_table(
        'automl_trials',
        sa.Column('trial_id', sa.String(64), nullable=False),
        sa.Column('study_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=True),
        sa.Column('parameters', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('metrics', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('status', sa.String(16), nullable=False, server_default='pending'),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('error_message', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('trial_id'),
    )

    op.create_index('idx_automl_study_id', 'automl_trials', ['study_id'])
    op.create_index('idx_automl_status', 'automl_trials', ['status'])

    # Explainability cache table
    op.create_table(
        'explanations',
        sa.Column('explanation_id', sa.String(64), nullable=False),
        sa.Column('model_id', sa.String(64), nullable=False),
        sa.Column('session_id', sa.String(64), nullable=False),
        sa.Column('explanation_type', sa.String(32), nullable=False),
        sa.Column('data', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('explanation_id'),
        sa.ForeignKeyConstraint(['model_id'], ['ml_models.model_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_explanations_model_id', 'explanations', ['model_id'])
    op.create_index('idx_explanations_session_id', 'explanations', ['session_id'])


def downgrade() -> None:
    op.drop_table('explanations')
    op.drop_table('automl_trials')
    op.drop_table('ml_inferences')
    op.drop_table('ml_models')