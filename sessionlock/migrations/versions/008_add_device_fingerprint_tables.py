"""Add Device Fingerprinting Tables

Revision ID: 008
Revises: 007
Create Date: 2024-11-14

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '008'
down_revision: Union[str, None] = '007'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Device fingerprint components table
    op.create_table(
        'device_fingerprint_components',
        sa.Column('component_id', sa.String(64), nullable=False),
        sa.Column('device_id', sa.String(64), nullable=False),
        sa.Column('component_type', sa.String(32), nullable=False),
        sa.Column('component_name', sa.String(64), nullable=False),
        sa.Column('value', sa.Text(), nullable=False),
        sa.Column('value_hash', sa.String(64), nullable=False),
        sa.Column('entropy_bits', sa.Float(), nullable=False, server_default='0.0'),
        sa.Column('stability_score', sa.Float(), nullable=False, server_default='0.0'),
        sa.Column('is_stable', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('seen_count', sa.Integer(), nullable=False, server_default='1'),
        sa.PrimaryKeyConstraint('component_id'),
        sa.ForeignKeyConstraint(['device_id'], ['device_fingerprints.device_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_device_components_device_id', 'device_fingerprint_components', ['device_id'])
    op.create_index('idx_device_components_type', 'device_fingerprint_components', ['component_type'])
    op.create_index('idx_device_components_value_hash', 'device_fingerprint_components', ['value_hash'])

    # Device fingerprint sessions table
    op.create_table(
        'device_fingerprint_sessions',
        sa.Column('fps_id', sa.String(64), nullable=False),
        sa.Column('device_id', sa.String(64), nullable=False),
        sa.Column('session_id', sa.String(64), nullable=False),
        sa.Column('user_id', sa.String(128), nullable=False),
        sa.Column('components_matched', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('components_total', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('match_score', sa.Float(), nullable=False, server_default='0.0'),
        sa.Column('is_new_device', sa.Boolean(), nullable=False, server_default='false'),
        sa.Column('trust_score_before', sa.Integer(), nullable=False, server_default='50'),
        sa.Column('trust_score_after', sa.Integer(), nullable=False, server_default='50'),
        sa.Column('timestamp', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('fps_id'),
        sa.ForeignKeyConstraint(['device_id'], ['device_fingerprints.device_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['session_id'], ['sessions.session_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_fps_device_id', 'device_fingerprint_sessions', ['device_id'])
    op.create_index('idx_fps_session_id', 'device_fingerprint_sessions', ['session_id'])
    op.create_index('idx_fps_timestamp', 'device_fingerprint_sessions', ['timestamp'])

    # Device trust history table
    op.create_table(
        'device_trust_history',
        sa.Column('history_id', sa.String(64), nullable=False),
        sa.Column('device_id', sa.String(64), nullable=False),
        sa.Column('previous_trust_score', sa.Integer(), nullable=False),
        sa.Column('new_trust_score', sa.Integer(), nullable=False),
        sa.Column('change_reason', sa.String(64), nullable=False),
        sa.Column('change_details', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('triggered_by', sa.String(64), nullable=True),
        sa.Column('timestamp', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('history_id'),
        sa.ForeignKeyConstraint(['device_id'], ['device_fingerprints.device_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_trust_history_device_id', 'device_trust_history', ['device_id'])
    op.create_index('idx_trust_history_timestamp', 'device_trust_history', ['timestamp'])

    # Device anomaly detection table
    op.create_table(
        'device_anomalies',
        sa.Column('anomaly_id', sa.String(64), nullable=False),
        sa.Column('device_id', sa.String(64), nullable=False),
        sa.Column('anomaly_type', sa.String(64), nullable=False),
        sa.Column('severity', sa.String(16), nullable=False, server_default='medium'),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('details', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('detected_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('resolved_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('resolution', sa.String(64), nullable=True),
        sa.PrimaryKeyConstraint('anomaly_id'),
        sa.ForeignKeyConstraint(['device_id'], ['device_fingerprints.device_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_device_anomalies_device_id', 'device_anomalies', ['device_id'])
    op.create_index('idx_device_anomalies_type', 'device_anomalies', ['anomaly_type'])
    op.create_index('idx_device_anomalies_detected_at', 'device_anomalies', ['detected_at'])


def downgrade() -> None:
    op.drop_table('device_anomalies')
    op.drop_table('device_trust_history')
    op.drop_table('device_fingerprint_sessions')
    op.drop_table('device_fingerprint_components')