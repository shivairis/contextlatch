"""Add Threat Intelligence Tables

Revision ID: 005
Revises: 004
Create Date: 2024-11-14

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '005'
down_revision: Union[str, None] = '004'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Threat intelligence feeds table
    op.create_table(
        'threat_intel_feeds',
        sa.Column('feed_id', sa.String(64), nullable=False),
        sa.Column('name', sa.String(128), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('url', sa.String(512), nullable=False),
        sa.Column('feed_type', sa.String(32), nullable=False),
        sa.Column('format', sa.String(32), nullable=False),
        sa.Column('auth_config', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('update_interval', sa.Integer(), nullable=False, server_default='3600'),
        sa.Column('is_active', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('last_fetched_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_error', sa.Text(), nullable=True),
        sa.Column('indicator_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('feed_id'),
    )

    op.create_index('idx_threat_feeds_active', 'threat_intel_feeds', ['is_active'])

    # Threat intelligence indicators table (extended)
    op.create_table(
        'threat_intel_indicators',
        sa.Column('indicator_id', sa.String(64), nullable=False),
        sa.Column('feed_id', sa.String(64), nullable=False),
        sa.Column('indicator_type', sa.String(32), nullable=False),
        sa.Column('value', sa.Text(), nullable=False),
        sa.Column('severity', sa.String(16), nullable=False, server_default='medium'),
        sa.Column('confidence', sa.Integer(), nullable=False, server_default='50'),
        sa.Column('tags', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('malware_families', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('threat_actors', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('kill_chain_phases', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('metadata', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.PrimaryKeyConstraint('indicator_id'),
        sa.ForeignKeyConstraint(['feed_id'], ['threat_intel_feeds.feed_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_ti_indicators_feed_id', 'threat_intel_indicators', ['feed_id'])
    op.create_index('idx_ti_indicators_type', 'threat_intel_indicators', ['indicator_type'])
    op.create_index('idx_ti_indicators_value', 'threat_intel_indicators', ['value'])
    op.create_index('idx_ti_indicators_severity', 'threat_intel_indicators', ['severity'])
    op.create_index('idx_ti_indicators_expires_at', 'threat_intel_indicators', ['expires_at'])

    # Threat intelligence matches table
    op.create_table(
        'threat_intel_matches',
        sa.Column('match_id', sa.String(64), nullable=False),
        sa.Column('indicator_id', sa.String(64), nullable=False),
        sa.Column('session_id', sa.String(64), nullable=True),
        sa.Column('user_id', sa.String(128), nullable=True),
        sa.Column('org_id', sa.String(64), nullable=True),
        sa.Column('matched_field', sa.String(64), nullable=False),
        sa.Column('matched_value', sa.Text(), nullable=False),
        sa.Column('action_taken', sa.String(32), nullable=False),
        sa.Column('timestamp', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('match_id'),
        sa.ForeignKeyConstraint(['indicator_id'], ['threat_intel_indicators.indicator_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_ti_matches_indicator_id', 'threat_intel_matches', ['indicator_id'])
    op.create_index('idx_ti_matches_session_id', 'threat_intel_matches', ['session_id'])
    op.create_index('idx_ti_matches_org_id', 'threat_intel_matches', ['org_id'])
    op.create_index('idx_ti_matches_timestamp', 'threat_intel_matches', ['timestamp'])

    # Threat intelligence enrichment table
    op.create_table(
        'threat_intel_enrichment',
        sa.Column('enrichment_id', sa.String(64), nullable=False),
        sa.Column('indicator_id', sa.String(64), nullable=False),
        sa.Column('source', sa.String(64), nullable=False),
        sa.Column('data', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('retrieved_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('enrichment_id'),
        sa.ForeignKeyConstraint(['indicator_id'], ['threat_intel_indicators.indicator_id'], ondelete='CASCADE'),
    )

    op.create_index('idx_ti_enrichment_indicator_id', 'threat_intel_enrichment', ['indicator_id'])


def downgrade() -> None:
    op.drop_table('threat_intel_enrichment')
    op.drop_table('threat_intel_matches')
    op.drop_table('threat_intel_indicators')
    op.drop_table('threat_intel_feeds')