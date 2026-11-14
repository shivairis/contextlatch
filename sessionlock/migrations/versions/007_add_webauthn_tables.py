"""Add WebAuthn/MFA Tables

Revision ID: 007
Revises: 006
Create Date: 2024-11-14

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '007'
down_revision: Union[str, None] = '006'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # WebAuthn registration challenges table
    op.create_table(
        'webauthn_registration_challenges',
        sa.Column('challenge_id', sa.String(64), nullable=False),
        sa.Column('user_id', sa.String(128), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=True),
        sa.Column('challenge', sa.String(128), nullable=False),
        sa.Column('options', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('challenge_id'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='SET NULL'),
    )

    op.create_index('idx_webauthn_reg_challenges_user_id', 'webauthn_registration_challenges', ['user_id'])
    op.create_index('idx_webauthn_reg_challenges_expires_at', 'webauthn_registration_challenges', ['expires_at'])

    # WebAuthn authentication challenges table
    op.create_table(
        'webauthn_authentication_challenges',
        sa.Column('challenge_id', sa.String(64), nullable=False),
        sa.Column('user_id', sa.String(128), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=True),
        sa.Column('challenge', sa.String(128), nullable=False),
        sa.Column('allowed_credentials', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('challenge_id'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='SET NULL'),
    )

    op.create_index('idx_webauthn_auth_challenges_user_id', 'webauthn_authentication_challenges', ['user_id'])
    op.create_index('idx_webauthn_auth_challenges_expires_at', 'webauthn_authentication_challenges', ['expires_at'])

    # TOTP/MFA secrets table
    op.create_table(
        'mfa_secrets',
        sa.Column('secret_id', sa.String(64), nullable=False),
        sa.Column('user_id', sa.String(128), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=True),
        sa.Column('secret_type', sa.String(16), nullable=False, server_default='totp'),
        sa.Column('secret_encrypted', sa.Text(), nullable=False),
        sa.Column('label', sa.String(128), nullable=True),
        sa.Column('issuer', sa.String(128), nullable=True),
        sa.Column('algorithm', sa.String(16), nullable=False, server_default='SHA1'),
        sa.Column('digits', sa.Integer(), nullable=False, server_default='6'),
        sa.Column('period', sa.Integer(), nullable=False, server_default='30'),
        sa.Column('backup_codes_encrypted', postgresql.JSONB(), nullable=True),
        sa.Column('is_verified', sa.Boolean(), nullable=False, server_default='false'),
        sa.Column('verified_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_used_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('secret_id'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='SET NULL'),
    )

    op.create_index('idx_mfa_secrets_user_id', 'mfa_secrets', ['user_id'])
    op.create_index('idx_mfa_secrets_org_id', 'mfa_secrets', ['org_id'])

    # MFA authentication logs table
    op.create_table(
        'mfa_auth_logs',
        sa.Column('log_id', sa.String(64), nullable=False),
        sa.Column('user_id', sa.String(128), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=True),
        sa.Column('secret_id', sa.String(64), nullable=True),
        sa.Column('method', sa.String(16), nullable=False),
        sa.Column('success', sa.Boolean(), nullable=False),
        sa.Column('ip_address', postgresql.INET(), nullable=False),
        sa.Column('user_agent', sa.Text(), nullable=False),
        sa.Column('failure_reason', sa.String(64), nullable=True),
        sa.Column('timestamp', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('log_id'),
        sa.ForeignKeyConstraint(['secret_id'], ['mfa_secrets.secret_id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='SET NULL'),
    )

    op.create_index('idx_mfa_auth_logs_user_id', 'mfa_auth_logs', ['user_id'])
    op.create_index('idx_mfa_auth_logs_timestamp', 'mfa_auth_logs', ['timestamp'])
    op.create_index('idx_mfa_auth_logs_success', 'mfa_auth_logs', ['success'])


def downgrade() -> None:
    op.drop_table('mfa_auth_logs')
    op.drop_table('mfa_secrets')
    op.drop_table('webauthn_authentication_challenges')
    op.drop_table('webauthn_registration_challenges')