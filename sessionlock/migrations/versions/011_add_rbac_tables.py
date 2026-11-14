"""Add RBAC Tables

Revision ID: 011
Revises: 010
Create Date: 2024-11-14

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '011'
down_revision: Union[str, None] = '010'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Roles table
    op.create_table(
        'roles',
        sa.Column('role_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=False),
        sa.Column('name', sa.String(64), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('permissions', postgresql.JSONB(), nullable=False, server_default='[]'),
        sa.Column('is_system', sa.Boolean(), nullable=False, server_default='false'),
        sa.Column('is_active', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('role_id'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='CASCADE'),
        sa.UniqueConstraint('org_id', 'name', name='uq_org_role_name'),
    )

    op.create_index('idx_roles_org_id', 'roles', ['org_id'])

    # User role assignments table
    op.create_table(
        'user_roles',
        sa.Column('assignment_id', sa.String(64), nullable=False),
        sa.Column('org_id', sa.String(64), nullable=False),
        sa.Column('user_id', sa.String(128), nullable=False),
        sa.Column('role_id', sa.String(64), nullable=False),
        sa.Column('assigned_by', sa.String(128), nullable=False),
        sa.Column('assigned_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('is_active', sa.Boolean(), nullable=False, server_default='true'),
        sa.PrimaryKeyConstraint('assignment_id'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.org_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['role_id'], ['roles.role_id'], ondelete='CASCADE'),
        sa.UniqueConstraint('org_id', 'user_id', 'role_id', name='uq_org_user_role'),
    )

    op.create_index('idx_user_roles_org_id', 'user_roles', ['org_id'])
    op.create_index('idx_user_roles_user_id', 'user_roles', ['user_id'])
    op.create_index('idx_user_roles_role_id', 'user_roles', ['role_id'])

    # Permissions table
    op.create_table(
        'permissions',
        sa.Column('permission_id', sa.String(64), nullable=False),
        sa.Column('name', sa.String(128), nullable=False),
        sa.Column('display_name', sa.String(128), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('category', sa.String(64), nullable=False),
        sa.Column('resource', sa.String(64), nullable=False),
        sa.Column('action', sa.String(32), nullable=False),
        sa.Column('is_system', sa.Boolean(), nullable=False, server_default='true'),
        sa.PrimaryKeyConstraint('permission_id'),
        sa.UniqueConstraint('name'),
    )

    op.create_index('idx_permissions_category', 'permissions', ['category'])
    op.create_index('idx_permissions_resource', 'permissions', ['resource'])

    # Role permissions table
    op.create_table(
        'role_permissions',
        sa.Column('role_id', sa.String(64), nullable=False),
        sa.Column('permission_id', sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint('role_id', 'permission_id'),
        sa.ForeignKeyConstraint(['role_id'], ['roles.role_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['permission_id'], ['permissions.permission_id'], ondelete='CASCADE'),
    )

    # API permissions table
    op.create_table(
        'api_permissions',
        sa.Column('api_permission_id', sa.String(64), nullable=False),
        sa.Column('api_key_id', sa.String(64), nullable=False),
        sa.Column('permission_id', sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint('api_permission_id'),
        sa.ForeignKeyConstraint(['api_key_id'], ['api_keys.key_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['permission_id'], ['permissions.permission_id'], ondelete='CASCADE'),
        sa.UniqueConstraint('api_key_id', 'permission_id', name='uq_api_key_permission'),
    )

    # Insert default permissions
    op.bulk_insert(
        sa.table(
            'permissions',
            sa.column('permission_id', sa.String(64)),
            sa.column('name', sa.String(128)),
            sa.column('display_name', sa.String(128)),
            sa.column('description', sa.Text()),
            sa.column('category', sa.String(64)),
            sa.column('resource', sa.String(64)),
            sa.column('action', sa.String(32)),
            sa.column('is_system', sa.Boolean()),
        ),
        [
            {'permission_id': 'perm_1', 'name': 'sessions.read', 'display_name': 'Read Sessions', 'description': 'View session data', 'category': 'sessions', 'resource': 'sessions', 'action': 'read', 'is_system': True},
            {'permission_id': 'perm_2', 'name': 'sessions.write', 'display_name': 'Manage Sessions', 'description': 'Create, update, revoke sessions', 'category': 'sessions', 'resource': 'sessions', 'action': 'write', 'is_system': True},
            {'permission_id': 'perm_3', 'name': 'analytics.read', 'display_name': 'Read Analytics', 'description': 'View analytics dashboards', 'category': 'analytics', 'resource': 'analytics', 'action': 'read', 'is_system': True},
            {'permission_id': 'perm_4', 'name': 'policies.read', 'display_name': 'Read Policies', 'description': 'View policy configurations', 'category': 'policies', 'resource': 'policies', 'action': 'read', 'is_system': True},
            {'permission_id': 'perm_5', 'name': 'policies.write', 'display_name': 'Manage Policies', 'description': 'Create, update, delete policies', 'category': 'policies', 'resource': 'policies', 'action': 'write', 'is_system': True},
            {'permission_id': 'perm_6', 'name': 'compliance.read', 'display_name': 'Read Compliance', 'description': 'View compliance assessments', 'category': 'compliance', 'resource': 'compliance', 'action': 'read', 'is_system': True},
            {'permission_id': 'perm_7', 'name': 'compliance.write', 'display_name': 'Manage Compliance', 'description': 'Run assessments, manage frameworks', 'category': 'compliance', 'resource': 'compliance', 'action': 'write', 'is_system': True},
            {'permission_id': 'perm_8', 'name': 'threat_intel.read', 'display_name': 'Read Threat Intel', 'description': 'View threat intelligence data', 'category': 'threat_intel', 'resource': 'threat_intel', 'action': 'read', 'is_system': True},
            {'permission_id': 'perm_9', 'name': 'threat_intel.write', 'display_name': 'Manage Threat Intel', 'description': 'Configure feeds, manage indicators', 'category': 'threat_intel', 'resource': 'threat_intel', 'action': 'write', 'is_system': True},
            {'permission_id': 'perm_10', 'name': 'devices.read', 'display_name': 'Read Devices', 'description': 'View device fingerprints', 'category': 'devices', 'resource': 'devices', 'action': 'read', 'is_system': True},
            {'permission_id': 'perm_11', 'name': 'devices.write', 'display_name': 'Manage Devices', 'description': 'Manage device trust, revoke devices', 'category': 'devices', 'resource': 'devices', 'action': 'write', 'is_system': True},
            {'permission_id': 'perm_12', 'name': 'webauthn.read', 'display_name': 'Read WebAuthn', 'description': 'View WebAuthn credentials', 'category': 'webauthn', 'resource': 'webauthn', 'action': 'read', 'is_system': True},
            {'permission_id': 'perm_13', 'name': 'webauthn.write', 'display_name': 'Manage WebAuthn', 'description': 'Register, revoke WebAuthn credentials', 'category': 'webauthn', 'resource': 'webauthn', 'action': 'write', 'is_system': True},
            {'permission_id': 'perm_14', 'name': 'integrations.read', 'display_name': 'Read Integrations', 'description': 'View SIEM/webhook integrations', 'category': 'integrations', 'resource': 'integrations', 'action': 'read', 'is_system': True},
            {'permission_id': 'perm_15', 'name': 'integrations.write', 'display_name': 'Manage Integrations', 'description': 'Configure SIEM/webhook integrations', 'category': 'integrations', 'resource': 'integrations', 'action': 'write', 'is_system': True},
            {'permission_id': 'perm_16', 'name': 'audit.read', 'display_name': 'Read Audit Logs', 'description': 'View audit logs', 'category': 'audit', 'resource': 'audit', 'action': 'read', 'is_system': True},
            {'permission_id': 'perm_17', 'name': 'settings.read', 'display_name': 'Read Settings', 'description': 'View organization settings', 'category': 'settings', 'resource': 'settings', 'action': 'read', 'is_system': True},
            {'permission_id': 'perm_18', 'name': 'settings.write', 'display_name': 'Manage Settings', 'description': 'Update organization settings', 'category': 'settings', 'resource': 'settings', 'action': 'write', 'is_system': True},
            {'permission_id': 'perm_19', 'name': 'members.read', 'display_name': 'Read Members', 'description': 'View organization members', 'category': 'members', 'resource': 'members', 'action': 'read', 'is_system': True},
            {'permission_id': 'perm_20', 'name': 'members.write', 'display_name': 'Manage Members', 'description': 'Invite, remove, update members', 'category': 'members', 'resource': 'members', 'action': 'write', 'is_system': True},
        ]
    )


def downgrade() -> None:
    op.drop_table('api_permissions')
    op.drop_table('role_permissions')
    op.drop_table('permissions')
    op.drop_table('user_roles')
    op.drop_table('roles')