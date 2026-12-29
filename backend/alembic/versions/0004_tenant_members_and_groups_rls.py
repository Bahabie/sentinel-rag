"""Tenant members, groups, and group membership edges with composite keys and FORCE RLS.

Revision ID: 0004_tenant_members_groups_rls
Revises: 0003_pii_vault_tombstones_rls
Create Date: 2026-12-29 15:20:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from backend.app.core.config import get_settings, quote_pg_identifier

revision: str = "0004_tenant_members_groups_rls"
down_revision: str | None = "0003_pii_vault_tombstones_rls"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

FAIL_CLOSED_PREDICATE = "tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid"


def _enable_base_rls_and_owner_policy(table_name: str, app_role_ident: str) -> None:
    """Enable FORCE RLS, revoke default grants, and bind fail-closed owner policy."""
    op.execute(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY;")
    op.execute(f"ALTER TABLE {table_name} FORCE ROW LEVEL SECURITY;")
    op.execute(f"REVOKE ALL ON TABLE {table_name} FROM PUBLIC;")
    op.execute(f"REVOKE ALL ON TABLE {table_name} FROM {app_role_ident};")
    op.execute(
        f"""
        CREATE POLICY {table_name}_owner_isolation ON {table_name}
            AS PERMISSIVE
            FOR ALL
            TO CURRENT_USER
            USING ({FAIL_CLOSED_PREDICATE})
            WITH CHECK ({FAIL_CLOSED_PREDICATE});
        """
    )


def _configure_tenant_crud_rls(table_name: str, app_role_ident: str) -> None:
    """Enable FORCE RLS and grant full tenant-scoped CRUD to app_user."""
    _enable_base_rls_and_owner_policy(table_name, app_role_ident)
    op.execute(
        f"""
        CREATE POLICY {table_name}_tenant_isolation ON {table_name}
            AS PERMISSIVE
            FOR ALL
            TO {app_role_ident}
            USING ({FAIL_CLOSED_PREDICATE})
            WITH CHECK ({FAIL_CLOSED_PREDICATE});
        """
    )
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {table_name} TO {app_role_ident};")


def _configure_edge_table_rls(table_name: str, app_role_ident: str) -> None:
    """Enable FORCE RLS and grant least-privilege SELECT, INSERT, DELETE (no UPDATE)."""
    _enable_base_rls_and_owner_policy(table_name, app_role_ident)
    op.execute(
        f"""
        CREATE POLICY {table_name}_tenant_select ON {table_name}
            AS PERMISSIVE
            FOR SELECT
            TO {app_role_ident}
            USING ({FAIL_CLOSED_PREDICATE});
        """
    )
    op.execute(
        f"""
        CREATE POLICY {table_name}_tenant_insert ON {table_name}
            AS PERMISSIVE
            FOR INSERT
            TO {app_role_ident}
            WITH CHECK ({FAIL_CLOSED_PREDICATE});
        """
    )
    op.execute(
        f"""
        CREATE POLICY {table_name}_tenant_delete ON {table_name}
            AS PERMISSIVE
            FOR DELETE
            TO {app_role_ident}
            USING ({FAIL_CLOSED_PREDICATE});
        """
    )
    op.execute(f"GRANT SELECT, INSERT, DELETE ON TABLE {table_name} TO {app_role_ident};")


def upgrade() -> None:
    """Create tenant_members, tenant_groups, and tenant_group_members with FORCE RLS."""
    app_role_ident = quote_pg_identifier(get_settings().expected_app_db_user)

    op.create_table(
        "tenant_members",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.String(length=128), nullable=False),
        sa.Column("display_name", sa.String(length=255), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=True),
        sa.Column("roles", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column(
            "status",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'active'"),
        ),
        sa.Column("invited_by", sa.String(length=128), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_tenant_members"),
        sa.UniqueConstraint("tenant_id", "user_id", name="uq_tenant_members_tenant_user"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_tenant_members_tenant",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "user_id ~ '^[A-Za-z0-9._@-]{1,128}$'",
            name="ck_tenant_members_user_id_fmt",
        ),
        sa.CheckConstraint(
            "status IN ('invited', 'active', 'suspended')",
            name="ck_tenant_members_status",
        ),
        sa.CheckConstraint(
            "cardinality(roles) >= 1",
            name="ck_tenant_members_roles_nonempty",
        ),
    )
    op.create_index(
        "ix_tenant_members_tenant_status",
        "tenant_members",
        ["tenant_id", "status"],
        unique=False,
    )

    op.create_table(
        "tenant_groups",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("group_id", sa.String(length=128), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("created_by", sa.String(length=128), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_tenant_groups"),
        sa.UniqueConstraint("tenant_id", "group_id", name="uq_tenant_groups_tenant_group_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_tenant_groups_tenant",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "group_id ~ '^[A-Za-z0-9._-]{1,128}$'",
            name="ck_tenant_groups_group_id_fmt",
        ),
    )
    op.create_index(
        "ix_tenant_groups_tenant_created",
        "tenant_groups",
        ["tenant_id", "created_at"],
        unique=False,
    )

    op.create_table(
        "tenant_group_members",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("group_ref_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("member_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("added_by", sa.String(length=128), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_tenant_group_members"),
        sa.UniqueConstraint(
            "tenant_id",
            "group_ref_id",
            "member_id",
            name="uq_tenant_group_members_tenant_group_member",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_tenant_group_members_tenant",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "group_ref_id"],
            ["tenant_groups.tenant_id", "tenant_groups.id"],
            name="fk_tenant_group_members_group",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "member_id"],
            ["tenant_members.tenant_id", "tenant_members.id"],
            name="fk_tenant_group_members_member",
            ondelete="RESTRICT",
        ),
    )
    op.create_index(
        "ix_tenant_group_members_tenant_member",
        "tenant_group_members",
        ["tenant_id", "member_id"],
        unique=False,
    )

    _configure_tenant_crud_rls("tenant_members", app_role_ident)
    _configure_tenant_crud_rls("tenant_groups", app_role_ident)
    _configure_edge_table_rls("tenant_group_members", app_role_ident)


def downgrade() -> None:
    """Drop RLS policies, indexes, and tables in reverse FK dependency order."""
    op.execute("DROP POLICY IF EXISTS tenant_group_members_tenant_delete ON tenant_group_members;")
    op.execute("DROP POLICY IF EXISTS tenant_group_members_tenant_insert ON tenant_group_members;")
    op.execute("DROP POLICY IF EXISTS tenant_group_members_tenant_select ON tenant_group_members;")
    op.execute(
        "DROP POLICY IF EXISTS tenant_group_members_owner_isolation ON tenant_group_members;"
    )

    op.execute("DROP POLICY IF EXISTS tenant_groups_tenant_isolation ON tenant_groups;")
    op.execute("DROP POLICY IF EXISTS tenant_groups_owner_isolation ON tenant_groups;")

    op.execute("DROP POLICY IF EXISTS tenant_members_tenant_isolation ON tenant_members;")
    op.execute("DROP POLICY IF EXISTS tenant_members_owner_isolation ON tenant_members;")

    op.drop_index("ix_tenant_group_members_tenant_member", table_name="tenant_group_members")
    op.drop_table("tenant_group_members")

    op.drop_index("ix_tenant_groups_tenant_created", table_name="tenant_groups")
    op.drop_table("tenant_groups")

    op.drop_index("ix_tenant_members_tenant_status", table_name="tenant_members")
    op.drop_table("tenant_members")
