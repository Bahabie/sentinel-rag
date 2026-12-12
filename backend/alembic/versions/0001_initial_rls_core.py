"""Initial Phase 1 zero-trust RLS core tables (tenants, documents, audit_logs).

Revision ID: 0001_initial_rls_core
Revises:
Create Date: 2026-12-12 21:30:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from backend.app.core.config import get_settings, quote_pg_identifier

revision: str = "0001_initial_rls_core"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TENANT_TABLES: tuple[str, ...] = ("tenants", "documents", "audit_logs")

FAIL_CLOSED_PREDICATE = "tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid"


def _enable_base_rls_and_owner_policy(table_name: str, app_role_ident: str) -> None:
    """Enable FORCE RLS, revoke default grants, and bind fail-closed migration_owner policy."""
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


def _configure_least_privilege_rls(app_role_ident: str) -> None:
    """Apply table-specific least-privilege grants and fail-closed RLS policies."""
    for table_name in TENANT_TABLES:
        _enable_base_rls_and_owner_policy(table_name, app_role_ident)

    # 1. tenants: strictly read-only (SELECT) for runtime app_user
    op.execute(
        f"""
        CREATE POLICY tenants_tenant_select ON tenants
            AS PERMISSIVE
            FOR SELECT
            TO {app_role_ident}
            USING ({FAIL_CLOSED_PREDICATE});
        """
    )
    op.execute(f"GRANT SELECT ON TABLE tenants TO {app_role_ident};")

    # 2. documents: full tenant-scoped CRUD for runtime app_user
    op.execute(
        f"""
        CREATE POLICY documents_tenant_isolation ON documents
            AS PERMISSIVE
            FOR ALL
            TO {app_role_ident}
            USING ({FAIL_CLOSED_PREDICATE})
            WITH CHECK ({FAIL_CLOSED_PREDICATE});
        """
    )
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE documents TO {app_role_ident};")

    # 3. audit_logs: strictly append-only (SELECT, INSERT; no UPDATE/DELETE) for runtime app_user
    op.execute(
        f"""
        CREATE POLICY audit_logs_tenant_select ON audit_logs
            AS PERMISSIVE
            FOR SELECT
            TO {app_role_ident}
            USING ({FAIL_CLOSED_PREDICATE});
        """
    )
    op.execute(
        f"""
        CREATE POLICY audit_logs_tenant_insert ON audit_logs
            AS PERMISSIVE
            FOR INSERT
            TO {app_role_ident}
            WITH CHECK ({FAIL_CLOSED_PREDICATE});
        """
    )
    op.execute(f"GRANT SELECT, INSERT ON TABLE audit_logs TO {app_role_ident};")


def upgrade() -> None:
    """Create composite-key tenant tables and enforce mandatory least-privilege FORCE RLS."""
    app_role_ident = quote_pg_identifier(get_settings().expected_app_db_user)

    op.execute(
        f"""
        DO $$
        BEGIN
            IF to_regclass('public.alembic_version') IS NOT NULL THEN
                REVOKE ALL ON TABLE public.alembic_version FROM PUBLIC;
                REVOKE ALL ON TABLE public.alembic_version FROM {app_role_ident};
            END IF;
        END
        $$;
        """
    )

    op.create_table(
        "tenants",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("slug", sa.String(length=128), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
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
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_tenants"),
        sa.UniqueConstraint("tenant_id", name="uq_tenants_tenant_id"),
        sa.CheckConstraint("tenant_id = id", name="ck_tenants_self_id"),
        sa.UniqueConstraint("tenant_id", "slug", name="uq_tenants_tenant_slug"),
    )
    op.create_index(
        "ix_tenants_tenant_created_at",
        "tenants",
        ["tenant_id", "created_at"],
        unique=False,
    )

    op.create_table(
        "documents",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("parent_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("source_uri", sa.Text(), nullable=False),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("mime_type", sa.String(length=128), nullable=False),
        sa.Column(
            "status",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'pending'"),
        ),
        sa.Column(
            "metadata_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("created_by", sa.String(length=255), nullable=False),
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
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_documents"),
        sa.UniqueConstraint("tenant_id", "content_sha256", name="uq_documents_tenant_sha256"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_documents_tenant",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "parent_id"],
            ["documents.tenant_id", "documents.id"],
            name="fk_documents_parent",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "parent_id IS NULL OR parent_id <> id",
            name="ck_documents_no_self_parent",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'processing', 'ready', 'failed')",
            name="ck_documents_status",
        ),
    )
    op.create_index(
        "ix_documents_tenant_status",
        "documents",
        ["tenant_id", "status"],
        unique=False,
    )
    op.create_index(
        "ix_documents_tenant_created_at",
        "documents",
        ["tenant_id", "created_at"],
        unique=False,
    )

    op.create_table(
        "audit_logs",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("actor_id", sa.String(length=255), nullable=False),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("document_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column(
            "details_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_audit_logs"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_audit_logs_tenant",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["documents.tenant_id", "documents.id"],
            name="fk_audit_logs_document",
            ondelete="RESTRICT",
        ),
    )
    op.create_index(
        "ix_audit_logs_tenant_created_at",
        "audit_logs",
        ["tenant_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_audit_logs_tenant_document_id",
        "audit_logs",
        ["tenant_id", "document_id"],
        unique=False,
    )
    op.create_index(
        "ix_audit_logs_tenant_actor_id",
        "audit_logs",
        ["tenant_id", "actor_id"],
        unique=False,
    )

    _configure_least_privilege_rls(app_role_ident)


def downgrade() -> None:
    """Drop policies and tables in reverse dependency order."""
    op.execute("DROP POLICY IF EXISTS audit_logs_tenant_insert ON audit_logs;")
    op.execute("DROP POLICY IF EXISTS audit_logs_tenant_select ON audit_logs;")
    op.execute("DROP POLICY IF EXISTS audit_logs_owner_isolation ON audit_logs;")

    op.execute("DROP POLICY IF EXISTS documents_tenant_isolation ON documents;")
    op.execute("DROP POLICY IF EXISTS documents_owner_isolation ON documents;")

    op.execute("DROP POLICY IF EXISTS tenants_tenant_select ON tenants;")
    op.execute("DROP POLICY IF EXISTS tenants_owner_isolation ON tenants;")

    op.drop_index("ix_audit_logs_tenant_actor_id", table_name="audit_logs")
    op.drop_index("ix_audit_logs_tenant_document_id", table_name="audit_logs")
    op.drop_index("ix_audit_logs_tenant_created_at", table_name="audit_logs")
    op.drop_table("audit_logs")

    op.drop_index("ix_documents_tenant_created_at", table_name="documents")
    op.drop_index("ix_documents_tenant_status", table_name="documents")
    op.drop_table("documents")

    op.drop_index("ix_tenants_tenant_created_at", table_name="tenants")
    op.drop_table("tenants")
