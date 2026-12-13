"""Phase 2A ingestion document_versions and document_chunks FORCE RLS tables.

Revision ID: 0002_ingestion_chunks_rls
Revises: 0001_initial_rls_core
Create Date: 2026-12-13 11:45:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from backend.app.core.config import get_settings, quote_pg_identifier

revision: str = "0002_ingestion_chunks_rls"
down_revision: str | None = "0001_initial_rls_core"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

PHASE2A_TENANT_TABLES: tuple[str, ...] = ("document_versions", "document_chunks")

FAIL_CLOSED_PREDICATE = "tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid"


def _configure_tenant_append_only_rls(table_name: str, app_role_ident: str) -> None:
    """Enable FORCE RLS, revoke public grants, and enforce append-only app_user policies."""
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
    op.execute(f"GRANT SELECT, INSERT ON TABLE {table_name} TO {app_role_ident};")


def upgrade() -> None:
    """Create document_versions and document_chunks with composite keys and FORCE RLS."""
    app_role_ident = quote_pg_identifier(get_settings().expected_app_db_user)

    op.create_table(
        "document_versions",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("document_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version_num", sa.Integer(), nullable=False),
        sa.Column("content_sha256", sa.CHAR(length=64), nullable=False),
        sa.Column("parser_name", sa.String(length=64), nullable=False),
        sa.Column("parser_version", sa.String(length=64), nullable=False),
        sa.Column(
            "status",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'pending'"),
        ),
        sa.Column("page_count", sa.Integer(), nullable=True),
        sa.Column(
            "parse_metadata_json",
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
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_document_versions"),
        sa.UniqueConstraint(
            "tenant_id",
            "document_id",
            "version_num",
            name="uq_document_versions_tenant_doc_ver",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "document_id",
            "id",
            name="uq_document_versions_tenant_doc_id",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_document_versions_tenant",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["documents.tenant_id", "documents.id"],
            name="fk_document_versions_document",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "version_num >= 1",
            name="ck_document_versions_version_num_positive",
        ),
        sa.CheckConstraint(
            "content_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_document_versions_sha256_hex",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'parsed', 'chunked', 'ready', 'failed')",
            name="ck_document_versions_status",
        ),
        sa.CheckConstraint(
            "page_count IS NULL OR page_count >= 0",
            name="ck_document_versions_page_count",
        ),
    )
    op.create_index(
        "ix_document_versions_tenant_doc_created",
        "document_versions",
        ["tenant_id", "document_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_document_versions_tenant_sha256",
        "document_versions",
        ["tenant_id", "content_sha256"],
        unique=False,
    )

    op.create_table(
        "document_chunks",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("document_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("parent_chunk_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("chunk_level", sa.String(length=16), nullable=False),
        sa.Column("chunk_index", sa.Integer(), nullable=False),
        sa.Column(
            "section_path",
            postgresql.ARRAY(sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::text[]"),
        ),
        sa.Column("text_content", sa.Text(), nullable=False),
        sa.Column("contextual_prefix", sa.Text(), nullable=True),
        sa.Column("token_count", sa.Integer(), nullable=False),
        sa.Column("content_sha256", sa.CHAR(length=64), nullable=False),
        sa.Column("chunk_fingerprint", sa.CHAR(length=64), nullable=False),
        sa.Column("page_no", sa.Integer(), nullable=True),
        sa.Column(
            "bboxes",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_document_chunks"),
        sa.UniqueConstraint(
            "tenant_id",
            "version_id",
            "chunk_level",
            "chunk_index",
            name="uq_document_chunks_tenant_ver_level_idx",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "document_id",
            "version_id",
            "id",
            name="uq_document_chunks_tenant_doc_ver_id",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_document_chunks_tenant",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["documents.tenant_id", "documents.id"],
            name="fk_document_chunks_document",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id", "version_id"],
            [
                "document_versions.tenant_id",
                "document_versions.document_id",
                "document_versions.id",
            ],
            name="fk_document_chunks_version",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id", "version_id", "parent_chunk_id"],
            [
                "document_chunks.tenant_id",
                "document_chunks.document_id",
                "document_chunks.version_id",
                "document_chunks.id",
            ],
            name="fk_document_chunks_parent_chunk",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "parent_chunk_id IS NULL OR parent_chunk_id <> id",
            name="ck_document_chunks_no_self_parent",
        ),
        sa.CheckConstraint(
            "(chunk_level = 'parent' AND parent_chunk_id IS NULL) "
            "OR (chunk_level = 'child' AND parent_chunk_id IS NOT NULL)",
            name="ck_document_chunks_hierarchy",
        ),
        sa.CheckConstraint(
            "chunk_level IN ('parent', 'child')",
            name="ck_document_chunks_level",
        ),
        sa.CheckConstraint(
            "chunk_index >= 0",
            name="ck_document_chunks_index_nonneg",
        ),
        sa.CheckConstraint(
            "token_count >= 0",
            name="ck_document_chunks_token_count_nonneg",
        ),
        sa.CheckConstraint(
            "content_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_document_chunks_sha256_hex",
        ),
        sa.CheckConstraint(
            "chunk_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_document_chunks_fingerprint_hex",
        ),
        sa.CheckConstraint(
            "page_no IS NULL OR page_no >= 1",
            name="ck_document_chunks_page_no_positive",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(bboxes) = 'array'",
            name="ck_document_chunks_bboxes_array",
        ),
    )
    op.create_index(
        "ix_document_chunks_tenant_doc_ver",
        "document_chunks",
        ["tenant_id", "document_id", "version_id"],
        unique=False,
    )
    op.create_index(
        "ix_document_chunks_tenant_parent",
        "document_chunks",
        ["tenant_id", "parent_chunk_id"],
        unique=False,
    )
    op.create_index(
        "ix_document_chunks_tenant_sha256",
        "document_chunks",
        ["tenant_id", "content_sha256"],
        unique=False,
    )
    op.create_index(
        "ix_document_chunks_tenant_fingerprint",
        "document_chunks",
        ["tenant_id", "chunk_fingerprint"],
        unique=False,
    )

    for table_name in PHASE2A_TENANT_TABLES:
        _configure_tenant_append_only_rls(table_name, app_role_ident)


def downgrade() -> None:
    """Drop Phase 2A policies, indexes, and tables in reverse dependency order."""
    op.execute("DROP POLICY IF EXISTS document_chunks_tenant_insert ON document_chunks;")
    op.execute("DROP POLICY IF EXISTS document_chunks_tenant_select ON document_chunks;")
    op.execute("DROP POLICY IF EXISTS document_chunks_tenant_isolation ON document_chunks;")
    op.execute("DROP POLICY IF EXISTS document_chunks_owner_isolation ON document_chunks;")

    op.execute("DROP POLICY IF EXISTS document_versions_tenant_insert ON document_versions;")
    op.execute("DROP POLICY IF EXISTS document_versions_tenant_select ON document_versions;")
    op.execute("DROP POLICY IF EXISTS document_versions_tenant_isolation ON document_versions;")
    op.execute("DROP POLICY IF EXISTS document_versions_owner_isolation ON document_versions;")

    op.drop_index("ix_document_chunks_tenant_fingerprint", table_name="document_chunks")
    op.drop_index("ix_document_chunks_tenant_sha256", table_name="document_chunks")
    op.drop_index("ix_document_chunks_tenant_parent", table_name="document_chunks")
    op.drop_index("ix_document_chunks_tenant_doc_ver", table_name="document_chunks")
    op.drop_table("document_chunks")

    op.drop_index("ix_document_versions_tenant_sha256", table_name="document_versions")
    op.drop_index("ix_document_versions_tenant_doc_created", table_name="document_versions")
    op.drop_table("document_versions")
