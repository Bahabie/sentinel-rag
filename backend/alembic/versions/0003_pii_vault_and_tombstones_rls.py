"""Phase 2B PII pseudonymization vault, document tombstones, and atomic active_version RLS schema.

Revision ID: 0003_pii_vault_tombstones_rls
Revises: 0002_ingestion_chunks_rls
Create Date: 2026-12-13 22:30:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from backend.app.core.config import get_settings, quote_pg_identifier

revision: str = "0003_pii_vault_tombstones_rls"
down_revision: str | None = "0002_ingestion_chunks_rls"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

PHASE2B_TENANT_TABLES: tuple[str, ...] = ("pii_vault_entries", "document_tombstones")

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
    """Apply Phase 2B atomic active_version columns, FORCE RLS tables, and erasure function."""
    app_role_ident = quote_pg_identifier(get_settings().expected_app_db_user)

    # 1. Extend documents with atomic active_version pointers, 'deleted' status, and live-only UQ
    op.add_column(
        "documents",
        sa.Column("active_version_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "documents",
        sa.Column("active_version_num", sa.Integer(), nullable=True),
    )
    op.create_foreign_key(
        "fk_documents_active_version",
        "documents",
        "document_versions",
        ["tenant_id", "id", "active_version_id"],
        ["tenant_id", "document_id", "id"],
        ondelete="RESTRICT",
    )
    op.drop_constraint("ck_documents_status", "documents", type_="check")
    op.create_check_constraint(
        "ck_documents_status",
        "documents",
        "status IN ('pending', 'processing', 'ready', 'failed', 'deleted')",
    )
    op.create_check_constraint(
        "ck_documents_active_version_pair",
        "documents",
        "(active_version_id IS NULL) = (active_version_num IS NULL)",
    )
    op.create_check_constraint(
        "ck_documents_active_version_positive",
        "documents",
        "active_version_num IS NULL OR active_version_num >= 1",
    )
    op.create_check_constraint(
        "ck_documents_deleted_no_active_version",
        "documents",
        "status <> 'deleted' OR (active_version_id IS NULL AND active_version_num IS NULL)",
    )
    op.drop_constraint("uq_documents_tenant_sha256", "documents", type_="unique")
    op.create_index(
        "uq_documents_tenant_sha256_live",
        "documents",
        ["tenant_id", "content_sha256"],
        unique=True,
        postgresql_where=sa.text("status <> 'deleted'"),
    )

    # 2. Create pii_vault_entries (AES-256-GCM ciphertext only, separated from document_chunks)
    op.create_table(
        "pii_vault_entries",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("document_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("first_seen_version_num", sa.Integer(), nullable=False),
        sa.Column("entity_type", sa.String(length=64), nullable=False),
        sa.Column("placeholder_token", sa.String(length=96), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("key_version", sa.SmallInteger(), nullable=False),
        sa.Column("value_hmac_sha256", sa.CHAR(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_pii_vault_entries"),
        sa.UniqueConstraint(
            "tenant_id",
            "document_id",
            "value_hmac_sha256",
            name="uq_pii_vault_tenant_doc_hmac",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "document_id",
            "placeholder_token",
            name="uq_pii_vault_tenant_doc_token",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_pii_vault_tenant",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["documents.tenant_id", "documents.id"],
            name="fk_pii_vault_document",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "first_seen_version_num >= 1",
            name="ck_pii_vault_first_seen_ver_pos",
        ),
        sa.CheckConstraint(
            "key_version >= 1",
            name="ck_pii_vault_key_version_pos",
        ),
        sa.CheckConstraint(
            "octet_length(nonce) = 12",
            name="ck_pii_vault_nonce_len",
        ),
        sa.CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 4112",
            name="ck_pii_vault_ciphertext_len",
        ),
        sa.CheckConstraint(
            "entity_type ~ '^[A-Z][A-Z0-9_]{1,63}$'",
            name="ck_pii_vault_entity_type_fmt",
        ),
        sa.CheckConstraint(
            r"placeholder_token ~ '^\[[A-Z][A-Z0-9_]{1,63}_[0-9a-f]{16}\]$'",
            name="ck_pii_vault_placeholder_fmt",
        ),
        sa.CheckConstraint(
            "value_hmac_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_pii_vault_hmac_hex",
        ),
    )
    op.create_index(
        "ix_pii_vault_tenant_token",
        "pii_vault_entries",
        ["tenant_id", "placeholder_token"],
        unique=False,
    )
    op.create_index(
        "ix_pii_vault_tenant_hmac",
        "pii_vault_entries",
        ["tenant_id", "value_hmac_sha256"],
        unique=False,
    )
    op.create_index(
        "ix_pii_vault_tenant_doc",
        "pii_vault_entries",
        ["tenant_id", "document_id"],
        unique=False,
    )

    # 3. Create document_tombstones (immutable DOCUMENT_DELETED markers without FK to documents)
    op.create_table(
        "document_tombstones",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("document_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "event_type",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'DOCUMENT_DELETED'"),
        ),
        sa.Column("deleted_version", sa.Integer(), nullable=True),
        sa.Column(
            "deleted_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("deleted_by", sa.String(length=255), nullable=False),
        sa.Column("reason", sa.String(length=64), nullable=False),
        sa.Column("purge_after", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_document_tombstones"),
        sa.UniqueConstraint(
            "tenant_id",
            "document_id",
            name="uq_document_tombstones_tenant_doc",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_document_tombstones_tenant",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "event_type = 'DOCUMENT_DELETED'",
            name="ck_document_tombstones_event_type",
        ),
        sa.CheckConstraint(
            "deleted_version IS NULL OR deleted_version >= 1",
            name="ck_document_tombstones_deleted_ver_pos",
        ),
        sa.CheckConstraint(
            "reason IN ('user_request', 'connector_sync', 'retention_policy', "
            "'gdpr_erasure', 'admin')",
            name="ck_document_tombstones_reason",
        ),
        sa.CheckConstraint(
            "purge_after >= deleted_at",
            name="ck_document_tombstones_purge_window",
        ),
    )
    op.create_index(
        "ix_document_tombstones_tenant_purge_after",
        "document_tombstones",
        ["tenant_id", "purge_after"],
        unique=False,
    )
    op.create_index(
        "ix_document_tombstones_tenant_deleted_at",
        "document_tombstones",
        ["tenant_id", "deleted_at"],
        unique=False,
    )

    for table_name in PHASE2B_TENANT_TABLES:
        _configure_tenant_append_only_rls(table_name, app_role_ident)

    # 4. Dedicated audited GDPR/KVKK vault erasure function (locked search_path, tenant-bound)
    op.execute(
        """
        CREATE FUNCTION public.erase_pii_vault_entries(
            p_document_id uuid,
            p_value_hmac_sha256 char(64),
            p_actor_id varchar(255),
            p_reason varchar(64)
        ) RETURNS integer
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public, pg_temp
        AS $$
        DECLARE
            v_tenant uuid := nullif(pg_catalog.current_setting('app.tenant_id', true), '')::uuid;
            v_deleted integer;
            v_audit_doc_id uuid;
        BEGIN
            IF v_tenant IS NULL OR NOT EXISTS (
                SELECT 1
                FROM public.tenants t
                WHERE t.tenant_id OPERATOR(pg_catalog.=) v_tenant
                  AND t.id OPERATOR(pg_catalog.=) v_tenant
                  AND t.is_active IS TRUE
            ) THEN
                RAISE EXCEPTION
                    'Active app.tenant_id must be bound inside an explicit RLS transaction'
                    USING ERRCODE = '42501';
            END IF;
            IF p_document_id IS NULL AND p_value_hmac_sha256 IS NULL THEN
                RAISE EXCEPTION 'Erasure scope requires p_document_id or p_value_hmac_sha256'
                    USING ERRCODE = '22023';
            END IF;
            IF p_value_hmac_sha256 IS NOT NULL
               AND p_value_hmac_sha256::pg_catalog.text OPERATOR(pg_catalog.!~) '^[0-9a-f]{64}$'
            THEN
                RAISE EXCEPTION 'p_value_hmac_sha256 must be a 64-character lowercase hex digest'
                    USING ERRCODE = '22023';
            END IF;
            IF p_actor_id IS NULL
               OR pg_catalog.btrim(p_actor_id::pg_catalog.text) OPERATOR(pg_catalog.=) ''
            THEN
                RAISE EXCEPTION 'p_actor_id must be non-empty'
                    USING ERRCODE = '22023';
            END IF;
            IF p_reason IS NULL
               OR p_reason::pg_catalog.text OPERATOR(pg_catalog.!~) '^[a-z][a-z0-9_]{2,63}$'
            THEN
                RAISE EXCEPTION 'p_reason must match ^[a-z][a-z0-9_]{2,63}$'
                    USING ERRCODE = '22023';
            END IF;

            DELETE FROM public.pii_vault_entries
             WHERE tenant_id OPERATOR(pg_catalog.=) v_tenant
               AND (p_document_id IS NULL OR document_id OPERATOR(pg_catalog.=) p_document_id)
               AND (
                   p_value_hmac_sha256 IS NULL
                   OR value_hmac_sha256 OPERATOR(pg_catalog.=) p_value_hmac_sha256
               );
            GET DIAGNOSTICS v_deleted = ROW_COUNT;

            IF p_document_id IS NOT NULL AND EXISTS (
                SELECT 1
                FROM public.documents d
                WHERE d.tenant_id OPERATOR(pg_catalog.=) v_tenant
                  AND d.id OPERATOR(pg_catalog.=) p_document_id
            ) THEN
                v_audit_doc_id := p_document_id;
            ELSE
                v_audit_doc_id := NULL;
            END IF;

            INSERT INTO public.audit_logs (
                tenant_id,
                id,
                actor_id,
                action,
                document_id,
                details_json
            )
            VALUES (
                v_tenant,
                pg_catalog.gen_random_uuid(),
                p_actor_id,
                'pii.vault.erase',
                v_audit_doc_id,
                pg_catalog.jsonb_build_object(
                    'decision', 'allow',
                    'reason', p_reason,
                    'deleted_entries', v_deleted,
                    'requested_document_id', p_document_id,
                    'scope', CASE
                        WHEN p_value_hmac_sha256 IS NULL THEN 'document'
                        WHEN p_document_id IS NULL THEN 'subject'
                        ELSE 'document_subject'
                    END
                )
            );
            RETURN v_deleted;
        END;
        $$;
        """
    )
    op.execute(
        "REVOKE ALL ON FUNCTION public.erase_pii_vault_entries(uuid, char, varchar, varchar) "
        "FROM PUBLIC;"
    )
    op.execute(
        "GRANT EXECUTE ON FUNCTION public.erase_pii_vault_entries(uuid, char, varchar, varchar) "
        f"TO {app_role_ident};"
    )


def downgrade() -> None:
    """Drop Phase 2B erasure function, policies, tables, and documents columns in reverse order."""
    op.execute(
        "DROP FUNCTION IF EXISTS public.erase_pii_vault_entries(uuid, char, varchar, varchar);"
    )

    op.execute("DROP POLICY IF EXISTS document_tombstones_tenant_insert ON document_tombstones;")
    op.execute("DROP POLICY IF EXISTS document_tombstones_tenant_select ON document_tombstones;")
    op.execute("DROP POLICY IF EXISTS document_tombstones_owner_isolation ON document_tombstones;")

    op.execute("DROP POLICY IF EXISTS pii_vault_entries_tenant_insert ON pii_vault_entries;")
    op.execute("DROP POLICY IF EXISTS pii_vault_entries_tenant_select ON pii_vault_entries;")
    op.execute("DROP POLICY IF EXISTS pii_vault_entries_owner_isolation ON pii_vault_entries;")

    op.drop_index("ix_document_tombstones_tenant_deleted_at", table_name="document_tombstones")
    op.drop_index("ix_document_tombstones_tenant_purge_after", table_name="document_tombstones")
    op.drop_table("document_tombstones")

    op.drop_index("ix_pii_vault_tenant_doc", table_name="pii_vault_entries")
    op.drop_index("ix_pii_vault_tenant_hmac", table_name="pii_vault_entries")
    op.drop_index("ix_pii_vault_tenant_token", table_name="pii_vault_entries")
    op.drop_table("pii_vault_entries")

    op.drop_index("uq_documents_tenant_sha256_live", table_name="documents")
    # Temporarily relax owner-only FORCE RLS inside this DDL transaction so migration_owner can
    # detach ON DELETE RESTRICT references and purge soft-deleted documents across all tenants
    # before restoring the pre-0003 unconditional (tenant_id, content_sha256) unique constraint.
    for rls_tbl in ("audit_logs", "document_chunks", "document_versions", "documents"):
        op.execute(f"ALTER TABLE {rls_tbl} NO FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        UPDATE documents
           SET active_version_id = NULL,
               active_version_num = NULL
         WHERE status = 'deleted';
        """
    )
    op.execute(
        """
        UPDATE documents AS child
           SET parent_id = NULL
          FROM documents AS deleted_parent
         WHERE child.tenant_id = deleted_parent.tenant_id
           AND child.parent_id = deleted_parent.id
           AND deleted_parent.status = 'deleted';
        """
    )
    op.execute(
        """
        UPDATE audit_logs AS al
           SET document_id = NULL
          FROM documents AS deleted_doc
         WHERE al.tenant_id = deleted_doc.tenant_id
           AND al.document_id = deleted_doc.id
           AND deleted_doc.status = 'deleted';
        """
    )
    op.execute(
        """
        DELETE FROM document_chunks AS dc
         USING documents AS deleted_doc
         WHERE dc.tenant_id = deleted_doc.tenant_id
           AND dc.document_id = deleted_doc.id
           AND deleted_doc.status = 'deleted'
           AND dc.chunk_level = 'child';
        """
    )
    op.execute(
        """
        DELETE FROM document_chunks AS dc
         USING documents AS deleted_doc
         WHERE dc.tenant_id = deleted_doc.tenant_id
           AND dc.document_id = deleted_doc.id
           AND deleted_doc.status = 'deleted'
           AND dc.chunk_level = 'parent';
        """
    )
    op.execute(
        """
        DELETE FROM document_versions AS dv
         USING documents AS deleted_doc
         WHERE dv.tenant_id = deleted_doc.tenant_id
           AND dv.document_id = deleted_doc.id
           AND deleted_doc.status = 'deleted';
        """
    )
    op.execute("DELETE FROM documents WHERE status = 'deleted';")
    for rls_tbl in ("documents", "document_versions", "document_chunks", "audit_logs"):
        op.execute(f"ALTER TABLE {rls_tbl} FORCE ROW LEVEL SECURITY;")
    op.create_unique_constraint(
        "uq_documents_tenant_sha256",
        "documents",
        ["tenant_id", "content_sha256"],
    )
    op.drop_constraint("ck_documents_deleted_no_active_version", "documents", type_="check")
    op.drop_constraint("ck_documents_active_version_positive", "documents", type_="check")
    op.drop_constraint("ck_documents_active_version_pair", "documents", type_="check")
    op.drop_constraint("ck_documents_status", "documents", type_="check")
    op.create_check_constraint(
        "ck_documents_status",
        "documents",
        "status IN ('pending', 'processing', 'ready', 'failed')",
    )
    op.drop_constraint("fk_documents_active_version", "documents", type_="foreignkey")
    op.drop_column("documents", "active_version_num")
    op.drop_column("documents", "active_version_id")
