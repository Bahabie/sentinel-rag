"""Phase 1, 2A & 2B tenant-scoped SQLAlchemy 2.0 models enforcing composite keys."""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    CHAR,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    PrimaryKeyConstraint,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Declarative base for Sentinel RAG relational schema."""


class Tenant(Base):
    """Tenant directory table isolated via self-scoped composite (tenant_id, id) key."""

    __tablename__ = "tenants"

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    slug: Mapped[str] = mapped_column(String(128), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        server_default=text("true"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "id", name="pk_tenants"),
        UniqueConstraint("tenant_id", name="uq_tenants_tenant_id"),
        CheckConstraint("tenant_id = id", name="ck_tenants_self_id"),
        UniqueConstraint("tenant_id", "slug", name="uq_tenants_tenant_slug"),
        Index("ix_tenants_tenant_created_at", "tenant_id", "created_at"),
    )


class Document(Base):
    """Tenant-scoped document registry with atomic active_version pointer and intra-tenant dedup."""

    __tablename__ = "documents"

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    parent_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    active_version_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    active_version_num: Mapped[int | None] = mapped_column(Integer, nullable=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    source_uri: Mapped[str] = mapped_column(Text, nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    mime_type: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        server_default=text("'pending'"),
    )
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
    )
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    @property
    def active_version(self) -> int | None:
        """Return currently published version number (None until atomic publish or after delete)."""
        return self.active_version_num

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "id", name="pk_documents"),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_documents_tenant",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "parent_id"],
            ["documents.tenant_id", "documents.id"],
            name="fk_documents_parent",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "id", "active_version_id"],
            [
                "document_versions.tenant_id",
                "document_versions.document_id",
                "document_versions.id",
            ],
            name="fk_documents_active_version",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "parent_id IS NULL OR parent_id <> id",
            name="ck_documents_no_self_parent",
        ),
        CheckConstraint(
            "status IN ('pending', 'processing', 'ready', 'failed', 'deleted')",
            name="ck_documents_status",
        ),
        CheckConstraint(
            "(active_version_id IS NULL) = (active_version_num IS NULL)",
            name="ck_documents_active_version_pair",
        ),
        CheckConstraint(
            "active_version_num IS NULL OR active_version_num >= 1",
            name="ck_documents_active_version_positive",
        ),
        CheckConstraint(
            "status <> 'deleted' OR (active_version_id IS NULL AND active_version_num IS NULL)",
            name="ck_documents_deleted_no_active_version",
        ),
        Index(
            "uq_documents_tenant_sha256_live",
            "tenant_id",
            "content_sha256",
            unique=True,
            postgresql_where=text("status <> 'deleted'"),
        ),
        Index("ix_documents_tenant_status", "tenant_id", "status"),
        Index("ix_documents_tenant_created_at", "tenant_id", "created_at"),
    )


class AuditLog(Base):
    """Immutable tenant-scoped security and access audit trail."""

    __tablename__ = "audit_logs"

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(255), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    document_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details_json: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "id", name="pk_audit_logs"),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_audit_logs_tenant",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["documents.tenant_id", "documents.id"],
            name="fk_audit_logs_document",
            ondelete="RESTRICT",
        ),
        Index("ix_audit_logs_tenant_created_at", "tenant_id", "created_at"),
        Index("ix_audit_logs_tenant_document_id", "tenant_id", "document_id"),
        Index("ix_audit_logs_tenant_actor_id", "tenant_id", "actor_id"),
    )


class DocumentVersion(Base):
    """Tenant-scoped immutable parse/chunking version snapshot for a document."""

    __tablename__ = "document_versions"

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    document_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    version_num: Mapped[int] = mapped_column(Integer, nullable=False)
    content_sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    parser_name: Mapped[str] = mapped_column(String(64), nullable=False)
    parser_version: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        server_default=text("'pending'"),
    )
    page_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    parse_metadata_json: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "id", name="pk_document_versions"),
        UniqueConstraint(
            "tenant_id",
            "document_id",
            "version_num",
            name="uq_document_versions_tenant_doc_ver",
        ),
        UniqueConstraint(
            "tenant_id",
            "document_id",
            "id",
            name="uq_document_versions_tenant_doc_id",
        ),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_document_versions_tenant",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["documents.tenant_id", "documents.id"],
            name="fk_document_versions_document",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "version_num >= 1",
            name="ck_document_versions_version_num_positive",
        ),
        CheckConstraint(
            "content_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_document_versions_sha256_hex",
        ),
        CheckConstraint(
            "status IN ('pending', 'parsed', 'chunked', 'ready', 'failed')",
            name="ck_document_versions_status",
        ),
        CheckConstraint(
            "page_count IS NULL OR page_count >= 0",
            name="ck_document_versions_page_count",
        ),
        Index(
            "ix_document_versions_tenant_doc_created",
            "tenant_id",
            "document_id",
            "created_at",
        ),
        Index("ix_document_versions_tenant_sha256", "tenant_id", "content_sha256"),
    )


class DocumentChunk(Base):
    """Tenant-scoped hierarchical parent/child chunk with visual grounding BBoxes."""

    __tablename__ = "document_chunks"

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    document_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    version_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    parent_chunk_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    chunk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    chunk_index: Mapped[int] = mapped_column(Integer, nullable=False)
    section_path: Mapped[list[str]] = mapped_column(
        ARRAY(Text),
        nullable=False,
        server_default=text("'{}'::text[]"),
    )
    text_content: Mapped[str] = mapped_column(Text, nullable=False)
    contextual_prefix: Mapped[str | None] = mapped_column(Text, nullable=True)
    token_count: Mapped[int] = mapped_column(Integer, nullable=False)
    content_sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    chunk_fingerprint: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    page_no: Mapped[int | None] = mapped_column(Integer, nullable=True)
    bboxes: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'[]'::jsonb"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "id", name="pk_document_chunks"),
        UniqueConstraint(
            "tenant_id",
            "version_id",
            "chunk_level",
            "chunk_index",
            name="uq_document_chunks_tenant_ver_level_idx",
        ),
        UniqueConstraint(
            "tenant_id",
            "document_id",
            "version_id",
            "id",
            name="uq_document_chunks_tenant_doc_ver_id",
        ),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_document_chunks_tenant",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["documents.tenant_id", "documents.id"],
            name="fk_document_chunks_document",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "document_id", "version_id"],
            [
                "document_versions.tenant_id",
                "document_versions.document_id",
                "document_versions.id",
            ],
            name="fk_document_chunks_version",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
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
        CheckConstraint(
            "parent_chunk_id IS NULL OR parent_chunk_id <> id",
            name="ck_document_chunks_no_self_parent",
        ),
        CheckConstraint(
            "(chunk_level = 'parent' AND parent_chunk_id IS NULL) "
            "OR (chunk_level = 'child' AND parent_chunk_id IS NOT NULL)",
            name="ck_document_chunks_hierarchy",
        ),
        CheckConstraint(
            "chunk_level IN ('parent', 'child')",
            name="ck_document_chunks_level",
        ),
        CheckConstraint(
            "chunk_index >= 0",
            name="ck_document_chunks_index_nonneg",
        ),
        CheckConstraint(
            "token_count >= 0",
            name="ck_document_chunks_token_count_nonneg",
        ),
        CheckConstraint(
            "content_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_document_chunks_sha256_hex",
        ),
        CheckConstraint(
            "chunk_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_document_chunks_fingerprint_hex",
        ),
        CheckConstraint(
            "page_no IS NULL OR page_no >= 1",
            name="ck_document_chunks_page_no_positive",
        ),
        CheckConstraint(
            "jsonb_typeof(bboxes) = 'array'",
            name="ck_document_chunks_bboxes_array",
        ),
        Index("ix_document_chunks_tenant_doc_ver", "tenant_id", "document_id", "version_id"),
        Index("ix_document_chunks_tenant_parent", "tenant_id", "parent_chunk_id"),
        Index("ix_document_chunks_tenant_sha256", "tenant_id", "content_sha256"),
        Index("ix_document_chunks_tenant_fingerprint", "tenant_id", "chunk_fingerprint"),
    )


class PiiVaultEntry(Base):
    """Tenant-scoped reversible pseudonymization mapping storing AES-256-GCM ciphertext only."""

    __tablename__ = "pii_vault_entries"

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    document_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    first_seen_version_num: Mapped[int] = mapped_column(Integer, nullable=False)
    entity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    placeholder_token: Mapped[str] = mapped_column(String(96), nullable=False)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    nonce: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    key_version: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    value_hmac_sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "id", name="pk_pii_vault_entries"),
        UniqueConstraint(
            "tenant_id",
            "document_id",
            "value_hmac_sha256",
            name="uq_pii_vault_tenant_doc_hmac",
        ),
        UniqueConstraint(
            "tenant_id",
            "document_id",
            "placeholder_token",
            name="uq_pii_vault_tenant_doc_token",
        ),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_pii_vault_tenant",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["documents.tenant_id", "documents.id"],
            name="fk_pii_vault_document",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "first_seen_version_num >= 1",
            name="ck_pii_vault_first_seen_ver_pos",
        ),
        CheckConstraint(
            "key_version >= 1",
            name="ck_pii_vault_key_version_pos",
        ),
        CheckConstraint(
            "octet_length(nonce) = 12",
            name="ck_pii_vault_nonce_len",
        ),
        CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 4112",
            name="ck_pii_vault_ciphertext_len",
        ),
        CheckConstraint(
            "entity_type ~ '^[A-Z][A-Z0-9_]{1,63}$'",
            name="ck_pii_vault_entity_type_fmt",
        ),
        CheckConstraint(
            "placeholder_token ~ '^\\[[A-Z][A-Z0-9_]{1,63}_[0-9a-f]{16}\\]$'",
            name="ck_pii_vault_placeholder_fmt",
        ),
        CheckConstraint(
            "value_hmac_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_pii_vault_hmac_hex",
        ),
        Index("ix_pii_vault_tenant_token", "tenant_id", "placeholder_token"),
        Index("ix_pii_vault_tenant_hmac", "tenant_id", "value_hmac_sha256"),
        Index("ix_pii_vault_tenant_doc", "tenant_id", "document_id"),
    )


class DocumentTombstone(Base):
    """Immutable DOCUMENT_DELETED marker blocking delayed or out-of-order resurrection."""

    __tablename__ = "document_tombstones"

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    document_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_type: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        server_default=text("'DOCUMENT_DELETED'"),
    )
    deleted_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    deleted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    deleted_by: Mapped[str] = mapped_column(String(255), nullable=False)
    reason: Mapped[str] = mapped_column(String(64), nullable=False)
    purge_after: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "id", name="pk_document_tombstones"),
        UniqueConstraint(
            "tenant_id",
            "document_id",
            name="uq_document_tombstones_tenant_doc",
        ),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_document_tombstones_tenant",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "event_type = 'DOCUMENT_DELETED'",
            name="ck_document_tombstones_event_type",
        ),
        CheckConstraint(
            "deleted_version IS NULL OR deleted_version >= 1",
            name="ck_document_tombstones_deleted_ver_pos",
        ),
        CheckConstraint(
            "reason IN ('user_request', 'connector_sync', 'retention_policy', "
            "'gdpr_erasure', 'admin')",
            name="ck_document_tombstones_reason",
        ),
        CheckConstraint(
            "purge_after >= deleted_at",
            name="ck_document_tombstones_purge_window",
        ),
        Index("ix_document_tombstones_tenant_purge_after", "tenant_id", "purge_after"),
        Index("ix_document_tombstones_tenant_deleted_at", "tenant_id", "deleted_at"),
    )


class TenantMember(Base):
    """Tenant-scoped member directory supporting 0-ms suspension and admin RBAC/ReBAC."""

    __tablename__ = "tenant_members"

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    user_id: Mapped[str] = mapped_column(String(128), nullable=False)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)
    email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    roles: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        server_default=text("'active'"),
    )
    invited_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "id", name="pk_tenant_members"),
        UniqueConstraint("tenant_id", "user_id", name="uq_tenant_members_tenant_user"),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_tenant_members_tenant",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "user_id ~ '^[A-Za-z0-9._@-]{1,128}$'",
            name="ck_tenant_members_user_id_fmt",
        ),
        CheckConstraint(
            "status IN ('invited', 'active', 'suspended')",
            name="ck_tenant_members_status",
        ),
        CheckConstraint(
            "cardinality(roles) >= 1",
            name="ck_tenant_members_roles_nonempty",
        ),
        Index("ix_tenant_members_tenant_status", "tenant_id", "status"),
    )


class TenantGroup(Base):
    """Tenant-scoped group registry synchronized with OpenFGA group:<tid>/<group_id>."""

    __tablename__ = "tenant_groups"

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    group_id: Mapped[str] = mapped_column(String(128), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "id", name="pk_tenant_groups"),
        UniqueConstraint("tenant_id", "group_id", name="uq_tenant_groups_tenant_group_id"),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_tenant_groups_tenant",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "group_id ~ '^[A-Za-z0-9._-]{1,128}$'",
            name="ck_tenant_groups_group_id_fmt",
        ),
        Index("ix_tenant_groups_tenant_created", "tenant_id", "created_at"),
    )


class TenantGroupMember(Base):
    """Tenant-scoped group membership edge synchronized with OpenFGA member tuples."""

    __tablename__ = "tenant_group_members"

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    group_ref_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    member_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    added_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "id", name="pk_tenant_group_members"),
        UniqueConstraint(
            "tenant_id",
            "group_ref_id",
            "member_id",
            name="uq_tenant_group_members_tenant_group_member",
        ),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_tenant_group_members_tenant",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "group_ref_id"],
            ["tenant_groups.tenant_id", "tenant_groups.id"],
            name="fk_tenant_group_members_group",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "member_id"],
            ["tenant_members.tenant_id", "tenant_members.id"],
            name="fk_tenant_group_members_member",
            ondelete="RESTRICT",
        ),
        Index("ix_tenant_group_members_tenant_member", "tenant_id", "member_id"),
    )


class Conversation(Base):
    """Tenant- and user-scoped persisted conversation header under FORCE RLS."""

    __tablename__ = "conversations"

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    user_id: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "id", name="pk_conversations"),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_conversations_tenant",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "user_id ~ '^[A-Za-z0-9._@-]{1,128}$'",
            name="ck_conversations_user_id_fmt",
        ),
        Index(
            "ix_conversations_tenant_user_updated",
            "tenant_id",
            "user_id",
            "updated_at",
        ),
    )


class ConversationTurnRecord(Base):
    """Immutable PII-scrubbed grounded Q&A turn bound to cited document IDs for ACL re-check."""

    __tablename__ = "conversation_turns"

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    conversation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    user_id: Mapped[str] = mapped_column(String(128), nullable=False)
    turn_index: Mapped[int] = mapped_column(Integer, nullable=False)
    redacted_query: Mapped[str] = mapped_column(Text, nullable=False)
    condensed_query: Mapped[str | None] = mapped_column(Text, nullable=True)
    scrubbed_answer: Mapped[str] = mapped_column(Text, nullable=False)
    cited_document_ids: Mapped[list[UUID]] = mapped_column(
        ARRAY(PG_UUID(as_uuid=True)),
        nullable=False,
        server_default=text("'{}'::uuid[]"),
    )
    citation_snapshot: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'[]'::jsonb"),
    )
    cache_hit: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        server_default=text("false"),
    )
    acl_scope_hash_prefix: Mapped[str | None] = mapped_column(String(32), nullable=True)
    confidence_refused: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        server_default=text("false"),
    )
    spotlighting_applied: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        server_default=text("true"),
    )
    synthesizer_model: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "id", name="pk_conversation_turns"),
        UniqueConstraint(
            "tenant_id",
            "conversation_id",
            "turn_index",
            name="uq_conversation_turns_tenant_conv_idx",
        ),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_conversation_turns_tenant",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["conversations.tenant_id", "conversations.id"],
            name="fk_conversation_turns_conversation",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "turn_index >= 1",
            name="ck_conversation_turns_index_positive",
        ),
        CheckConstraint(
            "user_id ~ '^[A-Za-z0-9._@-]{1,128}$'",
            name="ck_conversation_turns_user_id_fmt",
        ),
        CheckConstraint(
            "jsonb_typeof(citation_snapshot) = 'array'",
            name="ck_conversation_turns_citations_array",
        ),
        Index(
            "ix_conversation_turns_tenant_conv_idx",
            "tenant_id",
            "conversation_id",
            "turn_index",
        ),
        Index(
            "ix_conversation_turns_tenant_user_created",
            "tenant_id",
            "user_id",
            "created_at",
        ),
    )


class TurnFeedback(Base):
    """Per-user thumbs up/down feedback and optional PII-scrubbed comment on a grounded turn."""

    __tablename__ = "turn_feedback"

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    conversation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    turn_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    user_id: Mapped[str] = mapped_column(String(128), nullable=False)
    rating: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    comment: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "id", name="pk_turn_feedback"),
        UniqueConstraint(
            "tenant_id",
            "turn_id",
            "user_id",
            name="uq_turn_feedback_tenant_turn_user",
        ),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_turn_feedback_tenant",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["conversations.tenant_id", "conversations.id"],
            name="fk_turn_feedback_conversation",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "turn_id"],
            ["conversation_turns.tenant_id", "conversation_turns.id"],
            name="fk_turn_feedback_turn",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "rating IN (-1, 1)",
            name="ck_turn_feedback_rating",
        ),
        CheckConstraint(
            "user_id ~ '^[A-Za-z0-9._@-]{1,128}$'",
            name="ck_turn_feedback_user_id_fmt",
        ),
        Index(
            "ix_turn_feedback_tenant_conv",
            "tenant_id",
            "conversation_id",
        ),
    )
