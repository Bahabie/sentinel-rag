"""Core Phase 1 & Phase 2A tenant-scoped SQLAlchemy 2.0 models enforcing composite keys."""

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
    PrimaryKeyConstraint,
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
    """Tenant-scoped document registry with intra-tenant SHA-256 deduplication."""

    __tablename__ = "documents"

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    parent_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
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

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "id", name="pk_documents"),
        UniqueConstraint("tenant_id", "content_sha256", name="uq_documents_tenant_sha256"),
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
        CheckConstraint(
            "parent_id IS NULL OR parent_id <> id",
            name="ck_documents_no_self_parent",
        ),
        CheckConstraint(
            "status IN ('pending', 'processing', 'ready', 'failed')",
            name="ck_documents_status",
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
