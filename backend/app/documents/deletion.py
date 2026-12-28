"""Shared atomic DOCUMENT_DELETED tombstones, PII vault purge, and external cleanup service."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4, uuid5

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.db.models import (
    AuditLog,
    Document,
    DocumentTombstone,
    DocumentVersion,
)
from backend.app.db.session import tenant_scoped_session
from backend.app.documents.staging import purge_document_artifact_dir, purge_staging_document_dir
from backend.app.retrieval.qdrant_store import VectorIndexer
from backend.app.security.context import NIL_UUID

DocumentTupleDeleter = Callable[[UUID, UUID], Awaitable[int]]

SENTINEL_TOMBSTONE_NAMESPACE = UUID("91a7f0e4-3d82-4b65-a217-58c9e041d37b")

TombstoneReason = Literal[
    "user_request",
    "connector_sync",
    "retention_policy",
    "gdpr_erasure",
    "admin",
]
ALLOWED_TOMBSTONE_REASONS: frozenset[str] = frozenset(
    {
        "user_request",
        "connector_sync",
        "retention_policy",
        "gdpr_erasure",
        "admin",
    }
)


class IngestionRejectedError(RuntimeError):
    """Base error for permanent fail-closed document lifecycle rejections."""


class DocumentTombstonedError(IngestionRejectedError):
    """Raised when an ingestion job targets a document_id recorded in document_tombstones."""


class VersionPublishError(IngestionRejectedError):
    """Raised when chunk validation or monotonic active_version pointer advancement fails."""


class DuplicateContentError(IngestionRejectedError):
    """Raised when document content violates intra-tenant uq_documents_tenant_sha256_live."""


def _require_valid_uuid(value: object, *, field_name: str) -> UUID:
    if not isinstance(value, UUID):
        msg = f"{field_name} must be a UUID instance, got {type(value).__name__}."
        raise TypeError(msg)
    if value == NIL_UUID:
        msg = f"Nil {field_name} is forbidden in document lifecycle operations."
        raise ValueError(msg)
    return value


def _validate_actor_str(value: object, *, field_name: str = "actor_id", max_len: int = 255) -> str:
    if not isinstance(value, str):
        msg = f"{field_name} must be a str, got {type(value).__name__}."
        raise TypeError(msg)
    cleaned = value.strip()
    if not cleaned or "\x00" in cleaned or len(cleaned) > max_len:
        msg = f"{field_name} must be a non-empty string without null bytes (<= {max_len} chars)."
        raise ValueError(msg)
    return cleaned


def advisory_lock_keys(*, tenant_id: UUID, document_id: UUID) -> tuple[int, int]:
    """Derive deterministic (int4, int4) transaction-scoped advisory lock keys."""
    digest = hashlib.sha256(tenant_id.bytes + document_id.bytes).digest()
    key_hi = int.from_bytes(digest[:4], byteorder="big", signed=True)
    key_lo = int.from_bytes(digest[4:8], byteorder="big", signed=True)
    return key_hi, key_lo


async def acquire_document_lock(
    session: AsyncSession,
    *,
    tenant_id: UUID,
    document_id: UUID,
) -> None:
    """Acquire shared per-(tenant_id, document_id) xact lock serializing ingest and delete."""
    lock_hi, lock_lo = advisory_lock_keys(tenant_id=tenant_id, document_id=document_id)
    await session.execute(
        text("SELECT pg_advisory_xact_lock(:k1, :k2)"),
        {"k1": lock_hi, "k2": lock_lo},
    )


def compute_deterministic_tombstone_id(*, tenant_id: UUID, document_id: UUID) -> UUID:
    """Derive deterministic intra-tenant UUIDv5 primary key for a document tombstone."""
    checked_tenant = _require_valid_uuid(tenant_id, field_name="tenant_id")
    checked_doc = _require_valid_uuid(document_id, field_name="document_id")
    payload = json.dumps(
        {"document_id": str(checked_doc), "tenant_id": str(checked_tenant)},
        separators=(",", ":"),
        sort_keys=True,
    )
    return uuid5(SENTINEL_TOMBSTONE_NAMESPACE, payload)


async def assert_not_tombstoned(
    session: AsyncSession,
    *,
    tenant_id: UUID,
    document_id: UUID,
) -> None:
    """Fail closed with DocumentTombstonedError if a DOCUMENT_DELETED tombstone exists."""
    tombstone_id = await session.scalar(
        select(DocumentTombstone.id)
        .where(
            DocumentTombstone.tenant_id == tenant_id,
            DocumentTombstone.document_id == document_id,
        )
        .limit(1)
    )
    if tombstone_id is not None:
        msg = (
            f"Document {document_id} in tenant {tenant_id} has an active DOCUMENT_DELETED "
            f"tombstone ({tombstone_id}) and cannot be resurrected."
        )
        raise DocumentTombstonedError(msg)


@dataclass(frozen=True, slots=True)
class TombstoneResult:
    """Outcome of recording an immutable DOCUMENT_DELETED tombstone."""

    tenant_id: UUID
    document_id: UUID
    tombstone_id: UUID
    deleted_version: int | None
    already_tombstoned: bool
    vault_entries_erased: int
    purge_after: datetime


class DocumentDeletionService:
    """Executes PgBouncer-safe atomic tombstoning, PII vault purge, and external store cleanup."""

    def __init__(
        self,
        *,
        purge_after_days: int = 30,
        staging_dir: Path | None = None,
        document_artifact_dir: Path | None = None,
        vector_indexer: VectorIndexer | None = None,
        document_tuple_deleter: DocumentTupleDeleter | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> None:
        if purge_after_days < 1:
            raise ValueError("purge_after_days must be >= 1.")
        self._purge_after_days = purge_after_days
        self._staging_dir = staging_dir
        self._document_artifact_dir = document_artifact_dir
        self._vector_indexer = vector_indexer
        self._document_tuple_deleter = document_tuple_deleter
        self._session_factory = session_factory

    @property
    def purge_after_days(self) -> int:
        """Default tombstone retention period in days."""
        return self._purge_after_days

    @property
    def staging_dir(self) -> Path | None:
        """Configured staging root override for artifact purge on deletion."""
        return self._staging_dir

    @property
    def document_artifact_dir(self) -> Path | None:
        """Configured encrypted PDF artifact root override for purge on deletion."""
        return self._document_artifact_dir

    async def purge_external_stores_for_document(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
    ) -> None:
        """Out-of-tx idempotent Qdrant delete FIRST, then OpenFGA tuple purge SECOND.

        Deleting Qdrant points before OpenFGA tuples ensures a transient Qdrant failure
        leaves the owner's ACL tuple intact so the owner can retry deletion idempotently.
        """
        checked_tenant = _require_valid_uuid(tenant_id, field_name="tenant_id")
        checked_doc = _require_valid_uuid(document_id, field_name="document_id")
        errors: list[Exception] = []
        if self._vector_indexer is not None:
            try:
                await self._vector_indexer.delete_document_points(
                    tenant_id=checked_tenant,
                    document_id=checked_doc,
                )
            except Exception as exc:
                errors.append(exc)
        if self._document_tuple_deleter is not None:
            try:
                await self._document_tuple_deleter(checked_tenant, checked_doc)
            except Exception as exc:
                errors.append(exc)
        if len(errors) == 1:
            raise errors[0]
        if errors:
            msg = f"Post-commit external store purge failed for document {checked_doc}."
            raise ExceptionGroup(msg, errors)

    async def delete_document_in_session(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
        document_id: UUID,
        deleted_by: str,
        reason: TombstoneReason = "user_request",
        purge_after_days: int | None = None,
    ) -> TombstoneResult:
        """Record DOCUMENT_DELETED tombstone and erase PII vault rows inside an active RLS tx."""
        checked_tenant = _require_valid_uuid(tenant_id, field_name="tenant_id")
        checked_doc = _require_valid_uuid(document_id, field_name="document_id")
        checked_actor = _validate_actor_str(deleted_by, field_name="deleted_by")
        if reason not in ALLOWED_TOMBSTONE_REASONS:
            allowed_list = sorted(ALLOWED_TOMBSTONE_REASONS)
            msg = f"Invalid tombstone reason {reason!r}; allowed: {allowed_list}."
            raise ValueError(msg)

        retention_days = (
            purge_after_days if purge_after_days is not None else self._purge_after_days
        )
        if retention_days < 1:
            raise ValueError("purge_after_days must be >= 1.")

        await acquire_document_lock(
            session,
            tenant_id=checked_tenant,
            document_id=checked_doc,
        )

        existing_tombstone = await session.scalar(
            select(DocumentTombstone).where(
                DocumentTombstone.tenant_id == checked_tenant,
                DocumentTombstone.document_id == checked_doc,
            )
        )
        if existing_tombstone is not None:
            return TombstoneResult(
                tenant_id=checked_tenant,
                document_id=checked_doc,
                tombstone_id=existing_tombstone.id,
                deleted_version=existing_tombstone.deleted_version,
                already_tombstoned=True,
                vault_entries_erased=0,
                purge_after=existing_tombstone.purge_after,
            )

        doc_row = await session.scalar(
            select(Document)
            .where(
                Document.tenant_id == checked_tenant,
                Document.id == checked_doc,
            )
            .with_for_update()
        )

        deleted_version: int | None = None
        erased_count = 0
        if doc_row is not None:
            deleted_version = doc_row.active_version_num
            if deleted_version is None:
                deleted_version = await session.scalar(
                    select(DocumentVersion.version_num)
                    .where(
                        DocumentVersion.tenant_id == checked_tenant,
                        DocumentVersion.document_id == checked_doc,
                    )
                    .order_by(DocumentVersion.version_num.desc())
                    .limit(1)
                )
            doc_row.status = "deleted"
            doc_row.active_version_id = None
            doc_row.active_version_num = None

            erased_count = int(
                (
                    await session.execute(
                        text(
                            "SELECT public.erase_pii_vault_entries("
                            ":doc_id, NULL, :actor_id, 'document_deleted'"
                            ")"
                        ),
                        {"doc_id": checked_doc, "actor_id": checked_actor},
                    )
                ).scalar_one()
            )

        now = datetime.now(tz=UTC)
        purge_after = now + timedelta(days=retention_days)
        tombstone_id = compute_deterministic_tombstone_id(
            tenant_id=checked_tenant,
            document_id=checked_doc,
        )
        session.add(
            DocumentTombstone(
                tenant_id=checked_tenant,
                id=tombstone_id,
                document_id=checked_doc,
                event_type="DOCUMENT_DELETED",
                deleted_version=deleted_version,
                deleted_at=now,
                deleted_by=checked_actor,
                reason=reason,
                purge_after=purge_after,
            )
        )
        session.add(
            AuditLog(
                tenant_id=checked_tenant,
                id=uuid4(),
                actor_id=checked_actor,
                action="document.deleted",
                document_id=doc_row.id if doc_row is not None else None,
                details_json={
                    "decision": "allow",
                    "deleted_document_id": str(checked_doc),
                    "deleted_version": deleted_version,
                    "event_type": "DOCUMENT_DELETED",
                    "purge_after": purge_after.isoformat(),
                    "reason": reason,
                    "vault_entries_erased": erased_count,
                },
            )
        )
        await session.flush()

        return TombstoneResult(
            tenant_id=checked_tenant,
            document_id=checked_doc,
            tombstone_id=tombstone_id,
            deleted_version=deleted_version,
            already_tombstoned=False,
            vault_entries_erased=erased_count,
            purge_after=purge_after,
        )

    async def delete_document(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        deleted_by: str,
        reason: TombstoneReason = "user_request",
        purge_after_days: int | None = None,
        staging_dir: Path | None = None,
        document_artifact_dir: Path | None = None,
    ) -> TombstoneResult:
        """Emit DOCUMENT_DELETED tombstone, clear active_version, and purge vault & artifacts."""
        checked_tenant = _require_valid_uuid(tenant_id, field_name="tenant_id")
        checked_doc = _require_valid_uuid(document_id, field_name="document_id")
        checked_actor = _validate_actor_str(deleted_by, field_name="deleted_by")
        if reason not in ALLOWED_TOMBSTONE_REASONS:
            allowed_list = sorted(ALLOWED_TOMBSTONE_REASONS)
            msg = f"Invalid tombstone reason {reason!r}; allowed: {allowed_list}."
            raise ValueError(msg)

        retention_days = (
            purge_after_days if purge_after_days is not None else self._purge_after_days
        )
        if retention_days < 1:
            raise ValueError("purge_after_days must be >= 1.")

        async with tenant_scoped_session(
            tenant_id=checked_tenant,
            session_factory=self._session_factory,
        ) as session:
            outcome = await self.delete_document_in_session(
                session,
                tenant_id=checked_tenant,
                document_id=checked_doc,
                deleted_by=checked_actor,
                reason=reason,
                purge_after_days=retention_days,
            )

        effective_staging = staging_dir if staging_dir is not None else self._staging_dir
        if effective_staging is not None:
            purge_staging_document_dir(
                tenant_id=checked_tenant,
                document_id=checked_doc,
                root_dir=effective_staging,
            )
        effective_artifacts = (
            document_artifact_dir
            if document_artifact_dir is not None
            else self._document_artifact_dir
        )
        if effective_artifacts is not None:
            purge_document_artifact_dir(
                tenant_id=checked_tenant,
                document_id=checked_doc,
                root_dir=effective_artifacts,
            )
        await self.purge_external_stores_for_document(
            tenant_id=checked_tenant,
            document_id=checked_doc,
        )
        return outcome
