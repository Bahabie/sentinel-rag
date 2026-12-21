"""Atomic active_version publishing, DOCUMENT_DELETED tombstones, and Delete Circuit Breaker."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Awaitable, Callable, Collection
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4, uuid5

from sqlalchemy import func, or_, select, text, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.authz.service import purge_document_tuples_ephemeral
from backend.app.db.models import (
    AuditLog,
    Document,
    DocumentChunk,
    DocumentTombstone,
    DocumentVersion,
)
from backend.app.db.session import tenant_scoped_session
from backend.app.retrieval.qdrant_store import EphemeralQdrantVectorIndexer, VectorIndexer
from backend.app.security.context import NIL_UUID
from worker.app.config import (
    WorkerSettings,
    get_worker_settings,
    purge_document_artifact_dir,
    purge_staging_document_dir,
)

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
BreakerRule = Literal["zero_document_drop", "max_fraction_exceeded"]


class IngestionRejectedError(RuntimeError):
    """Base error for permanent fail-closed document lifecycle rejections."""


class DocumentTombstonedError(IngestionRejectedError):
    """Raised when an ingestion job targets a document_id recorded in document_tombstones."""


class VersionPublishError(IngestionRejectedError):
    """Raised when chunk validation or monotonic active_version pointer advancement fails."""


class DeleteCircuitBreakerTrippedError(RuntimeError):
    """Raised when raise_on_trip=True and connector reconciliation exceeds delete thresholds."""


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


def reconcile_advisory_lock_keys(*, tenant_id: UUID, connector_id: str) -> tuple[int, int]:
    """Derive deterministic (int4, int4) xact advisory lock keys for connector reconciliation."""
    digest = hashlib.sha256(
        tenant_id.bytes + b":reconcile:" + connector_id.encode("utf-8")
    ).digest()
    key_hi = int.from_bytes(digest[:4], byteorder="big", signed=True)
    key_lo = int.from_bytes(digest[4:8], byteorder="big", signed=True)
    return key_hi, key_lo


async def acquire_reconcile_lock(
    session: AsyncSession,
    *,
    tenant_id: UUID,
    connector_id: str,
) -> None:
    """Serialize concurrent ReconciliationService runs per (tenant_id, connector_id)."""
    lock_hi, lock_lo = reconcile_advisory_lock_keys(
        tenant_id=tenant_id,
        connector_id=connector_id,
    )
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


async def publish_active_version(
    session: AsyncSession,
    *,
    tenant_id: UUID,
    document_id: UUID,
    version_id: UUID,
    version_num: int,
    expected_parents: int,
    expected_children: int,
) -> None:
    """Verify persisted chunk counts for version_id and atomically advance active_version."""
    if version_num < 1:
        msg = f"version_num must be >= 1, got {version_num}."
        raise VersionPublishError(msg)
    if expected_parents < 0 or expected_children < 0:
        raise VersionPublishError("Expected parent/child chunk counts must be non-negative.")

    count_rows = (
        await session.execute(
            select(DocumentChunk.chunk_level, func.count())
            .where(
                DocumentChunk.tenant_id == tenant_id,
                DocumentChunk.document_id == document_id,
                DocumentChunk.version_id == version_id,
            )
            .group_by(DocumentChunk.chunk_level)
        )
    ).all()
    persisted_counts = {str(level): int(count_val) for level, count_val in count_rows}
    actual_parents = persisted_counts.get("parent", 0)
    actual_children = persisted_counts.get("child", 0)

    if actual_parents != expected_parents or actual_children != expected_children:
        msg = (
            f"Persisted chunk count mismatch before active_version publish for version "
            f"{version_id}: expected ({expected_parents} parents, {expected_children} children), "
            f"found ({actual_parents} parents, {actual_children} children)."
        )
        raise VersionPublishError(msg)

    upd_stmt = (
        update(Document)
        .where(
            Document.tenant_id == tenant_id,
            Document.id == document_id,
            Document.status != "deleted",
            or_(
                Document.active_version_num.is_(None),
                Document.active_version_num < version_num,
            ),
        )
        .values(
            active_version_id=version_id,
            active_version_num=version_num,
            status="ready",
        )
    )
    result = await session.execute(upd_stmt)
    if not isinstance(result, CursorResult) or result.rowcount != 1:
        msg = (
            f"Atomic active_version pointer advancement failed for document {document_id} "
            f"(target version_num={version_num}); document is deleted, missing, or at >= version."
        )
        raise VersionPublishError(msg)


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


@dataclass(frozen=True, slots=True)
class BreakerDecision:
    """Evaluation outcome of the Delete Circuit Breaker policy."""

    tripped: bool
    rule: BreakerRule | None
    active_count: int
    proposed_deletions: int
    proposed_fraction: float


@dataclass(frozen=True, slots=True)
class DeleteCircuitBreakerPolicy:
    """Threshold policy preventing connector sync outages from mass-deleting a tenant corpus."""

    max_fraction: float = 0.25
    min_corpus: int = 10

    def __post_init__(self) -> None:
        if not (0.0 < self.max_fraction <= 1.0):
            msg = f"max_fraction must be in (0.0, 1.0], got {self.max_fraction}."
            raise ValueError(msg)
        if self.min_corpus < 1:
            msg = f"min_corpus must be >= 1, got {self.min_corpus}."
            raise ValueError(msg)

    def evaluate(self, *, active_count: int, proposed_deletions: int) -> BreakerDecision:
        """Trip on any 100% corpus wipe (active_count >= 1) or > max_fraction (>= min_corpus)."""
        if active_count < 0 or proposed_deletions < 0 or proposed_deletions > active_count:
            msg = (
                f"Invalid breaker counts: active_count={active_count}, "
                f"proposed_deletions={proposed_deletions}."
            )
            raise ValueError(msg)

        fraction = (proposed_deletions / active_count) if active_count > 0 else 0.0
        if active_count >= 1 and proposed_deletions == active_count:
            return BreakerDecision(
                tripped=True,
                rule="zero_document_drop",
                active_count=active_count,
                proposed_deletions=proposed_deletions,
                proposed_fraction=fraction,
            )
        if (
            active_count >= self.min_corpus
            and proposed_deletions > 0
            and fraction > self.max_fraction
        ):
            return BreakerDecision(
                tripped=True,
                rule="max_fraction_exceeded",
                active_count=active_count,
                proposed_deletions=proposed_deletions,
                proposed_fraction=fraction,
            )

        return BreakerDecision(
            tripped=False,
            rule=None,
            active_count=active_count,
            proposed_deletions=proposed_deletions,
            proposed_fraction=fraction,
        )


@dataclass(frozen=True, slots=True)
class ReconciliationResult:
    """Result of connector corpus reconciliation guarded by the Delete Circuit Breaker."""

    tenant_id: UUID
    connector_id: str
    decision: BreakerDecision
    deleted_document_ids: tuple[UUID, ...]
    audit_log_id: UUID


class DocumentLifecycleService:
    """Executes PgBouncer-safe atomic document deletion, tombstoning, and PII vault purge."""

    def __init__(
        self,
        *,
        purge_after_days: int | None = None,
        staging_dir: Path | None = None,
        document_artifact_dir: Path | None = None,
        vector_indexer: VectorIndexer | None = None,
        document_tuple_deleter: DocumentTupleDeleter | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> None:
        settings = get_worker_settings()
        self._purge_after_days = (
            purge_after_days
            if purge_after_days is not None
            else settings.tombstone_purge_after_days
        )
        if self._purge_after_days < 1:
            raise ValueError("purge_after_days must be >= 1.")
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
        """Out-of-tx idempotent Qdrant hard vector delete + OpenFGA tuple purge after commit."""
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

        purge_staging_document_dir(
            tenant_id=checked_tenant,
            document_id=checked_doc,
            root_dir=staging_dir if staging_dir is not None else self._staging_dir,
        )
        purge_document_artifact_dir(
            tenant_id=checked_tenant,
            document_id=checked_doc,
            root_dir=(
                document_artifact_dir
                if document_artifact_dir is not None
                else self._document_artifact_dir
            ),
        )
        await self.purge_external_stores_for_document(
            tenant_id=checked_tenant,
            document_id=checked_doc,
        )
        return outcome


class ReconciliationService:
    """Connector sync reconciler protected by a locked rolling-window Delete Circuit Breaker."""

    def __init__(
        self,
        *,
        policy: DeleteCircuitBreakerPolicy | None = None,
        lifecycle_service: DocumentLifecycleService | None = None,
        rolling_window_seconds: int = 86400,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> None:
        if rolling_window_seconds < 0:
            raise ValueError("rolling_window_seconds must be >= 0.")
        settings = get_worker_settings()
        self._policy = policy or DeleteCircuitBreakerPolicy(
            max_fraction=settings.delete_breaker_max_fraction,
            min_corpus=settings.delete_breaker_min_corpus,
        )
        self._rolling_window_seconds = rolling_window_seconds
        self._session_factory = session_factory
        self._lifecycle = lifecycle_service or DocumentLifecycleService(
            session_factory=session_factory
        )

    @property
    def policy(self) -> DeleteCircuitBreakerPolicy:
        """Active Delete Circuit Breaker threshold policy."""
        return self._policy

    async def reconcile(
        self,
        *,
        tenant_id: UUID,
        observed_document_ids: Collection[UUID],
        actor_id: str,
        connector_id: str,
        raise_on_trip: bool = False,
    ) -> ReconciliationResult:
        """Atomically reconcile ready connector documents under xact lock or trip fail-closed."""
        checked_tenant = _require_valid_uuid(tenant_id, field_name="tenant_id")
        checked_actor = _validate_actor_str(actor_id, field_name="actor_id")
        checked_connector = _validate_actor_str(
            connector_id,
            field_name="connector_id",
            max_len=128,
        )
        observed_set = {
            _require_valid_uuid(doc_id, field_name="observed_document_ids[]")
            for doc_id in observed_document_ids
        }

        audit_id = uuid4()
        deleted_ids: list[UUID] = []

        async with tenant_scoped_session(
            tenant_id=checked_tenant,
            session_factory=self._session_factory,
        ) as session:
            await acquire_reconcile_lock(
                session,
                tenant_id=checked_tenant,
                connector_id=checked_connector,
            )

            connector_expr = Document.metadata_json["connector_id"].astext
            ready_stmt = select(Document.id).where(
                Document.tenant_id == checked_tenant,
                Document.status == "ready",
                connector_expr == checked_connector,
            )
            live_ready_ids = set((await session.scalars(ready_stmt)).all())
            proposed_ids = tuple(sorted((live_ready_ids - observed_set), key=str))

            recent_tombstoned_ids: tuple[UUID, ...] = ()
            if self._rolling_window_seconds > 0:
                cutoff = datetime.now(tz=UTC) - timedelta(seconds=self._rolling_window_seconds)
                rolling_stmt = (
                    select(DocumentTombstone.document_id)
                    .join(
                        Document,
                        (Document.tenant_id == DocumentTombstone.tenant_id)
                        & (Document.id == DocumentTombstone.document_id),
                    )
                    .where(
                        DocumentTombstone.tenant_id == checked_tenant,
                        DocumentTombstone.reason == "connector_sync",
                        DocumentTombstone.deleted_at >= cutoff,
                        connector_expr == checked_connector,
                        DocumentTombstone.document_id.notin_(live_ready_ids),
                    )
                    .order_by(DocumentTombstone.document_id.asc())
                )
                recent_tombstoned_ids = tuple((await session.scalars(rolling_stmt)).all())
            recent_tombstone_count = len(recent_tombstoned_ids)

            if proposed_ids:
                effective_active_count = len(live_ready_ids) + recent_tombstone_count
                effective_proposed = len(proposed_ids) + recent_tombstone_count
            else:
                effective_active_count = len(live_ready_ids)
                effective_proposed = 0

            decision = self._policy.evaluate(
                active_count=effective_active_count,
                proposed_deletions=effective_proposed,
            )

            if decision.tripped:
                session.add(
                    AuditLog(
                        tenant_id=checked_tenant,
                        id=audit_id,
                        actor_id=checked_actor,
                        action="connector.reconcile.delete_blocked",
                        document_id=None,
                        details_json={
                            "active_count": decision.active_count,
                            "connector_id": checked_connector,
                            "decision": "deny",
                            "live_ready_count": len(live_ready_ids),
                            "max_fraction": self._policy.max_fraction,
                            "min_corpus": self._policy.min_corpus,
                            "newly_proposed_deletions": len(proposed_ids),
                            "proposed_deletions": decision.proposed_deletions,
                            "proposed_fraction": round(decision.proposed_fraction, 6),
                            "rolling_24h_tombstones": recent_tombstone_count,
                            "rule": decision.rule,
                        },
                    )
                )
                await session.flush()
            else:
                for doc_id in proposed_ids:
                    await self._lifecycle.delete_document_in_session(
                        session,
                        tenant_id=checked_tenant,
                        document_id=doc_id,
                        deleted_by=checked_actor,
                        reason="connector_sync",
                    )
                    deleted_ids.append(doc_id)

                session.add(
                    AuditLog(
                        tenant_id=checked_tenant,
                        id=audit_id,
                        actor_id=checked_actor,
                        action="connector.reconcile.completed",
                        document_id=None,
                        details_json={
                            "active_count": decision.active_count,
                            "connector_id": checked_connector,
                            "decision": "allow",
                            "deleted_count": len(deleted_ids),
                            "live_ready_count": len(live_ready_ids),
                            "proposed_fraction": round(decision.proposed_fraction, 6),
                            "rolling_24h_tombstones": recent_tombstone_count,
                        },
                    )
                )
                await session.flush()

        if decision.tripped:
            if raise_on_trip:
                msg = (
                    f"Delete Circuit Breaker tripped ({decision.rule}): proposed deleting "
                    f"{decision.proposed_deletions}/{decision.active_count} active documents "
                    f"for tenant {checked_tenant} (connector={checked_connector!r})."
                )
                raise DeleteCircuitBreakerTrippedError(msg)
            return ReconciliationResult(
                tenant_id=checked_tenant,
                connector_id=checked_connector,
                decision=decision,
                deleted_document_ids=(),
                audit_log_id=audit_id,
            )

        sweep_targets = tuple(dict.fromkeys([*deleted_ids, *recent_tombstoned_ids]))
        for doc_id in sweep_targets:
            purge_staging_document_dir(
                tenant_id=checked_tenant,
                document_id=doc_id,
                root_dir=self._lifecycle.staging_dir,
            )
            purge_document_artifact_dir(
                tenant_id=checked_tenant,
                document_id=doc_id,
                root_dir=self._lifecycle.document_artifact_dir,
            )

        purge_errors: list[Exception] = []
        for doc_id in sweep_targets:
            try:
                await self._lifecycle.purge_external_stores_for_document(
                    tenant_id=checked_tenant,
                    document_id=doc_id,
                )
            except Exception as exc:
                purge_errors.append(exc)

        if purge_errors:
            msg = (
                f"Post-commit external store purge failed for {len(purge_errors)}/"
                f"{len(sweep_targets)} tombstoned document(s) in tenant {checked_tenant} "
                f"(connector={checked_connector!r})."
            )
            raise ExceptionGroup(msg, purge_errors)

        return ReconciliationResult(
            tenant_id=checked_tenant,
            connector_id=checked_connector,
            decision=decision,
            deleted_document_ids=tuple(deleted_ids),
            audit_log_id=audit_id,
        )


def build_default_lifecycle_service(
    settings: WorkerSettings | None = None,
    *,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> DocumentLifecycleService:
    """Construct DocumentLifecycleService wired with post-commit Qdrant and OpenFGA purgers."""
    active = settings or get_worker_settings()
    indexer: VectorIndexer | None = (
        EphemeralQdrantVectorIndexer() if active.enable_vector_indexing else None
    )

    async def _delete_tuples(tenant_id: UUID, document_id: UUID) -> int:
        return await purge_document_tuples_ephemeral(
            tenant_id=tenant_id,
            document_id=document_id,
        )

    tuple_deleter: DocumentTupleDeleter | None = (
        _delete_tuples if active.enable_openfga_cleanup else None
    )
    return DocumentLifecycleService(
        purge_after_days=active.tombstone_purge_after_days,
        staging_dir=active.staging_dir,
        document_artifact_dir=active.document_artifact_dir,
        vector_indexer=indexer,
        document_tuple_deleter=tuple_deleter,
        session_factory=session_factory,
    )
