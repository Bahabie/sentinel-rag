"""Live PgBouncer FORCE RLS tests for atomic active_version swaps and document tombstones."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from backend.app.core.config import get_settings
from backend.app.db.models import (
    AuditLog,
    Document,
    DocumentChunk,
    DocumentTombstone,
    DocumentVersion,
    PiiVaultEntry,
    Tenant,
)
from backend.app.db.session import dispose_runtime_engine, tenant_scoped_session
from worker.app.ingestion import (
    DocumentLifecycleService,
    DocumentTombstonedError,
    IngestionRequest,
    TenantIngestionPipeline,
)


@asynccontextmanager
async def _migration_tenant_session(tenant_id: UUID) -> AsyncIterator[AsyncSession]:
    settings = get_settings()
    engine = create_async_engine(settings.migration_database_url, poolclass=NullPool)
    factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    try:
        async with factory() as session, session.begin():
            await session.execute(
                text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
                {"tenant_id": str(tenant_id)},
            )
            yield session
    finally:
        await engine.dispose()


@pytest.fixture
async def lifecycle_tenants() -> AsyncIterator[dict[str, UUID]]:
    """Provision isolated Tenant A and Tenant B for lifecycle and tombstone tests."""
    await dispose_runtime_engine()
    tenant_a = uuid4()
    tenant_b = uuid4()

    for tid, slug_prefix, name in (
        (tenant_a, "lifecycle-falcon", "Lifecycle Falcon"),
        (tenant_b, "lifecycle-orion", "Lifecycle Orion"),
    ):
        async with _migration_tenant_session(tid) as admin:
            admin.add(
                Tenant(
                    tenant_id=tid,
                    id=tid,
                    slug=f"{slug_prefix}-{tid.hex[:8]}",
                    name=name,
                    is_active=True,
                )
            )

    try:
        yield {"tenant_a": tenant_a, "tenant_b": tenant_b}
    finally:
        for tid in (tenant_a, tenant_b):
            async with _migration_tenant_session(tid) as cleanup:
                await cleanup.execute(
                    update(Document)
                    .where(Document.tenant_id == tid)
                    .values(active_version_id=None, active_version_num=None, parent_id=None)
                )
                await cleanup.execute(delete(AuditLog).where(AuditLog.tenant_id == tid))
                await cleanup.execute(delete(PiiVaultEntry).where(PiiVaultEntry.tenant_id == tid))
                await cleanup.execute(
                    delete(DocumentTombstone).where(DocumentTombstone.tenant_id == tid)
                )
                await cleanup.execute(
                    delete(DocumentChunk).where(
                        DocumentChunk.tenant_id == tid,
                        DocumentChunk.chunk_level == "child",
                    )
                )
                await cleanup.execute(
                    delete(DocumentChunk).where(
                        DocumentChunk.tenant_id == tid,
                        DocumentChunk.chunk_level == "parent",
                    )
                )
                await cleanup.execute(
                    delete(DocumentVersion).where(DocumentVersion.tenant_id == tid)
                )
                await cleanup.execute(delete(Document).where(Document.tenant_id == tid))
                await cleanup.execute(delete(Tenant).where(Tenant.tenant_id == tid))
        await dispose_runtime_engine()


async def test_atomic_active_version_swap_rolls_back_completely_on_mid_publish_failure(
    lifecycle_tenants: dict[str, UUID],
) -> None:
    """Failed v2 ingestion after chunk/vault flush never exposes partial rows or advances ver."""
    tenant_a = lifecycle_tenants["tenant_a"]
    doc_id = uuid4()

    clean_pipeline = TenantIngestionPipeline()
    v1_res = await clean_pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=doc_id,
            title="Atomic Publish Runbook",
            source_uri="s3://falcon/runbook.md",
            filename="runbook.md",
            mime_type="text/markdown",
            content=b"# 1. Operations\n\nVersion one contact: alice.ops@falcon.example.",
            created_by="alice@falcon.example",
        )
    )
    assert v1_res.version_num == 1

    async with tenant_scoped_session(tenant_a) as v1_check:
        v1_vault_ids = set(
            (
                await v1_check.scalars(
                    select(PiiVaultEntry.id).where(PiiVaultEntry.document_id == doc_id)
                )
            ).all()
        )
    assert len(v1_vault_ids) >= 1

    async def _explode_before_publish(_session: AsyncSession) -> None:
        raise RuntimeError("Simulated database failure after v2 chunks flushed")

    failing_pipeline = TenantIngestionPipeline(before_publish_hook=_explode_before_publish)
    with pytest.raises(RuntimeError, match="Simulated database failure"):
        await failing_pipeline.ingest(
            IngestionRequest(
                tenant_id=tenant_a,
                document_id=doc_id,
                title="Atomic Publish Runbook",
                source_uri="s3://falcon/runbook.md",
                filename="runbook.md",
                mime_type="text/markdown",
                content=b"# 1. Operations\n\nVersion two contact: bob.ops@falcon.example.",
                created_by="alice@falcon.example",
            )
        )

    # Verify v1 remains the sole published version and zero v2 versions/chunks/vault entries exist
    async with tenant_scoped_session(tenant_a) as session_a:
        doc_row = await session_a.scalar(select(Document).where(Document.id == doc_id))
        assert doc_row is not None
        assert doc_row.status == "ready"
        assert doc_row.active_version_num == 1
        assert doc_row.active_version_id == v1_res.version_id

        versions = list(
            (
                await session_a.scalars(
                    select(DocumentVersion).where(DocumentVersion.document_id == doc_id)
                )
            ).all()
        )
        assert len(versions) == 1
        assert versions[0].version_num == 1

        vault_rows = list(
            (
                await session_a.scalars(
                    select(PiiVaultEntry).where(PiiVaultEntry.document_id == doc_id)
                )
            ).all()
        )
        assert {r.id for r in vault_rows} == v1_vault_ids

    # Subsequent clean v2 ingestion atomically advances active_version to 2
    v2_res = await clean_pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=doc_id,
            title="Atomic Publish Runbook",
            source_uri="s3://falcon/runbook.md",
            filename="runbook.md",
            mime_type="text/markdown",
            content=b"# 1. Operations\n\nVersion two contact: bob.ops@falcon.example.",
            created_by="alice@falcon.example",
        )
    )
    assert v2_res.version_num == 2

    async with tenant_scoped_session(tenant_a) as verify_session:
        updated_doc = await verify_session.scalar(select(Document).where(Document.id == doc_id))
        assert updated_doc is not None
        assert updated_doc.active_version_num == 2
        assert updated_doc.active_version_id == v2_res.version_id


async def test_tombstone_blocks_delayed_resurrection_and_allows_new_doc_id_reprovision(
    lifecycle_tenants: dict[str, UUID],
) -> None:
    """DOCUMENT_DELETED blocks delayed ingests and delete-before-create; new doc_id succeeds."""
    tenant_a = lifecycle_tenants["tenant_a"]
    tenant_b = lifecycle_tenants["tenant_b"]
    doc_id = uuid4()
    pre_deleted_doc_id = uuid4()
    reprovisioned_doc_id = uuid4()

    pipeline = TenantIngestionPipeline()
    lifecycle = DocumentLifecycleService()

    payload = (
        b"# 1. Board Directive\n\nConfidential briefing for Jane Doe (jane.doe@falcon.example)."
    )
    v1 = await pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=doc_id,
            title="Board Directive",
            source_uri="s3://falcon/directive.md",
            filename="directive.md",
            mime_type="text/markdown",
            content=payload,
            created_by="alice@falcon.example",
        )
    )
    assert v1.version_num == 1

    del_result = await lifecycle.delete_document(
        tenant_id=tenant_a,
        document_id=doc_id,
        deleted_by="alice@falcon.example",
        reason="user_request",
    )
    assert del_result.already_tombstoned is False
    assert del_result.deleted_version == 1
    assert del_result.vault_entries_erased == 2

    # Duplicate delete_document call is idempotent
    repeat_del = await lifecycle.delete_document(
        tenant_id=tenant_a,
        document_id=doc_id,
        deleted_by="alice@falcon.example",
        reason="user_request",
    )
    assert repeat_del.already_tombstoned is True
    assert repeat_del.tombstone_id == del_result.tombstone_id

    # Delayed / out-of-order re-ingestion of the deleted document_id fails closed
    with pytest.raises(DocumentTombstonedError):
        await pipeline.ingest(
            IngestionRequest(
                tenant_id=tenant_a,
                document_id=doc_id,
                title="Resurrection Attempt",
                source_uri="s3://falcon/directive.md",
                filename="directive.md",
                mime_type="text/markdown",
                content=b"# 1. Board Directive\n\nModified delayed payload.",
                created_by="stale-worker@falcon.example",
            )
        )

    # Out-of-order delete-before-create: DOCUMENT_DELETED arrives before initial v1 job runs
    pre_del = await lifecycle.delete_document(
        tenant_id=tenant_a,
        document_id=pre_deleted_doc_id,
        deleted_by="connector@falcon.example",
        reason="connector_sync",
    )
    assert pre_del.deleted_version is None

    with pytest.raises(DocumentTombstonedError):
        await pipeline.ingest(
            IngestionRequest(
                tenant_id=tenant_a,
                document_id=pre_deleted_doc_id,
                title="Late Create After Delete",
                source_uri="s3://falcon/late.md",
                filename="late.md",
                mime_type="text/markdown",
                content=b"# 1. Late Create\n\nArrived after delete event.",
                created_by="connector@falcon.example",
            )
        )

    # Re-provisioning identical content under a brand-new document_id succeeds
    # because uq_documents_tenant_sha256_live excludes status='deleted' rows.
    reprov = await pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=reprovisioned_doc_id,
            title="Board Directive Reprovisioned",
            source_uri="s3://falcon/directive-v2.md",
            filename="directive-v2.md",
            mime_type="text/markdown",
            content=payload,
            created_by="alice@falcon.example",
        )
    )
    assert reprov.version_num == 1

    # Verify tombstone RLS isolation and append-only grants via PgBouncer app_user
    async with tenant_scoped_session(tenant_a) as session_a:
        doc_row = await session_a.scalar(select(Document).where(Document.id == doc_id))
        assert doc_row is not None
        assert doc_row.status == "deleted"
        assert doc_row.active_version_id is None
        assert doc_row.active_version_num is None

        with pytest.raises(DBAPIError, match="permission denied"):
            async with session_a.begin_nested():
                await session_a.execute(
                    delete(DocumentTombstone).where(DocumentTombstone.document_id == doc_id)
                )

        with pytest.raises(DBAPIError, match="permission denied"):
            async with session_a.begin_nested():
                await session_a.execute(
                    update(DocumentTombstone)
                    .where(DocumentTombstone.document_id == doc_id)
                    .values(reason="admin")
                )

    async with tenant_scoped_session(tenant_b) as session_b:
        assert (await session_b.scalars(select(DocumentTombstone))).all() == []
