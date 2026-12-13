"""Unit and live PgBouncer FORCE RLS tests for the Phase 2B Delete Circuit Breaker."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete, select, text, update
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
    DeleteCircuitBreakerPolicy,
    DeleteCircuitBreakerTrippedError,
    IngestionRequest,
    ReconciliationService,
    TenantIngestionPipeline,
)


def test_delete_circuit_breaker_policy_matrix() -> None:
    """Verify exact boundary semantics for zero-doc drops, fraction caps, and small corpora."""
    policy = DeleteCircuitBreakerPolicy(max_fraction=0.25, min_corpus=10)

    # Below min_corpus (e.g. 4 active docs -> 0 observed): allowed for small corpora
    small_all = policy.evaluate(active_count=4, proposed_deletions=4)
    assert small_all.tripped is False
    assert small_all.rule is None

    # At min_corpus=10, dropping to 0 active docs trips zero_document_drop
    zero_drop = policy.evaluate(active_count=10, proposed_deletions=10)
    assert zero_drop.tripped is True
    assert zero_drop.rule == "zero_document_drop"

    # 3/12 = 0.25 exact boundary -> allowed (strictly > 0.25 trips)
    exact_cap = policy.evaluate(active_count=12, proposed_deletions=3)
    assert exact_cap.tripped is False

    # 4/12 = 0.3333 > 0.25 -> trips max_fraction_exceeded
    over_cap = policy.evaluate(active_count=12, proposed_deletions=4)
    assert over_cap.tripped is True
    assert over_cap.rule == "max_fraction_exceeded"

    with pytest.raises(ValueError, match="Invalid breaker counts"):
        policy.evaluate(active_count=5, proposed_deletions=6)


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
async def breaker_tenant() -> AsyncIterator[UUID]:
    """Provision an isolated tenant for live Delete Circuit Breaker reconciliation tests."""
    await dispose_runtime_engine()
    tenant_id = uuid4()
    async with _migration_tenant_session(tenant_id) as admin:
        admin.add(
            Tenant(
                tenant_id=tenant_id,
                id=tenant_id,
                slug=f"breaker-falcon-{tenant_id.hex[:8]}",
                name="Breaker Falcon",
                is_active=True,
            )
        )
    try:
        yield tenant_id
    finally:
        async with _migration_tenant_session(tenant_id) as cleanup:
            await cleanup.execute(
                update(Document)
                .where(Document.tenant_id == tenant_id)
                .values(active_version_id=None, active_version_num=None, parent_id=None)
            )
            await cleanup.execute(delete(AuditLog).where(AuditLog.tenant_id == tenant_id))
            await cleanup.execute(delete(PiiVaultEntry).where(PiiVaultEntry.tenant_id == tenant_id))
            await cleanup.execute(
                delete(DocumentTombstone).where(DocumentTombstone.tenant_id == tenant_id)
            )
            await cleanup.execute(
                delete(DocumentChunk).where(
                    DocumentChunk.tenant_id == tenant_id,
                    DocumentChunk.chunk_level == "child",
                )
            )
            await cleanup.execute(
                delete(DocumentChunk).where(
                    DocumentChunk.tenant_id == tenant_id,
                    DocumentChunk.chunk_level == "parent",
                )
            )
            await cleanup.execute(
                delete(DocumentVersion).where(DocumentVersion.tenant_id == tenant_id)
            )
            await cleanup.execute(delete(Document).where(Document.tenant_id == tenant_id))
            await cleanup.execute(delete(Tenant).where(Tenant.tenant_id == tenant_id))
        await dispose_runtime_engine()


async def test_delete_circuit_breaker_halts_zero_doc_outage_and_permits_bounded_deletes(
    breaker_tenant: UUID,
) -> None:
    """0-doc outage and >25% drops halt with decision='deny' audit alert; <=25% succeeds."""
    pipeline = TenantIngestionPipeline()
    doc_ids = [uuid4() for _ in range(12)]

    for idx, doc_id in enumerate(doc_ids):
        await pipeline.ingest(
            IngestionRequest(
                tenant_id=breaker_tenant,
                document_id=doc_id,
                title=f"SharePoint Spec {idx}",
                source_uri=f"s3://falcon/sp-{idx}.txt",
                filename=f"sp-{idx}.txt",
                mime_type="text/plain",
                content=f"Unique engineering specification content for document {idx}.".encode(),
                created_by="sync-bot@falcon.example",
                connector_id="sharepoint-eng",
            )
        )

    reconciler = ReconciliationService(
        policy=DeleteCircuitBreakerPolicy(max_fraction=0.25, min_corpus=10)
    )

    # 1. Simulated connector outage returning 0 documents -> trips zero_document_drop
    outage_res = await reconciler.reconcile(
        tenant_id=breaker_tenant,
        observed_document_ids=(),
        actor_id="sync-bot@falcon.example",
        connector_id="sharepoint-eng",
    )
    assert outage_res.decision.tripped is True
    assert outage_res.decision.rule == "zero_document_drop"
    assert outage_res.deleted_document_ids == ()

    # 2. Simulated mass deletion (observing 8/12 -> proposing 4/12 = 33.3% > 25%) with raise_on_trip
    with pytest.raises(DeleteCircuitBreakerTrippedError, match="max_fraction_exceeded"):
        await reconciler.reconcile(
            tenant_id=breaker_tenant,
            observed_document_ids=doc_ids[:8],
            actor_id="sync-bot@falcon.example",
            connector_id="sharepoint-eng",
            raise_on_trip=True,
        )

    # Confirm all 12 docs remain active, 0 tombstones exist, and 2 deny alerts committed
    async with tenant_scoped_session(breaker_tenant) as session:
        live_docs = list(
            (await session.scalars(select(Document).where(Document.status == "ready"))).all()
        )
        assert len(live_docs) == 12
        assert (await session.scalars(select(DocumentTombstone))).all() == []

        deny_audits = list(
            (
                await session.scalars(
                    select(AuditLog).where(AuditLog.action == "connector.reconcile.delete_blocked")
                )
            ).all()
        )
        assert len(deny_audits) == 2
        assert all(a.details_json.get("decision") == "deny" for a in deny_audits)

    # 3. Normal bounded deletion (observing 10/12 -> proposing 2/12 = 16.7% <= 25%) -> allowed!
    bounded_res = await reconciler.reconcile(
        tenant_id=breaker_tenant,
        observed_document_ids=doc_ids[:10],
        actor_id="sync-bot@falcon.example",
        connector_id="sharepoint-eng",
    )
    assert bounded_res.decision.tripped is False
    assert set(bounded_res.deleted_document_ids) == set(doc_ids[10:])

    async with tenant_scoped_session(breaker_tenant) as verify_session:
        remaining_docs = list(
            (await verify_session.scalars(select(Document).where(Document.status == "ready"))).all()
        )
        tombstones = list((await verify_session.scalars(select(DocumentTombstone))).all())
        assert {d.id for d in remaining_docs} == set(doc_ids[:10])
        assert {t.document_id for t in tombstones} == set(doc_ids[10:])
