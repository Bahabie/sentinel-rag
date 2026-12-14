"""Unit and live PgBouncer FORCE RLS tests for the Phase 2B Delete Circuit Breaker."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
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
    """Verify zero-doc drop trips on ANY non-empty corpus while min_corpus scopes max_fraction."""
    policy = DeleteCircuitBreakerPolicy(max_fraction=0.25, min_corpus=10)

    # Empty corpus with 0 deletions: allowed no-op
    empty_ok = policy.evaluate(active_count=0, proposed_deletions=0)
    assert empty_ok.tripped is False

    # Below min_corpus (e.g. 4 active docs -> 0 observed): MUST still trip zero_document_drop!
    small_all = policy.evaluate(active_count=4, proposed_deletions=4)
    assert small_all.tripped is True
    assert small_all.rule == "zero_document_drop"

    # Below min_corpus non-zero partial drop (2/4 = 50% > 25%, leaving 2 live): allowed
    small_partial = policy.evaluate(active_count=4, proposed_deletions=2)
    assert small_partial.tripped is False
    assert small_partial.rule is None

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

    # 4. Missing/blank connector_id is rejected fail-closed
    missing_conn: Any = None
    with pytest.raises(TypeError, match="connector_id"):
        await reconciler.reconcile(
            tenant_id=breaker_tenant,
            observed_document_ids=doc_ids[:10],
            actor_id="sync-bot@falcon.example",
            connector_id=missing_conn,
        )
    with pytest.raises(ValueError, match="connector_id"):
        await reconciler.reconcile(
            tenant_id=breaker_tenant,
            observed_document_ids=doc_ids[:10],
            actor_id="sync-bot@falcon.example",
            connector_id="   ",
        )

    # 5. Rolling 24h ratcheting defense: 2/12 were already deleted in step 3; proposing 2 more
    # (2/10 = 20% instantaneous, but (2+2)/(10+2) = 4/12 = 33.3% rolling 24h > 25%) MUST trip!
    ratchet_res = await reconciler.reconcile(
        tenant_id=breaker_tenant,
        observed_document_ids=doc_ids[:8],
        actor_id="sync-bot@falcon.example",
        connector_id="sharepoint-eng",
    )
    assert ratchet_res.decision.tripped is True
    assert ratchet_res.decision.rule == "max_fraction_exceeded"
    assert ratchet_res.deleted_document_ids == ()

    # Healthy sync observing all 10 remaining live docs (0 new deletions) still succeeds cleanly
    healthy_res = await reconciler.reconcile(
        tenant_id=breaker_tenant,
        observed_document_ids=doc_ids[:10],
        actor_id="sync-bot@falcon.example",
        connector_id="sharepoint-eng",
    )
    assert healthy_res.decision.tripped is False
    assert healthy_res.deleted_document_ids == ()


async def test_breaker_excludes_non_ready_rows_blocks_small_zero_drop_and_serializes_concurrency(
    breaker_tenant: UUID,
) -> None:
    """Failed/processing rows cannot inflate denominator; concurrent syncs cannot exceed 25%."""
    pipeline = TenantIngestionPipeline()
    reconciler = ReconciliationService(
        policy=DeleteCircuitBreakerPolicy(max_fraction=0.25, min_corpus=10)
    )

    # 1. Small connector (< min_corpus: 3 ready docs) on 0-doc outage trips zero_document_drop
    small_ids = [uuid4() for _ in range(3)]
    for idx, did in enumerate(small_ids):
        await pipeline.ingest(
            IngestionRequest(
                tenant_id=breaker_tenant,
                document_id=did,
                title=f"Board Deck {idx}",
                source_uri=f"s3://falcon/board-{idx}.txt",
                filename=f"board-{idx}.txt",
                mime_type="text/plain",
                content=f"Confidential board memo {idx}.".encode(),
                created_by="exec@falcon.example",
                connector_id="sharepoint-board",
            )
        )
    small_outage = await reconciler.reconcile(
        tenant_id=breaker_tenant,
        observed_document_ids=(),
        actor_id="exec@falcon.example",
        connector_id="sharepoint-board",
    )
    assert small_outage.decision.tripped is True
    assert small_outage.decision.rule == "zero_document_drop"

    # 2. Denominator inflation + concurrent TOCTOU serialization on 12 ready + 20 failed docs
    ready_ids = [uuid4() for _ in range(12)]
    for idx, did in enumerate(ready_ids):
        await pipeline.ingest(
            IngestionRequest(
                tenant_id=breaker_tenant,
                document_id=did,
                title=f"GDrive Spec {idx}",
                source_uri=f"s3://falcon/gdrive-{idx}.txt",
                filename=f"gdrive-{idx}.txt",
                mime_type="text/plain",
                content=f"Distinct GDrive corpus document body {idx}.".encode(),
                created_by="sync@falcon.example",
                connector_id="gdrive-prod",
            )
        )

    async with tenant_scoped_session(breaker_tenant) as session:
        for idx in range(20):
            session.add(
                Document(
                    tenant_id=breaker_tenant,
                    id=uuid4(),
                    title=f"Failed Import {idx}",
                    source_uri=f"s3://falcon/failed-{idx}.pdf",
                    content_sha256=f"{idx:064x}",
                    mime_type="application/pdf",
                    status="failed" if idx % 2 == 0 else "processing",
                    metadata_json={"connector_id": "gdrive-prod"},
                    created_by="sync@falcon.example",
                )
            )

    # If the 20 failed/processing rows were counted, 4/32 = 12.5% would pass; counting strictly
    # status=='ready' evaluates 4/12 = 33.3% > 25% and trips max_fraction_exceeded!
    inflated_attempt = await reconciler.reconcile(
        tenant_id=breaker_tenant,
        observed_document_ids=ready_ids[:8],
        actor_id="sync@falcon.example",
        connector_id="gdrive-prod",
    )
    assert inflated_attempt.decision.tripped is True
    assert inflated_attempt.decision.active_count == 12

    # Two concurrent syncs each omitting 2 disjoint docs (2/12 = 16.7% each, 4/12 = 33.3% combined):
    # pg_advisory_xact_lock + rolling window lets the first delete 2 and trips the second!
    res_one, res_two = await asyncio.gather(
        reconciler.reconcile(
            tenant_id=breaker_tenant,
            observed_document_ids=ready_ids[2:],  # proposes deleting ready_ids[0:2]
            actor_id="sync-worker-1@falcon.example",
            connector_id="gdrive-prod",
        ),
        reconciler.reconcile(
            tenant_id=breaker_tenant,
            observed_document_ids=[*ready_ids[:2], *ready_ids[4:]],  # proposes ready_ids[2:4]
            actor_id="sync-worker-2@falcon.example",
            connector_id="gdrive-prod",
        ),
    )
    assert {res_one.decision.tripped, res_two.decision.tripped} == {False, True}
    total_deleted = len(res_one.deleted_document_ids) + len(res_two.deleted_document_ids)
    assert total_deleted == 2
