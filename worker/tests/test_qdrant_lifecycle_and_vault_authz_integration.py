"""Live Qdrant + OpenFGA + PgBouncer lifecycle, cutover, reconcile, and PII vault authz tests."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from qdrant_client import models
from sqlalchemy import delete, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from backend.app.authz import (
    FgaTupleKey,
    OpenFgaAuthorizer,
    OpenFgaClient,
    clear_openfga_binding_cache,
    ensure_openfga_store_and_model,
    format_document_object,
)
from backend.app.core.config import get_openfga_settings, get_qdrant_settings, get_settings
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
from backend.app.retrieval import (
    ALLOWED_QDRANT_PAYLOAD_KEYS,
    ChildChunkForIndexing,
    DeterministicHashHybridEmbedder,
    HybridVector,
    QdrantHybridStore,
)
from backend.app.security.context import TenantContext
from worker.app.chunking.chunker import HierarchicalChunker
from worker.app.chunking.types import ChunkingConfig
from worker.app.ingestion import (
    DeleteCircuitBreakerPolicy,
    DocumentLifecycleService,
    DocumentTombstonedError,
    IngestionRequest,
    IngestionResult,
    ReconciliationService,
    TenantIngestionPipeline,
)
from worker.app.pii import PiiAccessDeniedError, detokenize_for_authorized_actor


class CountingEmbedder:
    """Spy wrapper around DeterministicHashHybridEmbedder tracking embedded passage counts."""

    def __init__(self) -> None:
        self._inner = DeterministicHashHybridEmbedder(dense_dim=384)
        self.embedded_doc_texts: list[str] = []

    @property
    def model_id(self) -> str:
        return self._inner.model_id

    @property
    def dense_dim(self) -> int:
        return self._inner.dense_dim

    def embed_documents(self, texts: Sequence[str]) -> list[HybridVector]:
        self.embedded_doc_texts.extend(texts)
        return self._inner.embed_documents(texts)

    def embed_query(self, text: str) -> HybridVector:
        return self._inner.embed_query(text)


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
async def lifecycle_p3a_env() -> AsyncIterator[dict[str, object]]:
    """Provision live Postgres tenant, isolated Qdrant collection, and live OpenFGA store."""
    await dispose_runtime_engine()
    clear_openfga_binding_cache()
    tenant_a = uuid4()
    collection_name = f"sentinel_lifecycle_p3a_{uuid4().hex[:12]}"

    async with _migration_tenant_session(tenant_a) as admin:
        admin.add(
            Tenant(
                tenant_id=tenant_a,
                id=tenant_a,
                slug=f"p3a-lifecycle-{tenant_a.hex[:8]}",
                name="Lifecycle Falcon",
                is_active=True,
            )
        )

    qdrant_settings = get_qdrant_settings()
    fga_settings = get_openfga_settings()
    counting_embedder = CountingEmbedder()

    async with (
        QdrantHybridStore.from_settings(
            qdrant_settings,
            embedder=counting_embedder,
            collection_name_override=collection_name,
        ) as qdrant_store,
        OpenFgaClient.from_settings(fga_settings) as fga_client,
    ):
        await qdrant_store.ensure_and_verify_collection()
        # Bootstrap default store name so vault.py's unpassed get_default_document_authorizer()
        # resolves the exact same store_id & authorization_model_id!
        binding = await ensure_openfga_store_and_model(
            fga_client,
            settings=fga_settings,
        )
        authorizer = OpenFgaAuthorizer(client=fga_client, binding=binding)

        try:
            yield {
                "tenant_a": tenant_a,
                "qdrant_store": qdrant_store,
                "embedder": counting_embedder,
                "fga_client": fga_client,
                "authorizer": authorizer,
            }
        finally:
            await qdrant_store.client.delete_collection(collection_name)
            async with _migration_tenant_session(tenant_a) as cleanup:
                doc_ids = list(
                    (
                        await cleanup.scalars(
                            select(Document.id).where(Document.tenant_id == tenant_a)
                        )
                    ).all()
                )
                for did in doc_ids:
                    await authorizer.delete_document_tuples(
                        tenant_id=tenant_a,
                        document_id=did,
                    )
                await cleanup.execute(
                    update(Document)
                    .where(Document.tenant_id == tenant_a)
                    .values(active_version_id=None, active_version_num=None, parent_id=None)
                )
                await cleanup.execute(delete(AuditLog).where(AuditLog.tenant_id == tenant_a))
                await cleanup.execute(
                    delete(PiiVaultEntry).where(PiiVaultEntry.tenant_id == tenant_a)
                )
                await cleanup.execute(
                    delete(DocumentTombstone).where(DocumentTombstone.tenant_id == tenant_a)
                )
                await cleanup.execute(
                    delete(DocumentChunk).where(
                        DocumentChunk.tenant_id == tenant_a,
                        DocumentChunk.chunk_level == "child",
                    )
                )
                await cleanup.execute(
                    delete(DocumentChunk).where(
                        DocumentChunk.tenant_id == tenant_a,
                        DocumentChunk.chunk_level == "parent",
                    )
                )
                await cleanup.execute(
                    delete(DocumentVersion).where(DocumentVersion.tenant_id == tenant_a)
                )
                await cleanup.execute(delete(Document).where(Document.tenant_id == tenant_a))
                await cleanup.execute(delete(Tenant).where(Tenant.tenant_id == tenant_a))
            clear_openfga_binding_cache()
            await dispose_runtime_engine()


async def test_child_only_zero_pii_qdrant_version_cutover_vector_reuse_and_rollback(
    lifecycle_p3a_env: dict[str, object],
) -> None:
    """Proves child-only metadata in Qdrant, zero PII, v1->v2 vector reuse, and rollback purge."""
    tenant_a = lifecycle_p3a_env["tenant_a"]
    qdrant_store = lifecycle_p3a_env["qdrant_store"]
    embedder = lifecycle_p3a_env["embedder"]
    assert isinstance(tenant_a, UUID)
    assert isinstance(qdrant_store, QdrantHybridStore)
    assert isinstance(embedder, CountingEmbedder)

    chunker = HierarchicalChunker(
        ChunkingConfig(
            parent_min_tokens=32,
            parent_target_tokens=64,
            parent_max_tokens=128,
            child_target_tokens=24,
            child_max_tokens=48,
            child_overlap_tokens=4,
        )
    )
    pipeline = TenantIngestionPipeline(chunker=chunker, vector_indexer=qdrant_store)
    doc_id = uuid4()
    raw_secrets = ("Jane Doe", "jane.doe@falcon.example", "453-29-8174")

    v1_md = (
        b"# 1. Immutable Policy Overview\n\n"
        b"All propulsion safety checks remain mandatory across orbital launch windows.\n\n"
        b"# 2. Personnel Roster\n\n"
        b"Primary flight director Jane Doe (SSN 453-29-8174) reachable at jane.doe@falcon.example."
    )
    v1_res = await pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=doc_id,
            title="Launch Roster - Jane Doe",
            source_uri="s3://falcon/roster.md",
            filename="roster_453-29-8174.md",
            mime_type="text/markdown",
            content=v1_md,
            created_by="ops@falcon.example",
        )
    )
    assert v1_res.version_num == 1
    v1_embed_calls = len(embedder.embedded_doc_texts)
    assert v1_embed_calls >= 2
    for embedded_str in embedder.embedded_doc_texts:
        for secret in raw_secrets:
            assert secret not in embedded_str

    # Scroll Qdrant: strictly child chunks, metadata-only keys, zero raw PII, all v1 active
    v1_points, _ = await qdrant_store.client.scroll(
        collection_name=qdrant_store.collection_name,
        limit=100,
        with_payload=True,
    )
    assert len(v1_points) == v1_embed_calls
    for pt in v1_points:
        assert pt.payload is not None
        assert set(pt.payload.keys()) == ALLOWED_QDRANT_PAYLOAD_KEYS
        assert pt.payload["chunk_type"] == "child"
        assert pt.payload["version_id"] == str(v1_res.version_id)
        assert pt.payload["is_active"] is True
        for secret in raw_secrets:
            assert secret not in str(pt.payload)

    # 2. Ingest v2 keeping Section 1 identical and editing Section 2 -> Section 1 reuses vector!
    embedder.embedded_doc_texts.clear()
    v2_md = (
        b"# 1. Immutable Policy Overview\n\n"
        b"All propulsion safety checks remain mandatory across orbital launch windows.\n\n"
        b"# 2. Personnel Roster\n\n"
        b"Updated backup flight director assignment effective Q4 launch cycle."
    )
    v2_res = await pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=doc_id,
            title="Launch Roster v2",
            source_uri="s3://falcon/roster.md",
            filename="roster.md",
            mime_type="text/markdown",
            content=v2_md,
            created_by="ops@falcon.example",
        )
    )
    assert v2_res.version_num == 2
    v2_points, _ = await qdrant_store.client.scroll(
        collection_name=qdrant_store.collection_name,
        limit=100,
        with_payload=True,
    )
    assert len(v2_points) >= 2
    # Unchanged Section 1 reused its v1 vector from Qdrant rather than re-running embedder!
    assert len(embedder.embedded_doc_texts) < len(v2_points)
    # Superseded v1 points were atomically pruned; only v2 points remain and all are is_active=True
    assert all(
        pt.payload is not None
        and pt.payload["version_id"] == str(v2_res.version_id)
        and pt.payload["is_active"] is True
        for pt in v2_points
    )

    # 3. Simulated v3 failure inside locked publish rolls back Postgres AND purges dark v3 vectors!
    async def _abort_publish(_sess: AsyncSession) -> None:
        raise RuntimeError("simulated mid-publish failure")

    failing_pipeline = TenantIngestionPipeline(
        chunker=chunker,
        vector_indexer=qdrant_store,
        before_publish_hook=_abort_publish,
    )
    with pytest.raises(RuntimeError, match="simulated mid-publish failure"):
        await failing_pipeline.ingest(
            IngestionRequest(
                tenant_id=tenant_a,
                document_id=doc_id,
                title="Launch Roster v3 Abort",
                source_uri="s3://falcon/roster.md",
                filename="roster.md",
                mime_type="text/markdown",
                content=b"# 1. Aborted V3\n\nCompletely new aborted content.",
                created_by="ops@falcon.example",
            )
        )

    after_abort_points, _ = await qdrant_store.client.scroll(
        collection_name=qdrant_store.collection_name,
        limit=100,
        with_payload=True,
    )
    assert all(
        pt.payload is not None
        and pt.payload["version_id"] == str(v2_res.version_id)
        and pt.payload["is_active"] is True
        for pt in after_abort_points
    )
    async with tenant_scoped_session(tenant_a) as session_a:
        doc_row = await session_a.scalar(select(Document).where(Document.id == doc_id))
        assert doc_row is not None
        assert doc_row.active_version_num == 2
        assert doc_row.active_version_id == v2_res.version_id


async def test_post_commit_tombstone_delete_reconcile_tuple_cleanup_and_live_vault_authorizer(
    lifecycle_p3a_env: dict[str, object],
    tmp_path: Path,
) -> None:
    """Proves post-commit Qdrant/OpenFGA delete ordering, child tuple cleanup, & vault authz."""
    tenant_a = lifecycle_p3a_env["tenant_a"]
    qdrant_store = lifecycle_p3a_env["qdrant_store"]
    fga_client = lifecycle_p3a_env["fga_client"]
    authorizer = lifecycle_p3a_env["authorizer"]
    assert isinstance(tenant_a, UUID)
    assert isinstance(qdrant_store, QdrantHybridStore)
    assert isinstance(fga_client, OpenFgaClient)
    assert isinstance(authorizer, OpenFgaAuthorizer)

    pipeline = TenantIngestionPipeline(vector_indexer=qdrant_store)
    doc_vault = uuid4()
    doc_parent = uuid4()
    doc_child = uuid4()

    # 1. Ingest PII document and test live default (unpassed) OpenFGA document_authorizer in vault
    await pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=doc_vault,
            title="Executive Compensation",
            source_uri="s3://falcon/comp.md",
            filename="comp.md",
            mime_type="text/markdown",
            content=b"# 1. Comp\n\nWire bonus for Jane Doe to jane.doe@falcon.example.",
            created_by="hr@falcon.example",
        )
    )
    async with tenant_scoped_session(tenant_a) as session_a:
        child_row = await session_a.scalar(
            select(DocumentChunk).where(
                DocumentChunk.document_id == doc_vault,
                DocumentChunk.chunk_level == "child",
            )
        )
        assert child_row is not None
        scrubbed_text = child_row.text_content
        assert "jane.doe@falcon.example" not in scrubbed_text

    officer = TenantContext(
        tenant_id=tenant_a,
        user_id="compliance-officer-01",
        roles=("pii_officer",),
    )

    # Without OpenFGA viewer tuple: unpassed document_authorizer MUST fail closed!
    with pytest.raises(PiiAccessDeniedError, match="not authorized to detokenize document"):
        await detokenize_for_authorized_actor(
            actor=officer,
            text_with_placeholders=scrubbed_text,
            purpose="compliance_audit",
            document_id=doc_vault,
        )

    # Grant OpenFGA viewer tuple -> unpassed document_authorizer now permits detokenization
    await authorizer.grant_document_user_relation(
        tenant_id=tenant_a,
        document_id=doc_vault,
        user_id=officer.user_id,
        relation="viewer",
    )
    detok_ok = await detokenize_for_authorized_actor(
        actor=officer,
        text_with_placeholders=scrubbed_text,
        purpose="compliance_audit",
        document_id=doc_vault,
    )
    assert "jane.doe@falcon.example" in detok_ok.text

    # Revoke OpenFGA viewer tuple -> immediate fail-closed denial + decision="deny" AuditLog
    await authorizer.revoke_document_user_relation(
        tenant_id=tenant_a,
        document_id=doc_vault,
        user_id=officer.user_id,
        relation="viewer",
    )
    with pytest.raises(PiiAccessDeniedError, match="not authorized to detokenize document"):
        await detokenize_for_authorized_actor(
            actor=officer,
            text_with_placeholders=scrubbed_text,
            purpose="compliance_audit",
            document_id=doc_vault,
        )

    async with tenant_scoped_session(tenant_a) as session_a:
        deny_logs = list(
            (
                await session_a.scalars(
                    select(AuditLog).where(
                        AuditLog.action == "pii.vault.detokenize",
                        AuditLog.actor_id == officer.user_id,
                    )
                )
            ).all()
        )
        reasons = [log.details_json.get("reason") for log in deny_logs]
        assert reasons.count("document_unauthorized") == 2

    # 2. Ingest connector documents doc_parent & doc_child + OpenFGA viewer & child->parent link
    for did in (doc_parent, doc_child):
        await pipeline.ingest(
            IngestionRequest(
                tenant_id=tenant_a,
                document_id=did,
                title=f"Connector Doc {did}",
                source_uri=f"s3://falcon/{did}.md",
                filename=f"{did}.md",
                mime_type="text/markdown",
                content=f"# 1. Sync\n\nConnector synchronized document body {did}.".encode(),
                created_by="sync-bot",
                connector_id="gdrive-corp",
            )
        )

    await authorizer.grant_document_user_relation(
        tenant_id=tenant_a,
        document_id=doc_parent,
        user_id="alice",
        relation="viewer",
    )
    await fga_client.write_tuples(
        store_id=authorizer.binding.store_id,
        authorization_model_id=authorizer.binding.authorization_model_id,
        writes=[
            FgaTupleKey(
                user=format_document_object(tenant_a, doc_parent),
                relation="parent",
                object=format_document_object(tenant_a, doc_child),
            )
        ],
    )
    assert await authorizer.check_document_access(
        tenant_id=tenant_a,
        document_id=doc_child,
        user_id="alice",
    )

    # Track ordering: external Qdrant/OpenFGA calls must occur AFTER Postgres tombstone commit!
    external_events: list[str] = []

    class _CommitCheckingVectorWrapper:
        def __init__(self, inner: QdrantHybridStore) -> None:
            self._inner = inner

        async def stage_inactive_version_children(
            self,
            *,
            tenant_id: UUID,
            document_id: UUID,
            version_id: UUID,
            children: Sequence[ChildChunkForIndexing],
            reusable_fingerprints: frozenset[str] = frozenset(),
            batch_size: int = 64,
        ) -> int:
            return await self._inner.stage_inactive_version_children(
                tenant_id=tenant_id,
                document_id=document_id,
                version_id=version_id,
                children=children,
                reusable_fingerprints=reusable_fingerprints,
                batch_size=batch_size,
            )

        async def activate_version_and_prune(
            self,
            *,
            tenant_id: UUID,
            document_id: UUID,
            active_version_id: UUID,
            timeout_seconds: float = 3.0,
        ) -> None:
            await self._inner.activate_version_and_prune(
                tenant_id=tenant_id,
                document_id=document_id,
                active_version_id=active_version_id,
                timeout_seconds=timeout_seconds,
            )

        async def delete_version_points(
            self,
            *,
            tenant_id: UUID,
            document_id: UUID,
            version_id: UUID,
        ) -> None:
            await self._inner.delete_version_points(
                tenant_id=tenant_id,
                document_id=document_id,
                version_id=version_id,
            )

        async def delete_document_points(
            self,
            *,
            tenant_id: UUID,
            document_id: UUID,
        ) -> None:
            # Verify tombstone is ALREADY committed and visible in a fresh PgBouncer transaction!
            async with tenant_scoped_session(tenant_id) as verify_sess:
                committed_ts = await verify_sess.scalar(
                    select(DocumentTombstone.id).where(
                        DocumentTombstone.tenant_id == tenant_id,
                        DocumentTombstone.document_id == document_id,
                    )
                )
                assert committed_ts is not None
            external_events.append(f"qdrant:{document_id}")
            await self._inner.delete_document_points(
                tenant_id=tenant_id,
                document_id=document_id,
            )

    async def _delete_tuples_after_commit(tid: UUID, did: UUID) -> int:
        async with tenant_scoped_session(tid) as verify_sess:
            committed_ts = await verify_sess.scalar(
                select(DocumentTombstone.id).where(
                    DocumentTombstone.tenant_id == tid,
                    DocumentTombstone.document_id == did,
                )
            )
            assert committed_ts is not None
        external_events.append(f"openfga:{did}")
        return await authorizer.delete_document_tuples(tenant_id=tid, document_id=did)

    lifecycle = DocumentLifecycleService(
        staging_dir=tmp_path,
        vector_indexer=_CommitCheckingVectorWrapper(qdrant_store),
        document_tuple_deleter=_delete_tuples_after_commit,
    )

    # Delete doc_parent via ReconciliationService (keep doc_child observed so 1/2 < breaker min=10)
    reconciler = ReconciliationService(
        policy=DeleteCircuitBreakerPolicy(max_fraction=0.5, min_corpus=10),
        lifecycle_service=lifecycle,
    )
    rec_res = await reconciler.reconcile(
        tenant_id=tenant_a,
        observed_document_ids=[doc_child],
        actor_id="sync-bot",
        connector_id="gdrive-corp",
    )
    assert rec_res.deleted_document_ids == (doc_parent,)
    assert external_events == [f"qdrant:{doc_parent}", f"openfga:{doc_parent}"]

    # Verify 0 Qdrant points remain for doc_parent (unfiltered count)
    parent_cnt = await qdrant_store.client.count(
        collection_name=qdrant_store.collection_name,
        count_filter=models.Filter(
            must=[
                models.FieldCondition(
                    key="tenant_id",
                    match=models.MatchValue(value=str(tenant_a)),
                ),
                models.FieldCondition(
                    key="document_id",
                    match=models.MatchValue(value=str(doc_parent)),
                ),
            ]
        ),
        exact=True,
    )
    assert parent_cnt.count == 0

    # Verify OpenFGA deleted BOTH object=document:<doc_parent> AND child parent-link tuple!
    assert not await authorizer.check_document_access(
        tenant_id=tenant_a,
        document_id=doc_parent,
        user_id="alice",
    )
    assert not await authorizer.check_document_access(
        tenant_id=tenant_a,
        document_id=doc_child,
        user_id="alice",
    )

    # Repeat delete_document on already-tombstoned doc_parent is 100% idempotent
    repeat_del = await lifecycle.delete_document(
        tenant_id=tenant_a,
        document_id=doc_parent,
        deleted_by="admin",
        reason="admin",
    )
    assert repeat_del.already_tombstoned is True

    # Delayed re-ingestion of tombstoned doc_parent rejects fail-closed and stages 0 dark vectors
    with pytest.raises(DocumentTombstonedError):
        await pipeline.ingest(
            IngestionRequest(
                tenant_id=tenant_a,
                document_id=doc_parent,
                title="Delayed Resurrection Attempt",
                source_uri="s3://falcon/resurrect.md",
                filename="resurrect.md",
                mime_type="text/markdown",
                content=b"# 1. Zombie\n\nOut of order connector event.",
                created_by="sync-bot",
            )
        )
    zombie_cnt = await qdrant_store.client.count(
        collection_name=qdrant_store.collection_name,
        count_filter=models.Filter(
            must=[
                models.FieldCondition(
                    key="tenant_id",
                    match=models.MatchValue(value=str(tenant_a)),
                ),
                models.FieldCondition(
                    key="document_id",
                    match=models.MatchValue(value=str(doc_parent)),
                ),
            ]
        ),
        exact=True,
    )
    assert zombie_cnt.count == 0


class _SpyVectorIndexer:
    """Delegating VectorIndexer that records staging and injects deterministic faults."""

    def __init__(
        self,
        inner: QdrantHybridStore,
        *,
        after_first_stage: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        self._inner = inner
        self._after_first_stage = after_first_stage
        self.staged: list[tuple[UUID, tuple[str, ...]]] = []
        self.failing_document_ids: set[UUID] = set()

    async def stage_inactive_version_children(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        version_id: UUID,
        children: Sequence[ChildChunkForIndexing],
        reusable_fingerprints: frozenset[str] = frozenset(),
        batch_size: int = 64,
        staging_token: str | None = None,
    ) -> tuple[str, ...]:
        pids = await self._inner.stage_inactive_version_children(
            tenant_id=tenant_id,
            document_id=document_id,
            version_id=version_id,
            children=children,
            reusable_fingerprints=reusable_fingerprints,
            batch_size=batch_size,
            staging_token=staging_token,
        )
        self.staged.append((version_id, pids))
        callback, self._after_first_stage = self._after_first_stage, None
        if callback is not None:
            await callback()
        return pids

    async def activate_version_and_prune(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        active_version_id: UUID,
        staged_point_ids: Sequence[str] = (),
        timeout_seconds: float = 3.0,
    ) -> None:
        await self._inner.activate_version_and_prune(
            tenant_id=tenant_id,
            document_id=document_id,
            active_version_id=active_version_id,
            staged_point_ids=staged_point_ids,
            timeout_seconds=timeout_seconds,
        )

    async def delete_staged_points(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        point_ids: Sequence[str],
    ) -> None:
        await self._inner.delete_staged_points(
            tenant_id=tenant_id, document_id=document_id, point_ids=point_ids
        )

    async def delete_version_points(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        version_id: UUID,
    ) -> None:
        await self._inner.delete_version_points(
            tenant_id=tenant_id, document_id=document_id, version_id=version_id
        )

    async def delete_document_points(self, *, tenant_id: UUID, document_id: UUID) -> None:
        if document_id in self.failing_document_ids:
            raise RuntimeError(f"transient Qdrant outage for {document_id}")
        await self._inner.delete_document_points(tenant_id=tenant_id, document_id=document_id)


async def _scroll_document_points(
    store: QdrantHybridStore, tenant_id: UUID, document_id: UUID
) -> list[models.Record]:
    points, _ = await store.client.scroll(
        collection_name=store.collection_name,
        scroll_filter=models.Filter(
            must=[
                models.FieldCondition(
                    key="tenant_id", match=models.MatchValue(value=str(tenant_id))
                ),
                models.FieldCondition(
                    key="document_id", match=models.MatchValue(value=str(document_id))
                ),
            ]
        ),
        limit=500,
        with_payload=True,
    )
    return list(points)


def _md_request(tenant_id: UUID, document_id: UUID, body: str, **extra: str) -> IngestionRequest:
    return IngestionRequest(
        tenant_id=tenant_id,
        document_id=document_id,
        title="Concurrent Doc",
        source_uri=f"s3://falcon/{document_id}.md",
        filename=f"{document_id}.md",
        mime_type="text/markdown",
        content=body.encode(),
        created_by="ops@falcon.example",
        connector_id=extra.get("connector_id"),
    )


async def test_concurrent_writers_stage_disjoint_points_and_loser_rollback_spares_winner(
    lifecycle_p3a_env: dict[str, object],
) -> None:
    """W2 stages predicted V2; W1 commits V2; W2 then fails: W1's active points must survive."""
    tenant_a = lifecycle_p3a_env["tenant_a"]
    qdrant_store = lifecycle_p3a_env["qdrant_store"]
    assert isinstance(tenant_a, UUID)
    assert isinstance(qdrant_store, QdrantHybridStore)

    doc_id = uuid4()
    w1_pipeline = TenantIngestionPipeline(vector_indexer=qdrant_store)
    v1 = await w1_pipeline.ingest(
        _md_request(tenant_a, doc_id, "# 1. Base\n\nBaseline propulsion policy text version one.")
    )
    assert v1.version_num == 1

    w1_results: list[IngestionResult] = []

    async def _w1_commits_v2_while_w2_is_staged() -> None:
        w1_results.append(
            await w1_pipeline.ingest(
                _md_request(
                    tenant_a,
                    doc_id,
                    "# 1. Base\n\nWriter one rewrote the propulsion policy for orbital windows.",
                )
            )
        )

    async def _w2_fails_before_publish(_session: AsyncSession) -> None:
        raise RuntimeError("simulated W2 failure after dark staging")

    w2_spy = _SpyVectorIndexer(qdrant_store, after_first_stage=_w1_commits_v2_while_w2_is_staged)
    w2_pipeline = TenantIngestionPipeline(
        vector_indexer=w2_spy, before_publish_hook=_w2_fails_before_publish
    )
    with pytest.raises(RuntimeError, match="simulated W2 failure"):
        await w2_pipeline.ingest(
            _md_request(
                tenant_a,
                doc_id,
                "# 1. Base\n\nWriter two competing rewrite about thermal shielding checks.",
            )
        )

    assert len(w1_results) == 1
    w1_res = w1_results[0]
    assert w1_res.version_num == 2

    # W2 predicted the same V2 (version_id) yet staged strictly disjoint point IDs
    w2_predicted_vid, w2_v2_pids = w2_spy.staged[0]
    assert w2_predicted_vid == w1_res.version_id
    assert w2_v2_pids

    # W1's committed V2 points remain active and retrievable after W2 rollback cleanup
    remaining = await _scroll_document_points(qdrant_store, tenant_a, doc_id)
    remaining_ids = {str(pt.id) for pt in remaining}
    assert not (remaining_ids & {pid for _, pids in w2_spy.staged for pid in pids})
    assert remaining
    for pt in remaining:
        assert pt.payload is not None
        assert pt.payload["version_id"] == str(w1_res.version_id)
        assert pt.payload["is_active"] is True
    retrieved = await qdrant_store.client.retrieve(
        collection_name=qdrant_store.collection_name,
        ids=sorted(remaining_ids),
        with_payload=True,
    )
    assert {str(pt.id) for pt in retrieved} == remaining_ids

    async with tenant_scoped_session(tenant_a) as session_a:
        doc_row = await session_a.scalar(select(Document).where(Document.id == doc_id))
        assert doc_row is not None
        assert doc_row.active_version_num == 2
        assert doc_row.active_version_id == w1_res.version_id


async def test_reconcile_partial_failure_continues_and_next_tick_self_heals(
    lifecycle_p3a_env: dict[str, object],
    tmp_path: Path,
) -> None:
    """Transient purge error on D1 never aborts D2/D3; the 24h tombstone sweep heals D1."""
    tenant_a = lifecycle_p3a_env["tenant_a"]
    qdrant_store = lifecycle_p3a_env["qdrant_store"]
    authorizer = lifecycle_p3a_env["authorizer"]
    assert isinstance(tenant_a, UUID)
    assert isinstance(qdrant_store, QdrantHybridStore)
    assert isinstance(authorizer, OpenFgaAuthorizer)

    pipeline = TenantIngestionPipeline(vector_indexer=qdrant_store)
    d1, d2, d3, d_keep = uuid4(), uuid4(), uuid4(), uuid4()
    for did in (d1, d2, d3, d_keep):
        await pipeline.ingest(
            _md_request(
                tenant_a,
                did,
                f"# 1. Sync\n\nConnector synchronized body for document {did}.",
                connector_id="gdrive-corp",
            )
        )
    for did in (d1, d2, d3):
        await authorizer.grant_document_user_relation(
            tenant_id=tenant_a, document_id=did, user_id="alice", relation="viewer"
        )
        staged_dir = tmp_path / tenant_a.hex / did.hex
        staged_dir.mkdir(parents=True)
        (staged_dir / "artifact.enc").write_bytes(b"ciphertext")

    spy = _SpyVectorIndexer(qdrant_store)
    spy.failing_document_ids.add(d1)

    async def _delete_tuples(tid: UUID, did: UUID) -> int:
        if did in spy.failing_document_ids:
            raise RuntimeError(f"transient OpenFGA outage for {did}")
        return await authorizer.delete_document_tuples(tenant_id=tid, document_id=did)

    lifecycle = DocumentLifecycleService(
        staging_dir=tmp_path,
        vector_indexer=spy,
        document_tuple_deleter=_delete_tuples,
    )
    reconciler = ReconciliationService(
        policy=DeleteCircuitBreakerPolicy(max_fraction=0.9, min_corpus=10),
        lifecycle_service=lifecycle,
    )

    with pytest.raises(ExceptionGroup) as excinfo:
        await reconciler.reconcile(
            tenant_id=tenant_a,
            observed_document_ids=[d_keep],
            actor_id="sync-bot",
            connector_id="gdrive-corp",
        )
    assert len(excinfo.value.exceptions) == 1
    assert str(d1) in str(excinfo.value.exceptions[0])

    # 1. Local staging purged for ALL three documents
    for did in (d1, d2, d3):
        assert not (tmp_path / tenant_a.hex / did.hex).exists()

    # 2. D2/D3 fully purged; D1 (failed) still has Qdrant points and its OpenFGA tuple
    for did in (d2, d3):
        assert await _scroll_document_points(qdrant_store, tenant_a, did) == []
        assert not await authorizer.check_document_access(
            tenant_id=tenant_a, document_id=did, user_id="alice"
        )
    assert await _scroll_document_points(qdrant_store, tenant_a, d1)
    assert await authorizer.check_document_access(
        tenant_id=tenant_a, document_id=d1, user_id="alice"
    )
    assert await _scroll_document_points(qdrant_store, tenant_a, d_keep)

    # 3. Transient error clears -> next tick's 24h tombstone sweep self-heals D1
    spy.failing_document_ids.clear()
    heal = await reconciler.reconcile(
        tenant_id=tenant_a,
        observed_document_ids=[d_keep],
        actor_id="sync-bot",
        connector_id="gdrive-corp",
    )
    assert heal.deleted_document_ids == ()
    assert await _scroll_document_points(qdrant_store, tenant_a, d1) == []
    assert not await authorizer.check_document_access(
        tenant_id=tenant_a, document_id=d1, user_id="alice"
    )
    assert await _scroll_document_points(qdrant_store, tenant_a, d_keep)
