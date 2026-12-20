"""Live Qdrant + OpenFGA + PgBouncer FORCE RLS hybrid retrieval & pre-rerank BatchCheck tests."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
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
    format_folder_object,
    format_user_principal,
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
    DENSE_VECTOR_NAME,
    FORBIDDEN_QDRANT_TEXT_KEYS,
    SPARSE_VECTOR_NAME,
    DeterministicHashHybridEmbedder,
    HybridRetrievalService,
    QdrantHybridStore,
)
from backend.app.security.context import TenantContext
from worker.app.ingestion import IngestionRequest, TenantIngestionPipeline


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
async def retrieval_harness() -> AsyncIterator[dict[str, object]]:
    """Provision isolated Tenant A/B in Postgres, an isolated Qdrant collection, & OpenFGA store."""
    await dispose_runtime_engine()
    clear_openfga_binding_cache()
    tenant_a = uuid4()
    tenant_b = uuid4()
    collection_name = f"sentinel_test_p3a_{uuid4().hex[:12]}"
    store_name = "sentinel-rag-pytest"

    for tid, slug_prefix, name in (
        (tenant_a, "p3a-falcon", "Project Falcon"),
        (tenant_b, "p3a-orion", "Project Orion"),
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

    qdrant_settings = get_qdrant_settings()
    fga_settings = get_openfga_settings()
    embedder = DeterministicHashHybridEmbedder(dense_dim=384)

    async with (
        QdrantHybridStore.from_settings(
            qdrant_settings,
            embedder=embedder,
            collection_name_override=collection_name,
        ) as qdrant_store,
        OpenFgaClient.from_settings(fga_settings) as fga_client,
    ):
        await qdrant_store.ensure_and_verify_collection()
        binding_first = await ensure_openfga_store_and_model(
            fga_client,
            settings=fga_settings,
            store_name_override=store_name,
            use_cache=False,
        )
        # Second uncached bootstrap call must reuse identical store_id & authorization_model_id
        binding_second = await ensure_openfga_store_and_model(
            fga_client,
            settings=fga_settings,
            store_name_override=store_name,
            use_cache=False,
        )
        assert binding_first == binding_second
        authorizer = OpenFgaAuthorizer(client=fga_client, binding=binding_first)

        try:
            yield {
                "tenant_a": tenant_a,
                "tenant_b": tenant_b,
                "qdrant_store": qdrant_store,
                "fga_client": fga_client,
                "authorizer": authorizer,
                "collection_name": collection_name,
            }
        finally:
            await qdrant_store.client.delete_collection(collection_name)
            for tid in (tenant_a, tenant_b):
                async with _migration_tenant_session(tid) as cleanup:
                    doc_ids = list(
                        (
                            await cleanup.scalars(
                                select(Document.id).where(Document.tenant_id == tid)
                            )
                        ).all()
                    )
                    for did in doc_ids:
                        await authorizer.delete_document_tuples(
                            tenant_id=tid,
                            document_id=did,
                        )
                    await cleanup.execute(
                        update(Document)
                        .where(Document.tenant_id == tid)
                        .values(active_version_id=None, active_version_num=None, parent_id=None)
                    )
                    await cleanup.execute(delete(AuditLog).where(AuditLog.tenant_id == tid))
                    await cleanup.execute(
                        delete(PiiVaultEntry).where(PiiVaultEntry.tenant_id == tid)
                    )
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
            clear_openfga_binding_cache()
            await dispose_runtime_engine()


async def test_live_qdrant_tiered_isolation_metadata_only_payloads_and_rls_hydration(
    retrieval_harness: dict[str, object],
) -> None:
    """Proves m=0/payload_m=16/is_tenant=True, metadata-only Qdrant, and zero cross-tenant bleed."""
    tenant_a = retrieval_harness["tenant_a"]
    tenant_b = retrieval_harness["tenant_b"]
    qdrant_store = retrieval_harness["qdrant_store"]
    authorizer = retrieval_harness["authorizer"]
    assert isinstance(tenant_a, UUID) and isinstance(tenant_b, UUID)
    assert isinstance(qdrant_store, QdrantHybridStore)
    assert isinstance(authorizer, OpenFgaAuthorizer)

    # 1. Inspect live Qdrant catalog directly
    col_info = await qdrant_store.client.get_collection(qdrant_store.collection_name)
    assert col_info.config.hnsw_config.m == 0
    assert col_info.config.hnsw_config.payload_m == 16
    assert col_info.payload_schema is not None
    assert col_info.payload_schema["tenant_id"].params is not None
    assert getattr(col_info.payload_schema["tenant_id"].params, "is_tenant", None) is True

    pipeline = TenantIngestionPipeline(vector_indexer=qdrant_store)
    doc_falcon = uuid4()
    doc_orion = uuid4()

    # Both tenants share rare BM25 token ZYPHR9917X and dense phrasing, plus identical actor ID!
    shared_actor = "contractor.alex@consulting.example"
    await pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=doc_falcon,
            title="PROJECT-FALCON Avionics Spec",
            source_uri="s3://falcon/avionics.md",
            filename="avionics.md",
            mime_type="text/markdown",
            content=(
                b"# 1. Flight Control Telemetry\n\n"
                b"Protocol codeword ZYPHR9917X governs PROJECT-FALCON thrust vector calibration."
            ),
            created_by=shared_actor,
        )
    )
    await pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_b,
            document_id=doc_orion,
            title="PROJECT-ORION Propulsion Spec",
            source_uri="s3://orion/propulsion.md",
            filename="propulsion.md",
            mime_type="text/markdown",
            content=(
                b"# 1. Flight Control Telemetry\n\n"
                b"Protocol codeword ZYPHR9917X governs PROJECT-ORION orbital thruster burn."
            ),
            created_by=shared_actor,
        )
    )

    # 2. Scroll live Qdrant unfiltered: verify strictly metadata-only child payloads (zero text!)
    all_records, _ = await qdrant_store.client.scroll(
        collection_name=qdrant_store.collection_name,
        limit=100,
        with_payload=True,
        with_vectors=False,
    )
    assert len(all_records) >= 2
    for rec in all_records:
        assert rec.payload is not None
        assert set(rec.payload.keys()) == ALLOWED_QDRANT_PAYLOAD_KEYS
        assert FORBIDDEN_QDRANT_TEXT_KEYS.isdisjoint(rec.payload.keys())
        assert rec.payload["chunk_type"] == "child"
        assert rec.payload["is_active"] is True
        serialized_payload = str(rec.payload)
        assert "PROJECT-FALCON" not in serialized_payload
        assert "PROJECT-ORION" not in serialized_payload
        assert "ZYPHR9917X" not in serialized_payload

    # Grant shared_actor viewer access in BOTH tenants under their respective tenant-scoped tuples
    await authorizer.grant_document_user_relation(
        tenant_id=tenant_a,
        document_id=doc_falcon,
        user_id=shared_actor,
        relation="viewer",
    )
    await authorizer.grant_document_user_relation(
        tenant_id=tenant_b,
        document_id=doc_orion,
        user_id=shared_actor,
        relation="viewer",
    )

    retrieval = HybridRetrievalService(vector_store=qdrant_store, authorizer=authorizer)

    # 3. Tenant A query hydrates ONLY PROJECT-FALCON from PostgreSQL under FORCE RLS
    actor_a = TenantContext(tenant_id=tenant_a, user_id=shared_actor, roles=("reader",))
    res_a = await retrieval.retrieve_authorized_children(
        actor=actor_a,
        query_text="ZYPHR9917X flight control telemetry",
        top_k=10,
    )
    assert len(res_a.chunks) >= 1
    assert all(c.tenant_id == tenant_a and c.document_id == doc_falcon for c in res_a.chunks)
    assert any("PROJECT-FALCON" in c.text_content for c in res_a.chunks)
    assert all("PROJECT-ORION" not in c.text_content for c in res_a.chunks)
    assert res_a.chunks[0].section_path == ("1. Flight Control Telemetry",)
    assert res_a.denied_document_ids == ()

    # 4. Tenant B query with identical text & username hydrates ONLY PROJECT-ORION
    actor_b = TenantContext(tenant_id=tenant_b, user_id=shared_actor, roles=("reader",))
    res_b = await retrieval.retrieve_authorized_children(
        actor=actor_b,
        query_text="ZYPHR9917X flight control telemetry",
        top_k=10,
    )
    assert len(res_b.chunks) >= 1
    assert all(c.tenant_id == tenant_b and c.document_id == doc_orion for c in res_b.chunks)
    assert any("PROJECT-ORION" in c.text_content for c in res_b.chunks)
    assert all("PROJECT-FALCON" not in c.text_content for c in res_b.chunks)


async def test_live_openfga_revocation_inheritance_stale_hydration_drop_and_fail_closed(
    retrieval_harness: dict[str, object],
) -> None:
    """Proves instant ACL revocation, group/folder ReBAC, stale vector drop, and fail-closed."""
    tenant_a = retrieval_harness["tenant_a"]
    qdrant_store = retrieval_harness["qdrant_store"]
    authorizer = retrieval_harness["authorizer"]
    fga_client = retrieval_harness["fga_client"]
    assert isinstance(tenant_a, UUID)
    assert isinstance(qdrant_store, QdrantHybridStore)
    assert isinstance(authorizer, OpenFgaAuthorizer)
    assert isinstance(fga_client, OpenFgaClient)

    pipeline = TenantIngestionPipeline(vector_indexer=qdrant_store)
    doc_direct = uuid4()
    doc_group = uuid4()
    doc_folder = uuid4()
    folder_id = uuid4()

    for did, label in (
        (doc_direct, "Direct Board Memo KRYPTON77"),
        (doc_group, "Engineering Architecture KRYPTON77"),
        (doc_folder, "Folder Inherited Roadmap KRYPTON77"),
    ):
        await pipeline.ingest(
            IngestionRequest(
                tenant_id=tenant_a,
                document_id=did,
                title=label,
                source_uri=f"s3://falcon/{did}.md",
                filename=f"{did}.md",
                mime_type="text/markdown",
                content=f"# 1. {label}\n\nConfidential payload for {label}.".encode(),
                created_by="admin@falcon.example",
            )
        )

    alice = TenantContext(tenant_id=tenant_a, user_id="alice", roles=("analyst",))
    retrieval = HybridRetrievalService(vector_store=qdrant_store, authorizer=authorizer)

    # 1. Zero tuples granted -> all 3 candidate documents denied + audited under FORCE RLS
    denied_all = await retrieval.retrieve_authorized_children(
        actor=alice,
        query_text="KRYPTON77 confidential payload",
        top_k=10,
    )
    assert denied_all.chunks == ()
    assert set(denied_all.denied_document_ids) == {doc_direct, doc_group, doc_folder}
    assert denied_all.deny_audit_log_id is not None

    # 2. Grant direct viewer on doc_direct, nested group (subteam -> eng) on doc_group,
    #    and folder viewer on folder_id (parent of doc_folder)
    await authorizer.grant_document_user_relation(
        tenant_id=tenant_a,
        document_id=doc_direct,
        user_id="alice",
        relation="viewer",
    )
    await authorizer.grant_group_member(
        tenant_id=tenant_a,
        group_id="subteam-search",
        member_user_id="alice",
    )
    await authorizer.grant_group_member(
        tenant_id=tenant_a,
        group_id="eng-all",
        nested_group_id="subteam-search",
    )
    await authorizer.grant_document_group_relation(
        tenant_id=tenant_a,
        document_id=doc_group,
        group_id="eng-all",
        relation="viewer",
    )
    await authorizer.bind_document_parent_folder(
        tenant_id=tenant_a,
        document_id=doc_folder,
        folder_id=folder_id,
    )
    await fga_client.write_tuples(
        store_id=authorizer.binding.store_id,
        authorization_model_id=authorizer.binding.authorization_model_id,
        writes=[
            FgaTupleKey(
                user=format_user_principal(tenant_a, "alice"),
                relation="viewer",
                object=format_folder_object(tenant_a, folder_id),
            )
        ],
    )

    allowed_all = await retrieval.retrieve_authorized_children(
        actor=alice,
        query_text="KRYPTON77 confidential payload",
        top_k=10,
    )
    assert {c.document_id for c in allowed_all.chunks} == {doc_direct, doc_group, doc_folder}
    assert allowed_all.denied_document_ids == ()
    assert allowed_all.deny_audit_log_id is None

    # 3. Revoke direct tuple on doc_direct -> IMMEDIATE invisibility with zero Qdrant writes
    await authorizer.revoke_document_user_relation(
        tenant_id=tenant_a,
        document_id=doc_direct,
        user_id="alice",
        relation="viewer",
    )
    after_revoke = await retrieval.retrieve_authorized_children(
        actor=alice,
        query_text="KRYPTON77 confidential payload",
        top_k=10,
    )
    assert {c.document_id for c in after_revoke.chunks} == {doc_group, doc_folder}
    assert after_revoke.denied_document_ids == (doc_direct,)
    assert after_revoke.deny_audit_log_id is not None

    # Verify AuditLog row under FORCE RLS has decision="deny" and zero raw query/chunk text
    async with tenant_scoped_session(tenant_a) as session_a:
        audit_row = await session_a.scalar(
            select(AuditLog).where(AuditLog.id == after_revoke.deny_audit_log_id)
        )
        assert audit_row is not None
        assert audit_row.action == "retrieval.authz.deny"
        assert audit_row.details_json["decision"] == "deny"
        assert audit_row.details_json["denied_document_ids"] == [str(doc_direct)]
        assert "KRYPTON77" not in str(audit_row.details_json)

    # 4. Inject an orphaned Qdrant point for authorized doc_group with a bogus chunk_id not in DB:
    #    Post-BatchCheck Postgres RLS hydration must drop it cleanly!
    ghost_chunk_id = uuid4()
    q_vec = qdrant_store.embedder.embed_query("KRYPTON77 confidential payload")
    await qdrant_store.client.upsert(
        collection_name=qdrant_store.collection_name,
        points=[
            models.PointStruct(
                id=str(ghost_chunk_id),
                vector={
                    DENSE_VECTOR_NAME: list(q_vec.dense),
                    SPARSE_VECTOR_NAME: models.SparseVector(
                        indices=list(q_vec.sparse.indices),
                        values=list(q_vec.sparse.values),
                    ),
                },
                payload={
                    "tenant_id": str(tenant_a),
                    "document_id": str(doc_group),
                    "version_id": str(uuid4()),
                    "version_num": 99,
                    "chunk_id": str(ghost_chunk_id),
                    "parent_chunk_id": str(uuid4()),
                    "chunk_type": "child",
                    "chunk_index": 0,
                    "page_no": 1,
                    "content_sha256": "c" * 64,
                    "chunk_fingerprint": "d" * 64,
                    "is_active": True,
                },
            )
        ],
        wait=True,
    )
    hydrated_checked = await retrieval.retrieve_authorized_children(
        actor=alice,
        query_text="KRYPTON77 confidential payload",
        top_k=10,
    )
    assert all(c.chunk_id != ghost_chunk_id for c in hydrated_checked.chunks)
    assert hydrated_checked.stale_hydrated_dropped_count == 1

    # 5. Unreachable OpenFGA endpoint must fail closed returning 0 chunks + openfga_unavailable log
    async with OpenFgaClient(
        api_url="http://127.0.0.1:1",
        api_token="unreachable-openfga-token-minimum-32-bytes",
        timeout_seconds=0.25,
    ) as dead_fga:
        dead_retrieval = HybridRetrievalService(
            vector_store=qdrant_store,
            authorizer=OpenFgaAuthorizer(client=dead_fga, binding=authorizer.binding),
        )
        dead_res = await dead_retrieval.retrieve_authorized_children(
            actor=alice,
            query_text="KRYPTON77 confidential payload",
            top_k=10,
        )
        assert dead_res.chunks == ()
        assert dead_res.deny_audit_log_id is not None

    async with tenant_scoped_session(tenant_a) as session_a:
        dead_audit = await session_a.scalar(
            select(AuditLog).where(AuditLog.id == dead_res.deny_audit_log_id)
        )
        assert dead_audit is not None
        assert dead_audit.details_json["decision"] == "deny"
        assert dead_audit.details_json["reason"] == "openfga_unavailable"
