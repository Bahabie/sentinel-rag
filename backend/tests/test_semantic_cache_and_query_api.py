"""Unit & live Redis Stack + POST /api/v1/query tests for ACL semantic cache and query schemas."""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import jwt
import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError
from sqlalchemy import delete, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from backend.app.api.schemas import QueryRequest
from backend.app.authz import (
    AccessibleDocumentsOutcome,
    OpenFgaAuthorizer,
    OpenFgaClient,
    OpenFgaStoreBinding,
    clear_openfga_binding_cache,
    ensure_openfga_store_and_model,
)
from backend.app.cache import (
    AclScopeResolver,
    SemanticCacheService,
    build_cache_partition_key,
)
from backend.app.core.config import (
    Settings,
    get_openfga_settings,
    get_qdrant_settings,
    get_redis_settings,
    get_settings,
)
from backend.app.db.models import (
    AuditLog,
    Document,
    DocumentChunk,
    DocumentTombstone,
    DocumentVersion,
    PiiVaultEntry,
    Tenant,
)
from backend.app.db.session import dispose_runtime_engine
from backend.app.main import create_app
from backend.app.retrieval import (
    DeterministicHashHybridEmbedder,
    DeterministicLexicalReranker,
    GroundedQueryService,
    QdrantHybridStore,
)
from backend.app.security.context import TenantContext
from worker.app.ingestion import IngestionRequest, TenantIngestionPipeline

_PURE_LOWER_HEX_RE = re.compile(r"^[0-9a-f]+$")


def _mint_jwt(
    settings: Settings,
    *,
    tenant_id: UUID,
    user_id: str,
    roles: tuple[str, ...] = ("analyst",),
) -> str:
    now = datetime.now(tz=UTC)
    payload: dict[str, Any] = {
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=15)).timestamp()),
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "tenant_id": str(tenant_id),
        "user_id": user_id,
        "roles": list(roles),
    }
    return jwt.encode(payload, settings.require_jwt_secret_key(), algorithm=settings.jwt_algorithm)


def test_query_request_forbids_smuggled_fields_and_enforces_bounds() -> None:
    """QueryRequest rejects body-smuggled tenant_id, oversized/null queries, and invalid top_n."""
    valid = QueryRequest(query="  PROJECT-FALCON avionics telemetry  ", top_k=20, rerank_top_n=5)
    assert valid.query == "PROJECT-FALCON avionics telemetry"

    for smuggled_key in ("tenant_id", "user_id", "acl_scope_hash", "roles"):
        with pytest.raises(ValidationError):
            QueryRequest.model_validate(
                {"query": "telemetry", smuggled_key: str(uuid4())},
            )

    with pytest.raises(ValidationError):
        QueryRequest(query="   ")
    with pytest.raises(ValidationError):
        QueryRequest(query="bad\x00query")
    with pytest.raises(ValidationError):
        QueryRequest(query="x" * 4097)
    with pytest.raises(ValidationError):
        QueryRequest(query="telemetry", top_k=51)
    with pytest.raises(ValidationError):
        QueryRequest(query="telemetry", top_k=20, rerank_top_n=21)
    with pytest.raises(ValidationError, match="cannot exceed top_k"):
        QueryRequest(query="telemetry", top_k=4, rerank_top_n=5)


def test_pure_hex_partition_tags_and_full_query_parameter_partitioning() -> None:
    """All 4 RediSearch TAG fields are pure lowercase hex and partition all query parameters."""
    tid = uuid4()
    scope_hash = "e" * 64
    base = build_cache_partition_key(
        tenant_id=tid,
        acl_scope_hash=scope_hash,
        embedder_model_id="BAAI/bge-small-en-v1.5+Qdrant/bm25",
        reranker_model_id="Xenova/ms-marco-MiniLM-L-6-v2",
        dense_dim=384,
        cache_prompt_version="phase3b-grounded-retrieval-v1",
        top_k=20,
        rerank_top_n=5,
        rerank_min_score=0.05,
    )

    for tag in (
        base.tenant_tag_hex,
        base.acl_scope_hash,
        base.model_version_tag_hex,
        base.prompt_version_tag_hex,
    ):
        assert _PURE_LOWER_HEX_RE.fullmatch(tag) is not None

    assert len(base.tenant_tag_hex) == 32
    assert len(base.model_version_tag_hex) == 64
    assert len(base.prompt_version_tag_hex) == 64

    diff_top_k = build_cache_partition_key(
        tenant_id=tid,
        acl_scope_hash=scope_hash,
        embedder_model_id="BAAI/bge-small-en-v1.5+Qdrant/bm25",
        reranker_model_id="Xenova/ms-marco-MiniLM-L-6-v2",
        dense_dim=384,
        cache_prompt_version="phase3b-grounded-retrieval-v1",
        top_k=30,
        rerank_top_n=5,
        rerank_min_score=0.05,
    )
    diff_top_n = build_cache_partition_key(
        tenant_id=tid,
        acl_scope_hash=scope_hash,
        embedder_model_id="BAAI/bge-small-en-v1.5+Qdrant/bm25",
        reranker_model_id="Xenova/ms-marco-MiniLM-L-6-v2",
        dense_dim=384,
        cache_prompt_version="phase3b-grounded-retrieval-v1",
        top_k=20,
        rerank_top_n=10,
        rerank_min_score=0.05,
    )
    diff_min_score = build_cache_partition_key(
        tenant_id=tid,
        acl_scope_hash=scope_hash,
        embedder_model_id="BAAI/bge-small-en-v1.5+Qdrant/bm25",
        reranker_model_id="Xenova/ms-marco-MiniLM-L-6-v2",
        dense_dim=384,
        cache_prompt_version="phase3b-grounded-retrieval-v1",
        top_k=20,
        rerank_top_n=5,
        rerank_min_score=0.25,
    )
    diff_reranker = build_cache_partition_key(
        tenant_id=tid,
        acl_scope_hash=scope_hash,
        embedder_model_id="BAAI/bge-small-en-v1.5+Qdrant/bm25",
        reranker_model_id="Xenova/ms-marco-MiniLM-L-12-v2",
        dense_dim=384,
        cache_prompt_version="phase3b-grounded-retrieval-v1",
        top_k=20,
        rerank_top_n=5,
        rerank_min_score=0.05,
    )

    assert base.prompt_version_tag_hex != diff_top_k.prompt_version_tag_hex
    assert base.prompt_version_tag_hex != diff_top_n.prompt_version_tag_hex
    assert base.prompt_version_tag_hex != diff_min_score.prompt_version_tag_hex
    assert base.model_version_tag_hex != diff_reranker.model_version_tag_hex


class _StubListObjectsAuthorizer:
    """Stub authorizer testing exact >= ListObjects truncation guard without DB checkout."""

    def __init__(self, outcome: AccessibleDocumentsOutcome) -> None:
        self._outcome = outcome
        self._binding = OpenFgaStoreBinding(
            store_id="01JFA000000000000000000001",
            authorization_model_id="01JFA000000000000000000002",
        )

    @property
    def binding(self) -> OpenFgaStoreBinding:
        return self._binding

    async def list_accessible_documents(
        self,
        *,
        tenant_id: UUID,
        user_id: str,
        relation: str = "viewer",
    ) -> AccessibleDocumentsOutcome:
        return self._outcome


async def test_acl_scope_resolver_enforces_strict_ge_truncation_guard() -> None:
    """len(accessible_doc_ids) >= max_acl_docs marks cache_eligible=False (Refinement #1)."""
    with pytest.raises(ValueError, match="950"):
        AclScopeResolver(
            authorizer=_StubListObjectsAuthorizer(
                AccessibleDocumentsOutcome(document_ids=(), ok=True)
            ),
            max_acl_docs=951,
        )

    actor = TenantContext(tenant_id=uuid4(), user_id="alice", roles=("reader",))

    # 1. Exact boundary len(docs) == max_acl_docs (5 == 5) must trigger >= truncation guard!
    at_cap_docs = tuple(uuid4() for _ in range(5))
    resolver_at_cap = AclScopeResolver(
        authorizer=_StubListObjectsAuthorizer(
            AccessibleDocumentsOutcome(document_ids=at_cap_docs, ok=True)
        ),
        max_acl_docs=5,
    )
    snap_cap = await resolver_at_cap.resolve_scope(actor=actor)
    assert snap_cap.cache_eligible is False
    assert snap_cap.acl_scope_hash is None
    assert snap_cap.ineligible_reason == "acl_doc_cap_reached"

    # 2. Zero accessible docs must mark cache_eligible=False
    resolver_zero = AclScopeResolver(
        authorizer=_StubListObjectsAuthorizer(AccessibleDocumentsOutcome(document_ids=(), ok=True)),
        max_acl_docs=500,
    )
    snap_zero = await resolver_zero.resolve_scope(actor=actor)
    assert snap_zero.cache_eligible is False
    assert snap_zero.ineligible_reason == "zero_accessible_documents"

    # 3. OpenFGA transport failure must mark cache_eligible=False
    resolver_err = AclScopeResolver(
        authorizer=_StubListObjectsAuthorizer(
            AccessibleDocumentsOutcome(
                document_ids=(),
                ok=False,
                error_reason="openfga_unavailable",
            )
        ),
        max_acl_docs=500,
    )
    snap_err = await resolver_err.resolve_scope(actor=actor)
    assert snap_err.cache_eligible is False
    assert snap_err.ineligible_reason == "openfga_unavailable"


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


async def test_live_post_query_api_cache_hit_rbac_and_uniform_confidence_refusal() -> None:
    """POST /api/v1/query enforces JWT/RBAC, serves Redis hits, and unifies refusal responses."""
    await dispose_runtime_engine()
    clear_openfga_binding_cache()

    settings = get_settings()
    tenant_a = uuid4()
    doc_id = uuid4()
    run_tag = uuid4().hex[:10]
    collection_name = f"sentinel_test_p3b_api_{run_tag}"
    index_name = f"sentinel_test_semcache_{run_tag}"
    key_prefix = f"sentinel:test:p3b:{run_tag}:"

    async with _migration_tenant_session(tenant_a) as admin:
        admin.add(
            Tenant(
                tenant_id=tenant_a,
                id=tenant_a,
                slug=f"p3b-api-{run_tag}",
                name="Project Falcon API",
                is_active=True,
            )
        )

    embedder = DeterministicHashHybridEmbedder(dense_dim=384)
    reranker = DeterministicLexicalReranker()

    async with (
        QdrantHybridStore.from_settings(
            get_qdrant_settings(),
            embedder=embedder,
            collection_name_override=collection_name,
        ) as qdrant_store,
        OpenFgaClient.from_settings(get_openfga_settings()) as fga_client,
        SemanticCacheService.from_settings(
            get_redis_settings(),
            dense_dim=embedder.dense_dim,
            index_name_override=index_name,
            key_prefix_override=key_prefix,
        ) as semantic_cache,
    ):
        binding = await ensure_openfga_store_and_model(
            fga_client,
            settings=get_openfga_settings(),
            store_name_override="sentinel-rag-pytest",
            use_cache=False,
        )
        authorizer = OpenFgaAuthorizer(client=fga_client, binding=binding)
        query_service = GroundedQueryService(
            vector_store=qdrant_store,
            authorizer=authorizer,
            reranker=reranker,
            semantic_cache=semantic_cache,
            rerank_min_score=0.05,
        )
        app = create_app(settings, query_service=query_service)

        try:
            pipeline = TenantIngestionPipeline(vector_indexer=qdrant_store)
            await pipeline.ingest(
                IngestionRequest(
                    tenant_id=tenant_a,
                    document_id=doc_id,
                    title="PROJECT-FALCON Guidance Telemetry",
                    source_uri="s3://falcon/guidance.md",
                    filename="guidance.md",
                    mime_type="text/markdown",
                    content=(
                        b"# 1. Kalman Navigation Loop\n\n"
                        b"Inertial star-tracker fusion updates quaternion state every 5 ms."
                    ),
                    created_by="alice@falcon.example",
                )
            )
            await authorizer.grant_document_user_relation(
                tenant_id=tenant_a,
                document_id=doc_id,
                user_id="alice",
                relation="viewer",
            )

            alice_token = _mint_jwt(settings, tenant_id=tenant_a, user_id="alice")
            bob_ungranted_token = _mint_jwt(settings, tenant_id=tenant_a, user_id="bob")
            billing_token = _mint_jwt(
                settings,
                tenant_id=tenant_a,
                user_id="alice",
                roles=("billing_only",),
            )

            transport = ASGITransport(app=app)
            async with AsyncClient(transport=transport, base_url="http://testserver") as client:
                # 1. Missing token -> 401; insufficient RBAC role -> 403; smuggled tenant_id -> 422
                unauth = await client.post("/api/v1/query", json={"query": "Kalman quaternion"})
                assert unauth.status_code == 401

                forbidden = await client.post(
                    "/api/v1/query",
                    headers={"Authorization": f"Bearer {billing_token}"},
                    json={"query": "Kalman quaternion"},
                )
                assert forbidden.status_code == 403

                smuggled = await client.post(
                    "/api/v1/query",
                    headers={"Authorization": f"Bearer {alice_token}"},
                    json={"query": "Kalman quaternion", "tenant_id": str(uuid4())},
                )
                assert smuggled.status_code == 422

                # 2. Unauthorized Bob querying exact secret term & Alice querying unrelated noise
                #    BOTH receive uniform confidence_refused=True, citations=[], and 0 Redis keys!
                bob_denied = await client.post(
                    "/api/v1/query",
                    headers={"Authorization": f"Bearer {bob_ungranted_token}"},
                    json={"query": "Kalman star-tracker quaternion state"},
                )
                assert bob_denied.status_code == 200
                bob_body = bob_denied.json()
                assert bob_body["citations"] == []
                assert bob_body["cache_hit"] is False
                assert bob_body["confidence_refused"] is True

                alice_noise = await client.post(
                    "/api/v1/query",
                    headers={"Authorization": f"Bearer {alice_token}"},
                    json={"query": "antarctic penguin migration breeding colony"},
                )
                assert alice_noise.status_code == 200
                noise_body = alice_noise.json()
                assert noise_body["citations"] == []
                assert noise_body["cache_hit"] is False
                assert noise_body["confidence_refused"] is True

                keys_after_refusals = [
                    k async for k in semantic_cache.client.scan_iter(match=f"{key_prefix}*")
                ]
                assert keys_after_refusals == []

                # 3. First authorized query misses cache, populates Redis, returns grounded citation
                first = await client.post(
                    "/api/v1/query",
                    headers={"Authorization": f"Bearer {alice_token}"},
                    json={"query": "Kalman star-tracker quaternion state", "top_k": 10},
                )
                assert first.status_code == 200
                first_body = first.json()
                assert first_body["cache_hit"] is False
                assert first_body["confidence_refused"] is False
                assert len(first_body["acl_scope_hash_prefix"]) == 12
                assert len(first_body["citations"]) == 1
                cit = first_body["citations"][0]
                assert cit["document_id"] == str(doc_id)
                assert cit["document_title"] == "PROJECT-FALCON Guidance Telemetry"
                assert cit["version_num"] == 1
                assert cit["section_path"] == ["1. Kalman Navigation Loop"]
                assert cit["bboxes"] == []
                assert "quaternion state every 5 ms" in cit["child_text"]
                assert "quaternion state every 5 ms" in cit["parent_text"]

                # 4. Repeat query hits ACL-scoped Redis semantic cache
                second = await client.post(
                    "/api/v1/query",
                    headers={"Authorization": f"Bearer {alice_token}"},
                    json={"query": "Kalman star-tracker quaternion state", "top_k": 10},
                )
                assert second.status_code == 200
                second_body = second.json()
                assert second_body["cache_hit"] is True
                assert second_body["confidence_refused"] is False
                assert second_body["citations"] == first_body["citations"]

                # 5. use_cache=False bypasses Redis lookup
                bypassed = await client.post(
                    "/api/v1/query",
                    headers={"Authorization": f"Bearer {alice_token}"},
                    json={
                        "query": "Kalman star-tracker quaternion state",
                        "top_k": 10,
                        "use_cache": False,
                    },
                )
                assert bypassed.status_code == 200
                assert bypassed.json()["cache_hit"] is False
        finally:
            await semantic_cache.drop_index_and_keys()
            await qdrant_store.client.delete_collection(collection_name)
            await authorizer.delete_document_tuples(tenant_id=tenant_a, document_id=doc_id)
            async with _migration_tenant_session(tenant_a) as cleanup:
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
