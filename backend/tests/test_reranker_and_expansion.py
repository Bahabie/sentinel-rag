"""Unit and live PgBouncer FORCE RLS tests for CrossEncoderReranker and ParentContextExpander."""

from __future__ import annotations

import io
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from typing import cast
from uuid import UUID, uuid4

import pytest
from pydantic import SecretStr, ValidationError
from sqlalchemy import delete, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from backend.app.authz import (
    OpenFgaAuthorizer,
    OpenFgaClient,
    clear_openfga_binding_cache,
    ensure_openfga_store_and_model,
)
from backend.app.core.config import (
    RedisSettings,
    Settings,
    get_openfga_settings,
    get_qdrant_settings,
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
from backend.app.retrieval import (
    BBoxValidationError,
    DeterministicHashHybridEmbedder,
    DeterministicLexicalReranker,
    FastEmbedCrossEncoderReranker,
    HybridRetrievalService,
    ParentContextExpander,
    QdrantHybridStore,
    RetrievedChildChunk,
    calibrate_logit_sigmoid,
    parse_and_validate_chunk_bboxes,
)
from backend.app.security.context import TenantContext
from worker.app.chunking import ChunkingConfig, HierarchicalChunker


def _make_child(
    *,
    tenant_id: UUID,
    document_id: UUID,
    version_id: UUID,
    parent_chunk_id: UUID,
    chunk_index: int,
    text_content: str,
    rrf_score: float = 0.5,
    section_path: tuple[str, ...] = ("1. Overview",),
) -> RetrievedChildChunk:
    return RetrievedChildChunk(
        tenant_id=tenant_id,
        document_id=document_id,
        version_id=version_id,
        version_num=1,
        chunk_id=uuid4(),
        parent_chunk_id=parent_chunk_id,
        chunk_index=chunk_index,
        rrf_score=rrf_score,
        text_content=text_content,
        contextual_prefix=None,
        section_path=section_path,
        page_no=1,
        bboxes=({"page_no": 1, "bbox": [0.1, 0.2, 0.8, 0.35]},),
        content_sha256="a" * 64,
        chunk_fingerprint="b" * 64,
    )


def _build_two_paragraph_pdf() -> bytes:
    buf = io.BytesIO()
    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas

    pdf = canvas.Canvas(buf, pagesize=letter)
    pdf.setFont("Helvetica-Bold", 14)
    pdf.drawString(72, 730, "1. Avionics Thermal Shielding")
    pdf.setFont("Helvetica", 11)
    pdf.drawString(
        72,
        700,
        "Ceramic composite tiles protect PROJECT-FALCON reentry sensors up to 1650 Celsius.",
    )
    pdf.drawString(
        72,
        680,
        "Contact lead engineer Maria DelRio at maria.delrio@falcon.example for calibration logs.",
    )
    pdf.drawString(
        72,
        640,
        "Redundant thermocouple arrays sample nosecone heat-flux telemetry at 400 Hertz.",
    )
    pdf.drawString(
        72,
        620,
        "Emergency cooldown valves engage whenever hull gradient exceeds 120 Kelvin per meter.",
    )
    pdf.showPage()
    pdf.save()
    return buf.getvalue()


def test_sigmoid_calibration_and_deterministic_reranker_invariants() -> None:
    """Sigmoid maps extreme logits safely and DeterministicLexicalReranker filters noise."""
    assert calibrate_logit_sigmoid(0.0) == pytest.approx(0.5)
    assert calibrate_logit_sigmoid(-1000.0) == pytest.approx(0.0)
    assert calibrate_logit_sigmoid(1000.0) == pytest.approx(1.0)
    assert calibrate_logit_sigmoid(float("nan")) == 0.0

    tid = uuid4()
    did = uuid4()
    vid = uuid4()
    pid = uuid4()

    relevant = _make_child(
        tenant_id=tid,
        document_id=did,
        version_id=vid,
        parent_chunk_id=pid,
        chunk_index=0,
        text_content="Ceramic composite tiles protect reentry sensors up to 1650 Celsius.",
        rrf_score=0.40,
    )
    partial = _make_child(
        tenant_id=tid,
        document_id=did,
        version_id=vid,
        parent_chunk_id=pid,
        chunk_index=1,
        text_content="Reentry telemetry bus nominal voltage specification.",
        rrf_score=0.60,
    )
    unrelated = _make_child(
        tenant_id=tid,
        document_id=did,
        version_id=vid,
        parent_chunk_id=pid,
        chunk_index=2,
        text_content="Sourdough starter hydration and artisan bakery proofing schedule.",
        rrf_score=0.90,
    )

    reranker = DeterministicLexicalReranker()
    ranked = reranker.rerank(
        query="ceramic composite tiles reentry sensors temperature",
        chunks=[unrelated, partial, relevant],
        top_n=5,
        min_score=0.05,
    )
    assert [item.chunk.chunk_id for item in ranked] == [relevant.chunk_id, partial.chunk_id]
    assert ranked[0].rerank_rank == 1
    assert ranked[1].rerank_rank == 2
    assert ranked[0].rerank_score > ranked[1].rerank_score

    # Passing raw non-RetrievedChildChunk objects must fail closed at runtime
    bad_chunks = cast(Sequence[RetrievedChildChunk], ["untyped raw string"])
    with pytest.raises(TypeError, match="RetrievedChildChunk"):
        reranker.rerank(
            query="ceramic tiles",
            chunks=bad_chunks,
            top_n=1,
        )


def test_fastembed_onnx_reranker_airgap_guard_and_live_scoring() -> None:
    """FastEmbedCrossEncoderReranker enforces air-gap in staging/prod and scores locally on CPU."""
    with pytest.raises(ValueError, match="EMBEDDING_LOCAL_FILES_ONLY"):
        FastEmbedCrossEncoderReranker(
            environment="production",
            local_files_only=False,
        )

    tid = uuid4()
    did = uuid4()
    vid = uuid4()
    pid = uuid4()
    relevant = _make_child(
        tenant_id=tid,
        document_id=did,
        version_id=vid,
        parent_chunk_id=pid,
        chunk_index=0,
        text_content=(
            "PostgreSQL FORCE ROW LEVEL SECURITY prevents table owners from bypassing tenant "
            "isolation policies on pooled PgBouncer connections."
        ),
    )
    distractor = _make_child(
        tenant_id=tid,
        document_id=did,
        version_id=vid,
        parent_chunk_id=pid,
        chunk_index=1,
        text_content="Mediterranean olive oil harvest yields rose twelve percent in autumn.",
    )

    onnx_reranker = FastEmbedCrossEncoderReranker.from_settings()
    ranked = onnx_reranker.rerank(
        query="How does PostgreSQL FORCE ROW LEVEL SECURITY protect tenant isolation?",
        chunks=[distractor, relevant],
        top_n=2,
        min_score=0.01,
    )
    assert len(ranked) >= 1
    assert ranked[0].chunk.chunk_id == relevant.chunk_id
    assert ranked[0].rerank_score > 0.50
    if len(ranked) == 2:
        assert ranked[0].rerank_score > ranked[1].rerank_score


def test_strict_bbox_schema_validation_and_deployed_redis_settings() -> None:
    """BBox parser enforces exact NormalizedBBox.to_json_dict() schema and handles Markdown []."""
    assert parse_and_validate_chunk_bboxes([]) == ()
    assert parse_and_validate_chunk_bboxes(()) == ()

    valid = parse_and_validate_chunk_bboxes(
        [
            {"page_no": 1, "bbox": [0.1, 0.2, 0.8, 0.4]},
            {"page_no": 1, "bbox": [0.1, 0.2, 0.8, 0.4]},  # duplicate collapsed
            {"page_no": 2, "bbox": [0.0, 0.0, 1.0, 1.0]},
        ]
    )
    assert len(valid) == 2
    assert valid[0].page_no == 1
    assert valid[0].bbox == (0.1, 0.2, 0.8, 0.4)

    invalid_payloads: tuple[object, ...] = (
        [{"page_no": 1, "bbox": [0.1, 0.2, 0.8, 0.4], "extra": "forbidden"}],
        [{"page_no": 0, "bbox": [0.1, 0.2, 0.8, 0.4]}],
        [{"page_no": True, "bbox": [0.1, 0.2, 0.8, 0.4]}],
        [{"page_no": 1, "bbox": [0.9, 0.2, 0.3, 0.4]}],
        [{"page_no": 1, "bbox": [0.1, 0.2, 1.05, 0.4]}],
        [{"page_no": 1, "bbox": [0.1, 0.2, 0.8]}],
    )
    for bad in invalid_payloads:
        with pytest.raises(BBoxValidationError):
            parse_and_validate_chunk_bboxes(bad)

    # Deployed RedisSettings must enforce rediss:// TLS, non-placeholder secret, and <= 950 ACL cap
    with pytest.raises(ValidationError, match="rediss://"):
        RedisSettings(
            environment="staging",
            redis_url=SecretStr(
                "redis://:staging-strong-redis-password-with-entropy-48b@redis.internal:6379/0"
            ),
        )
    with pytest.raises(ValidationError, match="placeholder"):
        RedisSettings(
            environment="production",
            redis_url=SecretStr("rediss://:local_redis_pw_change_me@redis.internal:6379/0"),
        )
    with pytest.raises(ValidationError):
        RedisSettings(
            environment="local",
            redis_url=SecretStr("redis://:local_strong_redis_pw_12345@127.0.0.1:6379/0"),
            redis_cache_max_acl_docs=951,
        )

    base = get_settings()
    with pytest.raises(ValidationError, match="REDIS_URL is mandatory"):
        Settings(
            environment="production",
            database_url=base.database_url,
            migration_database_url=base.migration_database_url,
            jwt_secret_key="prod-ephemeral-jwt-signing-secret-with-strong-entropy-48b!!",
            qdrant_url="https://qdrant.prod.internal:6333",
            qdrant_api_key=SecretStr("prod-qdrant-api-key-with-strong-byte-entropy-48b!!"),
            embedding_local_files_only=True,
            openfga_api_url="https://openfga.prod.internal:8080",
            openfga_api_token=SecretStr("prod-openfga-api-token-with-strong-entropy-48b!!"),
            openfga_store_id="01JFA000000000000000000001",
            openfga_model_id="01JFA000000000000000000002",
            redis_url=None,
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


async def test_live_parent_expansion_deduplicates_shared_parents_and_preserves_pdf_bboxes() -> None:
    """Multiple top children under one parent deduplicate parent_text and union [0,1] bboxes."""
    await dispose_runtime_engine()
    clear_openfga_binding_cache()
    tenant_a = uuid4()
    doc_id = uuid4()
    collection_name = f"sentinel_test_p3b_exp_{uuid4().hex[:10]}"

    async with _migration_tenant_session(tenant_a) as admin:
        admin.add(
            Tenant(
                tenant_id=tenant_a,
                id=tenant_a,
                slug=f"p3b-exp-{tenant_a.hex[:8]}",
                name="Project Falcon Expansion",
                is_active=True,
            )
        )

    embedder = DeterministicHashHybridEmbedder(dense_dim=384)
    qdrant_settings = get_qdrant_settings()
    fga_settings = get_openfga_settings()

    async with (
        QdrantHybridStore.from_settings(
            qdrant_settings,
            embedder=embedder,
            collection_name_override=collection_name,
        ) as qdrant_store,
        OpenFgaClient.from_settings(fga_settings) as fga_client,
    ):
        binding = await ensure_openfga_store_and_model(
            fga_client,
            settings=fga_settings,
            store_name_override="sentinel-rag-pytest",
            use_cache=False,
        )
        authorizer = OpenFgaAuthorizer(client=fga_client, binding=binding)
        try:
            # Small child_max_tokens splits the single PDF section into >=2 children under 1 parent
            chunker = HierarchicalChunker(
                ChunkingConfig(
                    parent_min_tokens=128,
                    parent_target_tokens=256,
                    parent_max_tokens=512,
                    child_target_tokens=16,
                    child_max_tokens=22,
                    child_overlap_tokens=4,
                )
            )
            from worker.app.ingestion import IngestionRequest, TenantIngestionPipeline

            pipeline = TenantIngestionPipeline(
                chunker=chunker,
                vector_indexer=qdrant_store,
            )
            await pipeline.ingest(
                IngestionRequest(
                    tenant_id=tenant_a,
                    document_id=doc_id,
                    title="PROJECT-FALCON Thermal Shielding Manual",
                    source_uri="s3://falcon/thermal.pdf",
                    filename="thermal.pdf",
                    mime_type="application/pdf",
                    content=_build_two_paragraph_pdf(),
                    created_by="alice@falcon.example",
                )
            )
            await authorizer.grant_document_user_relation(
                tenant_id=tenant_a,
                document_id=doc_id,
                user_id="alice",
                relation="viewer",
            )

            actor = TenantContext(tenant_id=tenant_a, user_id="alice", roles=("analyst",))
            retrieval = HybridRetrievalService(vector_store=qdrant_store, authorizer=authorizer)
            retrieved = await retrieval.retrieve_authorized_children(
                actor=actor,
                query_text="ceramic composite tiles thermocouple heat-flux cooldown valves",
                top_k=10,
            )
            assert len(retrieved.chunks) >= 2
            parent_ids = {c.parent_chunk_id for c in retrieved.chunks}
            assert len(parent_ids) == 1

            reranker = DeterministicLexicalReranker()
            reranked = reranker.rerank(
                query="ceramic composite tiles thermocouple heat-flux cooldown valves",
                chunks=retrieved.chunks,
                top_n=5,
                min_score=0.05,
            )
            assert len(reranked) >= 2

            expander = ParentContextExpander()
            expanded = await expander.expand_reranked_children(
                actor=actor,
                reranked_children=reranked,
            )

            # Shared parent deduplicated to 1 ExpandedCitation while preserving every child span!
            assert len(expanded.citations) == 1
            citation = expanded.citations[0]
            assert citation.document_id == doc_id
            assert citation.document_title == "PROJECT-FALCON Thermal Shielding Manual"
            assert citation.child_chunk_id == reranked[0].chunk.chunk_id
            assert citation.rerank_score == pytest.approx(reranked[0].rerank_score)
            assert len(citation.supporting_spans) == len(reranked)
            assert citation.page_no == 1
            assert len(citation.bboxes) >= 1
            for box in citation.bboxes:
                assert box.page_no == 1
                left, top, right, bottom = box.bbox
                assert 0.0 <= left <= right <= 1.0
                assert 0.0 <= top <= bottom <= 1.0

            # Zero raw PII in expanded child_text or parent_text (Presidio scrubbed Maria & email)
            combined_text = f"{citation.child_text}\n{citation.parent_text}"
            assert "maria.delrio@falcon.example" not in combined_text.lower()
            assert "Maria DelRio" not in combined_text
            assert "1650 Celsius" in citation.parent_text
            assert "400 Hertz" in citation.parent_text
        finally:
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
