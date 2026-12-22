"""Reproducible 4-way RAG retrieval ablation runner (live Qdrant + ONNX & deterministic offline).

Compares 4 retrieval configurations across the versioned 48-passage / 24-query multi-domain
technical benchmark corpus (`evals/ablation/corpus.py`):
1. ``Dense-Only`` (``BAAI/bge-small-en-v1.5`` Cosine)
2. ``BM25 Sparse-Only`` (``Qdrant/bm25`` + Qdrant ``Modifier.IDF``)
3. ``Hybrid RRF`` (Dense + BM25 Reciprocal Rank Fusion)
4. ``Hybrid RRF + Cross-Encoder Reranker`` (``Xenova/ms-marco-MiniLM-L-6-v2`` ONNX over top-20 RRF)
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import math
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import UUID, uuid4, uuid5

import httpx
from qdrant_client import models

from backend.app.core.config import QdrantSettings, get_qdrant_settings
from backend.app.retrieval.embeddings import (
    DEFAULT_DENSE_MODEL,
    DEFAULT_SPARSE_MODEL,
    DeterministicHashHybridEmbedder,
    FastEmbedHybridEmbedder,
    HybridVector,
)
from backend.app.retrieval.qdrant_store import (
    DENSE_VECTOR_NAME,
    SPARSE_VECTOR_NAME,
    ChildChunkForIndexing,
    QdrantHybridStore,
    parse_and_validate_scored_point,
)
from backend.app.retrieval.reranker import (
    DEFAULT_RERANKER_MODEL,
    CrossEncoderReranker,
    DeterministicLexicalReranker,
    FastEmbedCrossEncoderReranker,
)
from backend.app.retrieval.service import RetrievedChildChunk
from evals.ablation.corpus import (
    ABLATION_CORPUS_VERSION,
    AblationPassage,
    AblationQuery,
    load_ablation_corpus,
    load_ablation_queries,
)
from evals.ablation.metrics import (
    ConfigSummaryMetrics,
    QueryEvaluationScore,
    evaluate_query_ranking,
    summarize_config_scores,
)

AblationMode = Literal["live", "offline"]
RequestedMode = Literal["auto", "live", "offline"]

CONFIG_DENSE_ONLY = "Dense-Only"
CONFIG_BM25_ONLY = "BM25 Sparse-Only"
CONFIG_HYBRID_RRF = "Hybrid RRF"
CONFIG_HYBRID_RERANKED = "Hybrid RRF + Cross-Encoder Reranker"

ALL_CONFIG_NAMES: tuple[str, ...] = (
    CONFIG_DENSE_ONLY,
    CONFIG_BM25_ONLY,
    CONFIG_HYBRID_RRF,
    CONFIG_HYBRID_RERANKED,
)

TOP_K_EVAL = 5
RERANK_CANDIDATE_K = 20
OFFLINE_RRF_K = 60

_ABLATION_UUID_NAMESPACE = UUID("8b7d4c12-90e4-4a31-a8f7-23c1b09e54d1")
_DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True, slots=True)
class IndexedAblationPassage:
    """Corpus passage bound to deterministic UUIDs and SHA-256 digests for Qdrant/reranker."""

    passage: AblationPassage
    tenant_id: UUID
    document_id: UUID
    version_id: UUID
    chunk_id: UUID
    parent_chunk_id: UUID
    chunk_index: int
    content_sha256: str
    chunk_fingerprint: str

    @property
    def embed_text(self) -> str:
        """Heading-prefixed child text matching production Parent-Child indexing."""
        breadcrumb = " > ".join(self.passage.section_path)
        return f"[{self.passage.document_title} | {breadcrumb}]\n{self.passage.text}"

    def to_qdrant_child(self) -> ChildChunkForIndexing:
        """Convert to metadata-only Qdrant staging input."""
        return ChildChunkForIndexing(
            tenant_id=self.tenant_id,
            document_id=self.document_id,
            version_id=self.version_id,
            version_num=1,
            chunk_id=self.chunk_id,
            parent_chunk_id=self.parent_chunk_id,
            chunk_index=self.chunk_index,
            page_no=self.passage.page_no,
            content_sha256=self.content_sha256,
            chunk_fingerprint=self.chunk_fingerprint,
            embed_text=self.embed_text,
        )

    def to_retrieved_child_chunk(self, *, rrf_score: float) -> RetrievedChildChunk:
        """Hydrate RetrievedChildChunk for post-retrieval CrossEncoderReranker evaluation."""
        return RetrievedChildChunk(
            tenant_id=self.tenant_id,
            document_id=self.document_id,
            version_id=self.version_id,
            version_num=1,
            chunk_id=self.chunk_id,
            parent_chunk_id=self.parent_chunk_id,
            chunk_index=self.chunk_index,
            rrf_score=rrf_score,
            text_content=self.passage.text,
            contextual_prefix=self.passage.document_title,
            section_path=self.passage.section_path,
            page_no=self.passage.page_no,
            bboxes=(),
            content_sha256=self.content_sha256,
            chunk_fingerprint=self.chunk_fingerprint,
        )


@dataclass(frozen=True, slots=True)
class AblationRunReport:
    """Complete empirical or offline deterministic ablation benchmark report."""

    mode: AblationMode
    corpus_version: str
    passage_count: int
    query_count: int
    top_k: int
    rerank_candidate_k: int
    dense_model: str
    sparse_model: str
    reranker_model: str
    qdrant_server_version: str | None
    collection_cleaned_up: bool
    generated_at_utc: str
    summaries: tuple[ConfigSummaryMetrics, ...]
    per_config_scores: Mapping[str, tuple[QueryEvaluationScore, ...]]


def _prepare_indexed_corpus(
    passages: Sequence[AblationPassage],
    *,
    tenant_id: UUID,
) -> tuple[IndexedAblationPassage, ...]:
    items: list[IndexedAblationPassage] = []
    for idx, passage in enumerate(passages):
        doc_id = uuid5(_ABLATION_UUID_NAMESPACE, f"doc:{tenant_id}:{passage.document_key}")
        ver_id = uuid5(_ABLATION_UUID_NAMESPACE, f"ver:{tenant_id}:{passage.document_key}:v1")
        chunk_id = uuid5(_ABLATION_UUID_NAMESPACE, f"chunk:{tenant_id}:{passage.passage_id}")
        parent_id = uuid5(_ABLATION_UUID_NAMESPACE, f"parent:{tenant_id}:{passage.passage_id}")
        content_sha = hashlib.sha256(passage.text.encode("utf-8")).hexdigest()
        fp_sha = hashlib.sha256(
            f"{passage.document_key}|{'/'.join(passage.section_path)}|{content_sha}".encode()
        ).hexdigest()
        items.append(
            IndexedAblationPassage(
                passage=passage,
                tenant_id=tenant_id,
                document_id=doc_id,
                version_id=ver_id,
                chunk_id=chunk_id,
                parent_chunk_id=parent_id,
                chunk_index=idx,
                content_sha256=content_sha,
                chunk_fingerprint=fp_sha,
            )
        )
    return tuple(items)


async def _is_qdrant_reachable(settings: QdrantSettings) -> bool:
    headers = {"api-key": settings.qdrant_api_key.get_secret_value()}
    try:
        async with httpx.AsyncClient(timeout=1.5, trust_env=False) as client:
            resp = await client.get(f"{settings.qdrant_url.rstrip('/')}/readyz", headers=headers)
            return resp.status_code == 200
    except httpx.HTTPError:
        return False


def _build_tenant_active_child_filter(tenant_id: UUID) -> models.Filter:
    return models.Filter(
        must=[
            models.FieldCondition(
                key="tenant_id",
                match=models.MatchValue(value=str(tenant_id)),
            ),
            models.FieldCondition(
                key="is_active",
                match=models.MatchValue(value=True),
            ),
            models.FieldCondition(
                key="chunk_type",
                match=models.MatchValue(value="child"),
            ),
        ]
    )


async def _query_qdrant_single_modality(
    *,
    store: QdrantHybridStore,
    tenant_id: UUID,
    query_filter: models.Filter,
    query_vector: HybridVector,
    modality: Literal["dense", "sparse"],
    limit: int,
    by_chunk_id: Mapping[UUID, IndexedAblationPassage],
) -> list[str]:
    if modality == "dense":
        response = await store.client.query_points(
            collection_name=store.collection_name,
            query=list(query_vector.dense),
            using=DENSE_VECTOR_NAME,
            query_filter=query_filter,
            limit=limit,
            with_payload=True,
            with_vectors=False,
        )
    else:
        if not query_vector.sparse.indices:
            return []
        response = await store.client.query_points(
            collection_name=store.collection_name,
            query=models.SparseVector(
                indices=list(query_vector.sparse.indices),
                values=list(query_vector.sparse.values),
            ),
            using=SPARSE_VECTOR_NAME,
            query_filter=query_filter,
            limit=limit,
            with_payload=True,
            with_vectors=False,
        )

    passage_ids: list[str] = []
    for sp in response.points:
        parsed = parse_and_validate_scored_point(sp, expected_tenant_id=tenant_id)
        if parsed is not None:
            item = by_chunk_id.get(parsed.chunk_id)
            if item is not None:
                passage_ids.append(item.passage.passage_id)
    return passage_ids


async def run_live_ablation(
    *,
    passages: Sequence[AblationPassage] | None = None,
    queries: Sequence[AblationQuery] | None = None,
    settings: QdrantSettings | None = None,
) -> AblationRunReport:
    """Execute 4-way retrieval ablation against an isolated temporary Qdrant collection + ONNX."""
    active_passages = tuple(passages) if passages is not None else load_ablation_corpus()
    active_queries = tuple(queries) if queries is not None else load_ablation_queries()
    active_settings = settings or get_qdrant_settings()

    tenant_id = uuid5(_ABLATION_UUID_NAMESPACE, "ablation-benchmark-tenant")
    indexed_items = _prepare_indexed_corpus(active_passages, tenant_id=tenant_id)
    by_chunk_id: dict[UUID, IndexedAblationPassage] = {it.chunk_id: it for it in indexed_items}

    embedder = FastEmbedHybridEmbedder.from_settings(active_settings)
    reranker = FastEmbedCrossEncoderReranker(
        model_name=DEFAULT_RERANKER_MODEL,
        cache_dir=active_settings.embedding_cache_dir,
        local_files_only=active_settings.embedding_local_files_only,
        environment=active_settings.environment,
        threads=active_settings.onnx_intra_op_threads,
    )
    await asyncio.to_thread(embedder.warm_models)
    await asyncio.to_thread(reranker.warm_model)

    collection_name = f"sentinel_ablation_{uuid4().hex[:12]}"
    store = QdrantHybridStore.from_settings(
        active_settings,
        embedder=embedder,
        collection_name_override=collection_name,
    )
    qdrant_version: str | None = None
    cleaned_up = False

    try:
        info = await store.client.info()
        qdrant_version = info.version
        await store.ensure_and_verify_collection()

        by_doc: dict[tuple[UUID, UUID], list[ChildChunkForIndexing]] = {}
        for item in indexed_items:
            by_doc.setdefault((item.document_id, item.version_id), []).append(
                item.to_qdrant_child()
            )

        for (doc_id, ver_id), doc_children in by_doc.items():
            staged_ids = await store.stage_inactive_version_children(
                tenant_id=tenant_id,
                document_id=doc_id,
                version_id=ver_id,
                children=doc_children,
            )
            await store.activate_version_and_prune(
                tenant_id=tenant_id,
                document_id=doc_id,
                active_version_id=ver_id,
                staged_point_ids=staged_ids,
            )

        tenant_filter = _build_tenant_active_child_filter(tenant_id)

        # Warm Qdrant segment reader & ONNX query inference paths before latency measurement
        warm_q = active_queries[0].query_text
        warm_vec = await asyncio.to_thread(embedder.embed_query, warm_q)
        await store.search_hybrid_rrf(
            tenant_id=tenant_id,
            query_text=warm_q,
            limit=RERANK_CANDIDATE_K,
            query_vector=warm_vec,
        )

        scores_by_cfg: dict[str, list[QueryEvaluationScore]] = {cfg: [] for cfg in ALL_CONFIG_NAMES}

        for q in active_queries:
            grades = q.grades_dict()

            # 1. Dense-Only
            t0 = time.perf_counter()
            q_vec_dense = await asyncio.to_thread(embedder.embed_query, q.query_text)
            dense_ids = await _query_qdrant_single_modality(
                store=store,
                tenant_id=tenant_id,
                query_filter=tenant_filter,
                query_vector=q_vec_dense,
                modality="dense",
                limit=TOP_K_EVAL,
                by_chunk_id=by_chunk_id,
            )
            dt_dense_ms = (time.perf_counter() - t0) * 1000.0
            scores_by_cfg[CONFIG_DENSE_ONLY].append(
                evaluate_query_ranking(
                    query_id=q.query_id,
                    category=q.category,
                    retrieved_ids=dense_ids,
                    relevance_grades=grades,
                    latency_ms=dt_dense_ms,
                )
            )

            # 2. BM25 Sparse-Only
            t0 = time.perf_counter()
            q_vec_sparse = await asyncio.to_thread(embedder.embed_query, q.query_text)
            sparse_ids = await _query_qdrant_single_modality(
                store=store,
                tenant_id=tenant_id,
                query_filter=tenant_filter,
                query_vector=q_vec_sparse,
                modality="sparse",
                limit=TOP_K_EVAL,
                by_chunk_id=by_chunk_id,
            )
            dt_sparse_ms = (time.perf_counter() - t0) * 1000.0
            scores_by_cfg[CONFIG_BM25_ONLY].append(
                evaluate_query_ranking(
                    query_id=q.query_id,
                    category=q.category,
                    retrieved_ids=sparse_ids,
                    relevance_grades=grades,
                    latency_ms=dt_sparse_ms,
                )
            )

            # 3. Hybrid RRF (top-5 from canonical 20-candidate RRF fusion pool)
            t0 = time.perf_counter()
            q_vec_rrf = await asyncio.to_thread(embedder.embed_query, q.query_text)
            rrf_full = await store.search_hybrid_rrf(
                tenant_id=tenant_id,
                query_text=q.query_text,
                limit=RERANK_CANDIDATE_K,
                query_vector=q_vec_rrf,
            )
            rrf_ids = [
                by_chunk_id[cand.chunk_id].passage.passage_id
                for cand in rrf_full.candidates[:TOP_K_EVAL]
                if cand.chunk_id in by_chunk_id
            ]
            dt_rrf_ms = (time.perf_counter() - t0) * 1000.0
            scores_by_cfg[CONFIG_HYBRID_RRF].append(
                evaluate_query_ranking(
                    query_id=q.query_id,
                    category=q.category,
                    retrieved_ids=rrf_ids,
                    relevance_grades=grades,
                    latency_ms=dt_rrf_ms,
                )
            )

            # 4. Hybrid RRF (top-20) + ONNX Cross-Encoder Reranker (top-5)
            t0 = time.perf_counter()
            q_vec_rerank = await asyncio.to_thread(embedder.embed_query, q.query_text)
            rrf_pool = await store.search_hybrid_rrf(
                tenant_id=tenant_id,
                query_text=q.query_text,
                limit=RERANK_CANDIDATE_K,
                query_vector=q_vec_rerank,
            )
            hydrated_pool = [
                by_chunk_id[cand.chunk_id].to_retrieved_child_chunk(rrf_score=cand.rrf_score)
                for cand in rrf_pool.candidates
                if cand.chunk_id in by_chunk_id
            ]
            reranked = await asyncio.to_thread(
                reranker.rerank,
                query=q.query_text,
                chunks=hydrated_pool,
                top_n=TOP_K_EVAL,
                min_score=0.0,
            )
            reranked_ids = [
                by_chunk_id[item.chunk.chunk_id].passage.passage_id
                for item in reranked
                if item.chunk.chunk_id in by_chunk_id
            ]
            dt_rerank_ms = (time.perf_counter() - t0) * 1000.0
            scores_by_cfg[CONFIG_HYBRID_RERANKED].append(
                evaluate_query_ranking(
                    query_id=q.query_id,
                    category=q.category,
                    retrieved_ids=reranked_ids,
                    relevance_grades=grades,
                    latency_ms=dt_rerank_ms,
                )
            )

    finally:
        try:
            if await store.client.collection_exists(collection_name):
                await store.client.delete_collection(collection_name=collection_name)
            cleaned_up = not await store.client.collection_exists(collection_name)
        finally:
            await store.aclose()

    if not cleaned_up:
        msg = f"Failed to delete temporary Qdrant ablation collection {collection_name!r}."
        raise RuntimeError(msg)

    summaries = tuple(
        summarize_config_scores(config_name=cfg, scores=scores_by_cfg[cfg])
        for cfg in ALL_CONFIG_NAMES
    )
    return AblationRunReport(
        mode="live",
        corpus_version=ABLATION_CORPUS_VERSION,
        passage_count=len(active_passages),
        query_count=len(active_queries),
        top_k=TOP_K_EVAL,
        rerank_candidate_k=RERANK_CANDIDATE_K,
        dense_model=DEFAULT_DENSE_MODEL,
        sparse_model=f"{DEFAULT_SPARSE_MODEL} (Modifier.IDF)",
        reranker_model=reranker.model_id,
        qdrant_server_version=qdrant_version,
        collection_cleaned_up=cleaned_up,
        generated_at_utc=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        summaries=summaries,
        per_config_scores={cfg: tuple(scores_by_cfg[cfg]) for cfg in ALL_CONFIG_NAMES},
    )


def run_offline_ablation(
    *,
    passages: Sequence[AblationPassage] | None = None,
    queries: Sequence[AblationQuery] | None = None,
) -> AblationRunReport:
    """Execute deterministic zero-network, zero-Docker in-memory 4-way retrieval ablation."""
    active_passages = tuple(passages) if passages is not None else load_ablation_corpus()
    active_queries = tuple(queries) if queries is not None else load_ablation_queries()

    tenant_id = uuid5(_ABLATION_UUID_NAMESPACE, "ablation-offline-tenant")
    indexed_items = _prepare_indexed_corpus(active_passages, tenant_id=tenant_id)
    by_chunk_id: dict[UUID, IndexedAblationPassage] = {it.chunk_id: it for it in indexed_items}

    embedder = DeterministicHashHybridEmbedder()
    reranker: CrossEncoderReranker = DeterministicLexicalReranker()

    doc_vectors = embedder.embed_documents([it.embed_text for it in indexed_items])

    # Precompute corpus document frequency (df) for BM25 Modifier.IDF weighting in offline mode
    doc_freq: dict[int, int] = {}
    for vec in doc_vectors:
        for term_idx in vec.sparse.indices:
            doc_freq[term_idx] = doc_freq.get(term_idx, 0) + 1

    corpus_n = float(len(indexed_items))
    idf_by_term: dict[int, float] = {
        term_idx: math.log(1.0 + ((corpus_n - float(df) + 0.5) / (float(df) + 0.5)))
        for term_idx, df in doc_freq.items()
    }
    doc_sparse_maps: list[dict[int, float]] = [
        dict(zip(vec.sparse.indices, vec.sparse.values, strict=True)) for vec in doc_vectors
    ]

    scores_by_cfg: dict[str, list[QueryEvaluationScore]] = {cfg: [] for cfg in ALL_CONFIG_NAMES}

    for q in active_queries:
        grades = q.grades_dict()

        # 1. Dense-Only (exact cosine dot product over L2-normalized vectors)
        t0 = time.perf_counter()
        q_vec = embedder.embed_query(q.query_text)
        dense_scored: list[tuple[float, int]] = []
        for idx, d_vec in enumerate(doc_vectors):
            cos = sum(a * b for a, b in zip(q_vec.dense, d_vec.dense, strict=True))
            dense_scored.append((cos, idx))
        dense_scored.sort(key=lambda pair: (-pair[0], pair[1]))
        dense_ids = [indexed_items[idx].passage.passage_id for _, idx in dense_scored[:TOP_K_EVAL]]
        dt_dense_ms = (time.perf_counter() - t0) * 1000.0
        scores_by_cfg[CONFIG_DENSE_ONLY].append(
            evaluate_query_ranking(
                query_id=q.query_id,
                category=q.category,
                retrieved_ids=dense_ids,
                relevance_grades=grades,
                latency_ms=dt_dense_ms,
            )
        )

        # 2. BM25 Sparse-Only (IDF-weighted sparse dot product)
        t0 = time.perf_counter()
        q_vec_s = embedder.embed_query(q.query_text)
        sparse_scored: list[tuple[float, int]] = []
        for idx, doc_smap in enumerate(doc_sparse_maps):
            score = 0.0
            for term_id, q_weight in zip(
                q_vec_s.sparse.indices, q_vec_s.sparse.values, strict=True
            ):
                d_weight = doc_smap.get(term_id, 0.0)
                if d_weight > 0.0:
                    score += q_weight * d_weight * idf_by_term.get(term_id, 0.0)
            if score > 0.0:
                sparse_scored.append((score, idx))
        sparse_scored.sort(key=lambda pair: (-pair[0], pair[1]))
        sparse_ids = [
            indexed_items[idx].passage.passage_id for _, idx in sparse_scored[:TOP_K_EVAL]
        ]
        dt_sparse_ms = (time.perf_counter() - t0) * 1000.0
        scores_by_cfg[CONFIG_BM25_ONLY].append(
            evaluate_query_ranking(
                query_id=q.query_id,
                category=q.category,
                retrieved_ids=sparse_ids,
                relevance_grades=grades,
                latency_ms=dt_sparse_ms,
            )
        )

        # 3. Hybrid RRF (fuse top-RERANK_CANDIDATE_K from Dense + Sparse via 1 / (60 + rank))
        t0 = time.perf_counter()
        rrf_accum: dict[int, float] = {}
        for rank_idx, (_, doc_idx) in enumerate(dense_scored[:RERANK_CANDIDATE_K], start=1):
            rrf_accum[doc_idx] = rrf_accum.get(doc_idx, 0.0) + (
                1.0 / float(OFFLINE_RRF_K + rank_idx)
            )
        for rank_idx, (_, doc_idx) in enumerate(sparse_scored[:RERANK_CANDIDATE_K], start=1):
            rrf_accum[doc_idx] = rrf_accum.get(doc_idx, 0.0) + (
                1.0 / float(OFFLINE_RRF_K + rank_idx)
            )
        rrf_ranked = sorted(rrf_accum.items(), key=lambda pair: (-pair[1], pair[0]))
        rrf_ids = [indexed_items[idx].passage.passage_id for idx, _ in rrf_ranked[:TOP_K_EVAL]]
        dt_rrf_ms = (time.perf_counter() - t0) * 1000.0
        scores_by_cfg[CONFIG_HYBRID_RRF].append(
            evaluate_query_ranking(
                query_id=q.query_id,
                category=q.category,
                retrieved_ids=rrf_ids,
                relevance_grades=grades,
                latency_ms=dt_rrf_ms,
            )
        )

        # 4. Hybrid RRF + DeterministicLexicalReranker
        t0 = time.perf_counter()
        hydrated_pool = [
            indexed_items[idx].to_retrieved_child_chunk(rrf_score=score)
            for idx, score in rrf_ranked[:RERANK_CANDIDATE_K]
        ]
        reranked = reranker.rerank(
            query=q.query_text,
            chunks=hydrated_pool,
            top_n=TOP_K_EVAL,
            min_score=0.0,
        )
        reranked_ids = [
            by_chunk_id[item.chunk.chunk_id].passage.passage_id
            for item in reranked
            if item.chunk.chunk_id in by_chunk_id
        ]
        dt_rerank_ms = (time.perf_counter() - t0) * 1000.0
        scores_by_cfg[CONFIG_HYBRID_RERANKED].append(
            evaluate_query_ranking(
                query_id=q.query_id,
                category=q.category,
                retrieved_ids=reranked_ids,
                relevance_grades=grades,
                latency_ms=dt_rerank_ms,
            )
        )

    summaries = tuple(
        summarize_config_scores(config_name=cfg, scores=scores_by_cfg[cfg])
        for cfg in ALL_CONFIG_NAMES
    )
    return AblationRunReport(
        mode="offline",
        corpus_version=ABLATION_CORPUS_VERSION,
        passage_count=len(active_passages),
        query_count=len(active_queries),
        top_k=TOP_K_EVAL,
        rerank_candidate_k=RERANK_CANDIDATE_K,
        dense_model=embedder.model_id,
        sparse_model="lexical-bm25-idf-offline",
        reranker_model=reranker.model_id,
        qdrant_server_version=None,
        collection_cleaned_up=True,
        generated_at_utc=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        summaries=summaries,
        per_config_scores={cfg: tuple(scores_by_cfg[cfg]) for cfg in ALL_CONFIG_NAMES},
    )


def format_markdown_report(report: AblationRunReport) -> str:
    """Render reproducible Markdown report with overall and per-slice comparison tables."""
    qdrant_label = (
        f"Qdrant `v{report.qdrant_server_version}` (`m=0`, `payload_m=16`, `is_tenant=True`)"
        if report.qdrant_server_version
        else "In-memory deterministic CI harness (zero Docker)"
    )
    lines: list[str] = [
        "# Sentinel RAG — Retrieval Ablation Benchmark Results",
        "",
        f"- **Mode**: `{report.mode}`",
        f"- **Corpus Version**: `{report.corpus_version}` "
        f"(`{report.passage_count}` passages across 4 technical domains, "
        f"`{report.query_count}` evaluation queries)",
        f"- **Vector Engine**: {qdrant_label}",
        f"- **Dense Model**: `{report.dense_model}`",
        f"- **Sparse Model**: `{report.sparse_model}`",
        f"- **Cross-Encoder Reranker**: `{report.reranker_model}` "
        f"(reranking top-{report.rerank_candidate_k} RRF candidates → top-{report.top_k})",
        f"- **Temporary Collection Cleaned Up**: `{report.collection_cleaned_up}`",
        f"- **Generated (UTC)**: `{report.generated_at_utc}`",
        "",
        "## Overall Retrieval Quality & Query Latency (`k = 5`)",
        "",
        (
            "| Configuration | Recall@5 | MRR@5 | NDCG@5 | Hit@1 | "
            "p50 Latency (ms) | p95 Latency (ms) |"
        ),
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for s in report.summaries:
        lines.append(
            f"| **{s.config_name}** | `{s.recall_at_5:.4f}` | `{s.mrr_at_5:.4f}` | "
            f"`{s.ndcg_at_5:.4f}` | `{s.hit_at_1:.4f}` | `{s.p50_latency_ms:.2f}` | "
            f"`{s.p95_latency_ms:.2f}` |"
        )

    lines.extend(
        [
            "",
            "## Diagnostic Category Breakdown (`MRR@5` / `Recall@5`)",
            "",
            "| Configuration | Exact Identifier (`n=8`) | Conceptual Paraphrase (`n=8`) | "
            "Adversarial Distractor (`n=8`) |",
            "| :--- | :---: | :---: | :---: |",
        ]
    )
    for s in report.summaries:
        exact = s.category_breakdown.get("exact_identifier", {})
        con = s.category_breakdown.get("conceptual_paraphrase", {})
        dis = s.category_breakdown.get("adversarial_distractor", {})
        lines.append(
            f"| **{s.config_name}** | "
            f"`{exact.get('mrr_at_5', 0.0):.4f}` / `{exact.get('recall_at_5', 0.0):.4f}` | "
            f"`{con.get('mrr_at_5', 0.0):.4f}` / `{con.get('recall_at_5', 0.0):.4f}` | "
            f"`{dis.get('mrr_at_5', 0.0):.4f}` / `{dis.get('recall_at_5', 0.0):.4f}` |"
        )

    lines.extend(
        [
            "",
            "## Reproduction Commands",
            "",
            "```bash",
            "# Live Qdrant (>= 1.20.0) + local CPU/ONNX FastEmbed & Cross-Encoder benchmark:",
            "uv run python -m evals.ablation.run_ablation --mode live",
            "",
            "# Zero-network, zero-Docker deterministic CI verification:",
            "uv run python -m evals.ablation.run_ablation --mode offline",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def serialize_report_json(report: AblationRunReport) -> dict[str, Any]:
    """Convert AblationRunReport into a deterministic JSON-serializable dictionary."""
    return {
        "mode": report.mode,
        "corpus_version": report.corpus_version,
        "passage_count": report.passage_count,
        "query_count": report.query_count,
        "top_k": report.top_k,
        "rerank_candidate_k": report.rerank_candidate_k,
        "dense_model": report.dense_model,
        "sparse_model": report.sparse_model,
        "reranker_model": report.reranker_model,
        "qdrant_server_version": report.qdrant_server_version,
        "collection_cleaned_up": report.collection_cleaned_up,
        "generated_at_utc": report.generated_at_utc,
        "configurations": [
            {
                "config_name": s.config_name,
                "query_count": s.query_count,
                "recall_at_5": round(s.recall_at_5, 6),
                "mrr_at_5": round(s.mrr_at_5, 6),
                "ndcg_at_5": round(s.ndcg_at_5, 6),
                "mrr_at_3": round(s.mrr_at_3, 6),
                "hit_at_1": round(s.hit_at_1, 6),
                "p50_latency_ms": round(s.p50_latency_ms, 3),
                "p95_latency_ms": round(s.p95_latency_ms, 3),
                "mean_latency_ms": round(s.mean_latency_ms, 3),
                "category_breakdown": {
                    cat: {k: round(v, 6) for k, v in vals.items()}
                    for cat, vals in s.category_breakdown.items()
                },
            }
            for s in report.summaries
        ],
        "per_query": {
            cfg: [
                {
                    "query_id": sc.query_id,
                    "category": sc.category,
                    "retrieved_ids": list(sc.retrieved_ids),
                    "recall_at_5": round(sc.recall_at_5, 6),
                    "mrr_at_5": round(sc.mrr_at_5, 6),
                    "ndcg_at_5": round(sc.ndcg_at_5, 6),
                    "hit_at_1": round(sc.hit_at_1, 6),
                    "latency_ms": round(sc.latency_ms, 3),
                }
                for sc in scores
            ]
            for cfg, scores in report.per_config_scores.items()
        },
    }


def write_report_artifacts(report: AblationRunReport, *, output_dir: Path) -> tuple[Path, Path]:
    """Write BENCHMARK_RESULTS.md and benchmark_results.json into output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    md_path = output_dir / "BENCHMARK_RESULTS.md"
    json_path = output_dir / "benchmark_results.json"
    md_path.write_text(format_markdown_report(report), encoding="utf-8")
    json_path.write_text(
        json.dumps(serialize_report_json(report), indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    return md_path, json_path


async def _run_cli(requested_mode: RequestedMode, output_dir: Path | None) -> int:
    active_mode: AblationMode
    if requested_mode == "auto":
        settings = get_qdrant_settings()
        active_mode = "live" if await _is_qdrant_reachable(settings) else "offline"
    else:
        active_mode = requested_mode

    if active_mode == "live":
        settings = get_qdrant_settings()
        if not await _is_qdrant_reachable(settings):
            msg = (
                f"Qdrant is not reachable at {settings.qdrant_url!r} for --mode live. "
                "Start local Qdrant (`docker compose up -d qdrant`) or pass `--mode offline`."
            )
            raise RuntimeError(msg)
        report = await run_live_ablation(settings=settings)
        target_dir = output_dir if output_dir is not None else _DEFAULT_OUTPUT_DIR
        md_path, json_path = write_report_artifacts(report, output_dir=target_dir)
        print(format_markdown_report(report))
        print(f"[ablation] Wrote {md_path} and {json_path}")
        return 0

    report = run_offline_ablation()
    print(format_markdown_report(report))
    if output_dir is not None:
        md_path, json_path = write_report_artifacts(report, output_dir=output_dir)
        print(f"[ablation] Wrote offline report artifacts to {md_path} and {json_path}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `python -m evals.ablation.run_ablation`."""
    parser = argparse.ArgumentParser(
        description=(
            "Run Sentinel RAG 4-way retrieval ablation matrix (live Qdrant/ONNX or offline)."
        )
    )
    parser.add_argument(
        "--mode",
        choices=("auto", "live", "offline"),
        default="auto",
        help="Execution mode: 'live' (default when Qdrant is reachable) or 'offline' (in-memory).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Optional directory for BENCHMARK_RESULTS.md and benchmark_results.json.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    return asyncio.run(_run_cli(args.mode, args.output_dir))


if __name__ == "__main__":
    raise SystemExit(main())
