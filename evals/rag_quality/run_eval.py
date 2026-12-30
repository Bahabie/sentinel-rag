"""Reproducible public-standards RAG quality evaluation runner (live Qdrant+ONNX & offline).

Evaluates retrieval + Spotlighting + AnswerSynthesizer on `evals/rag_quality/corpus.py`
(64 passages from NIST SP 800-207, RFC 7519, RFC 7636, RFC 9110; 24 grounded queries + 6
out-of-corpus refusal probes), reporting:
- ``context_recall@5``, ``MRR@5``, ``NDCG@5``
- ``mean_faithfulness`` (claim-level entailment + strict numeric grounding)
- ``mean_answer_relevance`` (embedding/lexical similarity + key-fact coverage)
- ``citation_validity_rate`` and ``refusal_accuracy``
- optional external ``LlmJudgeScorer`` RAGAS-style scores
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import math
import os
import sys
import time
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import UUID, uuid4, uuid5

from pydantic import SecretStr

from backend.app.core.config import QdrantSettings, get_qdrant_settings
from backend.app.generation.spotlighting import SpotlightingEngine
from backend.app.generation.synthesizer import (
    AnswerSynthesizer,
    GroundedExtractiveSynthesizer,
    OpenAICompatibleSynthesizer,
)
from backend.app.retrieval.embeddings import (
    DeterministicHashHybridEmbedder,
    FastEmbedHybridEmbedder,
    HybridEmbedder,
)
from backend.app.retrieval.expansion import ExpandedCitation
from backend.app.retrieval.qdrant_store import ChildChunkForIndexing, QdrantHybridStore
from backend.app.retrieval.reranker import (
    CrossEncoderReranker,
    DeterministicLexicalReranker,
    FastEmbedCrossEncoderReranker,
)
from backend.app.retrieval.service import RetrievedChildChunk
from evals.ablation.metrics import mrr_at_k, ndcg_at_k, recall_at_k
from evals.rag_quality.corpus import (
    RAG_QUALITY_CORPUS_VERSION,
    QualityPassage,
    load_quality_corpus,
    load_quality_queries,
)
from evals.rag_quality.metrics import (
    LlmJudgeScorer,
    QualitySummaryMetrics,
    evaluate_answer_relevance,
    evaluate_faithfulness,
    summarize_latencies,
)

EvalMode = Literal["live", "offline"]
RequestedMode = Literal["auto", "live", "offline"]
SynthMode = Literal["extractive", "openai_compatible"]

TOP_K_EVAL = 5
CANDIDATE_POOL_K = 20
_QUALITY_UUID_NS = UUID("31d7b5e0-9f44-4c6e-a18b-4f8f53d9a221")
_DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True, slots=True)
class IndexedQualityPassage:
    """Public-standard passage mapped to deterministic UUIDs and digests."""

    passage: QualityPassage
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
        crumb = " > ".join(self.passage.section_path)
        return f"[{self.passage.source_title} | {crumb}]\n{self.passage.text}"

    def to_qdrant_child(self) -> ChildChunkForIndexing:
        return ChildChunkForIndexing(
            tenant_id=self.tenant_id,
            document_id=self.document_id,
            version_id=self.version_id,
            version_num=1,
            chunk_id=self.chunk_id,
            parent_chunk_id=self.parent_chunk_id,
            chunk_index=self.chunk_index,
            page_no=None,
            content_sha256=self.content_sha256,
            chunk_fingerprint=self.chunk_fingerprint,
            embed_text=self.embed_text,
        )

    def to_retrieved_child(self, *, rrf_score: float) -> RetrievedChildChunk:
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
            contextual_prefix=self.passage.source_title,
            section_path=self.passage.section_path,
            page_no=None,
            bboxes=(),
            content_sha256=self.content_sha256,
            chunk_fingerprint=self.chunk_fingerprint,
        )


@dataclass(frozen=True, slots=True)
class PerQueryQualityRecord:
    """Detailed per-query evaluation record emitted into JSON and Markdown reports."""

    query_id: str
    category: str
    expect_refusal: bool
    refused: bool
    context_recall_at_5: float | None
    mrr_at_5: float | None
    ndcg_at_5: float | None
    faithfulness: float | None
    answer_relevance: float | None
    citation_validity_rate: float | None
    latency_ms: float
    judge_faithfulness: float | None = None
    judge_answer_relevance: float | None = None


@dataclass(frozen=True, slots=True)
class QualityEvaluationReport:
    """Complete evaluation report across live or offline mode."""

    corpus_version: str
    mode: EvalMode
    synthesizer_model: str
    embedder_model: str
    reranker_model: str
    reranker_min_score: float
    generated_at_iso: str
    passage_count: int
    answerable_query_count: int
    refusal_probe_count: int
    summary: QualitySummaryMetrics
    category_breakdown: dict[str, dict[str, float]]
    records: tuple[PerQueryQualityRecord, ...]


def _build_indexed_passages(
    passages: tuple[QualityPassage, ...],
    *,
    tenant_id: UUID,
) -> tuple[IndexedQualityPassage, ...]:
    indexed: list[IndexedQualityPassage] = []
    for idx, p in enumerate(passages):
        doc_id = uuid5(_QUALITY_UUID_NS, f"{tenant_id}:{p.source_id}")
        ver_id = uuid5(_QUALITY_UUID_NS, f"{doc_id}:v1")
        chunk_id = uuid5(_QUALITY_UUID_NS, f"{ver_id}:{p.passage_id}:child")
        parent_id = uuid5(_QUALITY_UUID_NS, f"{ver_id}:{p.passage_id}:parent")
        digest = hashlib.sha256(p.text.encode("utf-8")).hexdigest()
        fp = hashlib.sha256(f"{p.passage_id}:{digest}".encode()).hexdigest()
        indexed.append(
            IndexedQualityPassage(
                passage=p,
                tenant_id=tenant_id,
                document_id=doc_id,
                version_id=ver_id,
                chunk_id=chunk_id,
                parent_chunk_id=parent_id,
                chunk_index=idx,
                content_sha256=digest,
                chunk_fingerprint=fp,
            )
        )
    return tuple(indexed)


def _offline_hybrid_rank(
    *,
    query: str,
    items: tuple[IndexedQualityPassage, ...],
    passage_vectors: Sequence[Any],
    embedder: HybridEmbedder,
    limit: int,
) -> list[tuple[IndexedQualityPassage, float]]:
    q_vec = embedder.embed_query(query)
    q_sparse_map = dict(zip(q_vec.sparse.indices, q_vec.sparse.values, strict=True))
    dense_scores: list[tuple[int, float]] = []
    sparse_scores: list[tuple[int, float]] = []

    for idx, d_vec in enumerate(passage_vectors):
        dot = sum(a * b for a, b in zip(q_vec.dense, d_vec.dense, strict=True))
        n1 = math.sqrt(sum(a * a for a in q_vec.dense))
        n2 = math.sqrt(sum(b * b for b in d_vec.dense))
        dense_sim = dot / (n1 * n2) if n1 > 1e-12 and n2 > 1e-12 else 0.0
        dense_scores.append((idx, dense_sim))

        s_sim = sum(
            q_sparse_map.get(tok_idx, 0.0) * tok_val
            for tok_idx, tok_val in zip(d_vec.sparse.indices, d_vec.sparse.values, strict=True)
        )
        sparse_scores.append((idx, s_sim))

    dense_rank = {
        idx: rank for rank, (idx, _) in enumerate(sorted(dense_scores, key=lambda x: -x[1]), 1)
    }
    sparse_rank = {
        idx: rank for rank, (idx, _) in enumerate(sorted(sparse_scores, key=lambda x: -x[1]), 1)
    }
    rrf = [
        (idx, 1.0 / (60.0 + dense_rank[idx]) + 1.0 / (60.0 + sparse_rank[idx]))
        for idx in dense_rank
    ]
    rrf.sort(key=lambda x: -x[1])
    return [(items[idx], score) for idx, score in rrf[:limit]]


def _to_expanded_citation(
    *,
    item: IndexedQualityPassage,
    rerank_score: float,
) -> ExpandedCitation:
    return ExpandedCitation(
        tenant_id=item.tenant_id,
        document_id=item.document_id,
        document_title=item.passage.source_title,
        version_id=item.version_id,
        version_num=1,
        child_chunk_id=item.chunk_id,
        parent_chunk_id=item.parent_chunk_id,
        section_path=item.passage.section_path,
        page_no=None,
        bboxes=(),
        child_text=item.passage.text,
        parent_text=item.passage.text,
        rerank_score=rerank_score,
        supporting_spans=(),
    )


async def _check_qdrant_reachable(qdrant_settings: QdrantSettings) -> bool:
    import httpx

    try:
        async with httpx.AsyncClient(timeout=2.0, verify=True, trust_env=False) as client:
            resp = await client.get(
                f"{qdrant_settings.qdrant_url}/readyz",
                headers={"api-key": qdrant_settings.qdrant_api_key.get_secret_value()},
            )
            return resp.status_code == 200
    except Exception:
        return False


async def run_quality_evaluation(
    *,
    mode: RequestedMode = "auto",
    synthesizer: AnswerSynthesizer | None = None,
    reranker_min_score: float | None = None,
    judge: LlmJudgeScorer | None = None,
) -> QualityEvaluationReport:
    """Execute end-to-end public-standards RAG quality evaluation."""
    corpus = load_quality_corpus()
    queries = load_quality_queries()
    tenant_id = uuid4()
    indexed = _build_indexed_passages(corpus, tenant_id=tenant_id)
    by_chunk_id = {item.chunk_id: item for item in indexed}
    spotlighting = SpotlightingEngine()
    active_synth: AnswerSynthesizer = synthesizer or GroundedExtractiveSynthesizer(max_sentences=4)

    resolved_mode: EvalMode
    if mode == "auto":
        try:
            qs = get_qdrant_settings()
            resolved_mode = "live" if await _check_qdrant_reachable(qs) else "offline"
        except Exception:
            resolved_mode = "offline"
    else:
        resolved_mode = mode

    effective_min_score = (
        reranker_min_score
        if reranker_min_score is not None
        else (0.25 if resolved_mode == "live" else 0.55)
    )

    store: QdrantHybridStore | None = None
    embedder: HybridEmbedder
    reranker: CrossEncoderReranker
    temp_collection: str | None = None

    if resolved_mode == "live":
        base_qs = get_qdrant_settings()
        temp_collection = f"sentinel_quality_eval_{uuid4().hex[:12]}"
        live_qs = QdrantSettings(
            environment=base_qs.environment,
            qdrant_url=base_qs.qdrant_url,
            qdrant_api_key=base_qs.qdrant_api_key,
            qdrant_collection_name=temp_collection,
            qdrant_timeout_seconds=base_qs.qdrant_timeout_seconds,
            embedding_dense_model=base_qs.embedding_dense_model,
            embedding_sparse_model=base_qs.embedding_sparse_model,
            embedding_cache_dir=base_qs.embedding_cache_dir,
            embedding_local_files_only=base_qs.embedding_local_files_only,
            onnx_intra_op_threads=base_qs.onnx_intra_op_threads,
        )
        embedder = FastEmbedHybridEmbedder.from_settings(live_qs)
        reranker = FastEmbedCrossEncoderReranker(
            cache_dir=live_qs.embedding_cache_dir,
            local_files_only=live_qs.embedding_local_files_only,
            environment=live_qs.environment,
            threads=live_qs.onnx_intra_op_threads,
        )
        store = QdrantHybridStore.from_settings(live_qs, embedder=embedder)
    else:
        embedder = DeterministicHashHybridEmbedder()
        reranker = DeterministicLexicalReranker()

    records: list[PerQueryQualityRecord] = []
    latencies_ms: list[float] = []

    offline_passage_vectors: Sequence[Any] = ()
    if store is None:
        offline_passage_vectors = embedder.embed_documents([item.embed_text for item in indexed])

    try:
        if store is not None:
            await store.ensure_and_verify_collection()
            by_doc: dict[tuple[UUID, UUID], list[ChildChunkForIndexing]] = {}
            for item in indexed:
                by_doc.setdefault((item.document_id, item.version_id), []).append(
                    item.to_qdrant_child()
                )
            for (doc_id, ver_id), children in by_doc.items():
                staged = await store.stage_inactive_version_children(
                    tenant_id=tenant_id,
                    document_id=doc_id,
                    version_id=ver_id,
                    children=children,
                )
                await store.activate_version_and_prune(
                    tenant_id=tenant_id,
                    document_id=doc_id,
                    active_version_id=ver_id,
                    staged_point_ids=staged,
                )

        for q in queries:
            t0 = time.perf_counter()
            if store is not None:
                search_res = await store.search_hybrid_rrf(
                    tenant_id=tenant_id,
                    query_text=q.query,
                    limit=CANDIDATE_POOL_K,
                )
                candidate_chunks = [
                    by_chunk_id[pt.chunk_id].to_retrieved_child(rrf_score=pt.rrf_score)
                    for pt in search_res.candidates
                    if pt.chunk_id in by_chunk_id
                ]
            else:
                offline_ranked = _offline_hybrid_rank(
                    query=q.query,
                    items=indexed,
                    passage_vectors=offline_passage_vectors,
                    embedder=embedder,
                    limit=CANDIDATE_POOL_K,
                )
                candidate_chunks = [
                    item.to_retrieved_child(rrf_score=score) for item, score in offline_ranked
                ]

            reranked = await asyncio.to_thread(
                reranker.rerank,
                query=q.query,
                chunks=candidate_chunks,
                top_n=TOP_K_EVAL,
                min_score=effective_min_score,
            )

            citations = tuple(
                _to_expanded_citation(
                    item=by_chunk_id[rc.chunk.chunk_id],
                    rerank_score=float(rc.rerank_score),
                )
                for rc in reranked
                if rc.chunk.chunk_id in by_chunk_id
            )
            retrieved_passage_ids = [
                by_chunk_id[rc.chunk.chunk_id].passage.passage_id
                for rc in reranked
                if rc.chunk.chunk_id in by_chunk_id
            ]

            refused = len(citations) == 0
            faith_score: float | None = None
            rel_score: float | None = None
            validity_rate: float | None = None
            judge_faith: float | None = None
            judge_rel: float | None = None
            rec5: float | None = None
            mrr5: float | None = None
            ndcg5: float | None = None

            if not q.expect_refusal:
                relevant_set = set(q.relevant_passage_ids)
                rec5 = recall_at_k(retrieved_passage_ids, relevant_set, k=TOP_K_EVAL)
                mrr5 = mrr_at_k(retrieved_passage_ids, relevant_set, k=TOP_K_EVAL)
                ndcg5 = ndcg_at_k(
                    retrieved_passage_ids,
                    {pid: 1.0 for pid in relevant_set},
                    k=TOP_K_EVAL,
                )

                if not refused:
                    spotlighted = spotlighting.build_context(query=q.query, citations=citations)
                    draft = await active_synth.synthesize(
                        query=q.query,
                        citations=citations,
                        spotlighted=spotlighted,
                    )
                    refused = draft.refused
                    if not draft.refused:
                        faith_res = evaluate_faithfulness(
                            answer=draft.answer,
                            citations=citations,
                            cited_indices=draft.cited_indices,
                        )
                        rel_res = evaluate_answer_relevance(
                            query=q.query,
                            answer=draft.answer,
                            expected_key_facts=q.expected_key_facts,
                            embedder=embedder if resolved_mode == "live" else None,
                        )
                        faith_score = faith_res.score
                        validity_rate = faith_res.citation_validity_rate
                        rel_score = rel_res.score
                        if judge is not None:
                            j_scores = await judge.score(
                                query=q.query,
                                answer=draft.answer,
                                citations=citations,
                            )
                            if j_scores is not None:
                                judge_faith = j_scores.faithfulness
                                judge_rel = j_scores.answer_relevance
                    else:
                        faith_score = 0.0
                        validity_rate = 0.0
                        rel_score = 0.0
                else:
                    faith_score = 0.0
                    validity_rate = 0.0
                    rel_score = 0.0

            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            latencies_ms.append(elapsed_ms)
            records.append(
                PerQueryQualityRecord(
                    query_id=q.query_id,
                    category=q.category,
                    expect_refusal=q.expect_refusal,
                    refused=refused,
                    context_recall_at_5=rec5,
                    mrr_at_5=mrr5,
                    ndcg_at_5=ndcg5,
                    faithfulness=faith_score,
                    answer_relevance=rel_score,
                    citation_validity_rate=validity_rate,
                    latency_ms=round(elapsed_ms, 2),
                    judge_faithfulness=judge_faith,
                    judge_answer_relevance=judge_rel,
                )
            )
    finally:
        if store is not None and temp_collection is not None:
            try:
                await store.client.delete_collection(collection_name=temp_collection)
            finally:
                await store.aclose()

    answerable = [r for r in records if not r.expect_refusal]
    refusals = [r for r in records if r.expect_refusal]

    def _mean(values: list[float | None]) -> float:
        present = [v for v in values if v is not None]
        return sum(present) / len(present) if present else 0.0

    judge_faith_vals = [
        r.judge_faithfulness for r in answerable if r.judge_faithfulness is not None
    ]
    judge_rel_vals = [
        r.judge_answer_relevance for r in answerable if r.judge_answer_relevance is not None
    ]
    p50_ms, p95_ms = summarize_latencies(latencies_ms)

    summary = QualitySummaryMetrics(
        context_recall_at_5=_mean([r.context_recall_at_5 for r in answerable]),
        mrr_at_5=_mean([r.mrr_at_5 for r in answerable]),
        ndcg_at_5=_mean([r.ndcg_at_5 for r in answerable]),
        mean_faithfulness=_mean([r.faithfulness for r in answerable]),
        mean_answer_relevance=_mean([r.answer_relevance for r in answerable]),
        citation_validity_rate=_mean([r.citation_validity_rate for r in answerable]),
        refusal_accuracy=(
            sum(1 for r in refusals if r.refused) / len(refusals) if refusals else 0.0
        ),
        p50_ms=round(p50_ms, 2),
        p95_ms=round(p95_ms, 2),
        judge_mean_faithfulness=(
            sum(judge_faith_vals) / len(judge_faith_vals) if judge_faith_vals else None
        ),
        judge_mean_answer_relevance=(
            sum(judge_rel_vals) / len(judge_rel_vals) if judge_rel_vals else None
        ),
    )

    cats: dict[str, list[PerQueryQualityRecord]] = {}
    for r in answerable:
        cats.setdefault(r.category, []).append(r)
    category_breakdown = {
        cat: {
            "count": float(len(items)),
            "context_recall_at_5": round(_mean([i.context_recall_at_5 for i in items]), 4),
            "faithfulness": round(_mean([i.faithfulness for i in items]), 4),
            "answer_relevance": round(_mean([i.answer_relevance for i in items]), 4),
        }
        for cat, items in sorted(cats.items())
    }

    return QualityEvaluationReport(
        corpus_version=RAG_QUALITY_CORPUS_VERSION,
        mode=resolved_mode,
        synthesizer_model=active_synth.model_id,
        embedder_model=embedder.model_id,
        reranker_model=reranker.model_id,
        reranker_min_score=effective_min_score,
        generated_at_iso=datetime.now(tz=UTC).isoformat().replace("+00:00", "Z"),
        passage_count=len(corpus),
        answerable_query_count=len(answerable),
        refusal_probe_count=len(refusals),
        summary=summary,
        category_breakdown=category_breakdown,
        records=tuple(records),
    )


def render_markdown_report(report: QualityEvaluationReport) -> str:
    """Format evaluation report as a reproducible Markdown document."""
    corpus = load_quality_corpus()
    source_counts = Counter(p.source_id for p in corpus)
    source_meta = {p.source_id: p for p in corpus}
    passed, failures = report.summary.passes_thresholds()

    lines = [
        "# Sentinel RAG — Public-Standards Quality Evaluation",
        "",
        f"- **Corpus Version:** `{report.corpus_version}` ({report.passage_count} passages, "
        f"{report.answerable_query_count} answerable queries, "
        f"{report.refusal_probe_count} refusal probes)",
        f"- **Mode:** `{report.mode}`",
        f"- **Embedder:** `{report.embedder_model}`",
        f"- **Reranker:** `{report.reranker_model}` (`min_score={report.reranker_min_score}`)",
        f"- **Synthesizer:** `{report.synthesizer_model}`",
        f"- **Generated:** `{report.generated_at_iso}`",
        f"- **Gate Status:** **{'PASS' if passed else 'FAIL'}**"
        + ("" if passed else f" ({', '.join(failures)})"),
        "",
        "## Corpus Provenance",
        "",
        "| Standard | Passages | License | Source |",
        "| :--- | ---: | :--- | :--- |",
    ]
    for source_id in sorted(source_counts):
        meta = source_meta[source_id]
        lines.append(
            f"| {meta.source_title} (`{source_id}`) | {source_counts[source_id]} "
            f"| {meta.license} | {meta.source_url} |"
        )

    s = report.summary
    lines.extend(
        [
            "",
            "## Summary Metrics",
            "",
            "| Metric | Value | Gate |",
            "| :--- | ---: | :--- |",
            f"| Context Recall@5 | {s.context_recall_at_5:.4f} | >= 0.75 |",
            f"| MRR@5 | {s.mrr_at_5:.4f} | — |",
            f"| NDCG@5 | {s.ndcg_at_5:.4f} | — |",
            f"| Mean Faithfulness | {s.mean_faithfulness:.4f} | >= 0.80 |",
            f"| Mean Answer Relevance | {s.mean_answer_relevance:.4f} | — |",
            f"| Citation Validity Rate | {s.citation_validity_rate:.4f} | — |",
            f"| Refusal Accuracy | {s.refusal_accuracy:.4f} | >= 0.80 |",
            f"| Latency p50 / p95 | {s.p50_ms:.2f} / {s.p95_ms:.2f} ms | — |",
        ]
    )
    if s.judge_mean_faithfulness is not None and s.judge_mean_answer_relevance is not None:
        lines.append(
            f"| LLM Judge Faithfulness / Relevance | {s.judge_mean_faithfulness:.4f} / "
            f"{s.judge_mean_answer_relevance:.4f} | optional |"
        )

    lines.extend(
        [
            "",
            "## Per-Standard Breakdown",
            "",
            "| Category | Queries | Recall@5 | Faithfulness | Answer Relevance |",
            "| :--- | ---: | ---: | ---: | ---: |",
        ]
    )
    for cat, stats in report.category_breakdown.items():
        lines.append(
            f"| `{cat}` | {int(stats['count'])} | {stats['context_recall_at_5']:.4f} "
            f"| {stats['faithfulness']:.4f} | {stats['answer_relevance']:.4f} |"
        )

    lines.extend(
        [
            "",
            "## Out-of-Corpus Refusal Probes",
            "",
            "| Query ID | Expected Refusal | Actual Refused | Latency (ms) |",
            "| :--- | :---: | :---: | ---: |",
        ]
    )
    for rec in report.records:
        if rec.expect_refusal:
            lines.append(
                f"| `{rec.query_id}` | ✅ | {'✅' if rec.refused else '❌'} "
                f"| {rec.latency_ms:.2f} |"
            )

    lines.append("")
    return "\n".join(lines)


def _write_report(report: QualityEvaluationReport, output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    md_path = output_dir / "EVAL_RESULTS.md"
    json_path = output_dir / "eval_results.json"
    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    json_path.write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")


async def _main_async(args: argparse.Namespace) -> int:
    synth: AnswerSynthesizer
    if args.synthesizer == "openai_compatible":
        base_url = os.environ.get("LLM_API_BASE_URL", "").strip()
        model = os.environ.get("LLM_MODEL", "gpt-4o-mini").strip()
        raw_key = os.environ.get("LLM_API_KEY", "").strip()
        if not base_url:
            raise ValueError("LLM_API_BASE_URL is required for --synthesizer openai_compatible.")
        synth = OpenAICompatibleSynthesizer(
            base_url=base_url,
            model=model,
            api_key=SecretStr(raw_key) if raw_key else None,
        )
    else:
        synth = GroundedExtractiveSynthesizer(max_sentences=4)

    judge: LlmJudgeScorer | None = None
    judge_url = (args.judge_base_url or os.environ.get("EVAL_JUDGE_API_BASE_URL", "")).strip()
    if judge_url:
        judge_model = (
            args.judge_model or os.environ.get("EVAL_JUDGE_MODEL", "gpt-4o-mini")
        ).strip()
        judge_key = os.environ.get("EVAL_JUDGE_API_KEY", "").strip()
        judge = LlmJudgeScorer(
            base_url=judge_url,
            model=judge_model,
            api_key=SecretStr(judge_key) if judge_key else None,
        )

    try:
        report = await run_quality_evaluation(
            mode=args.mode,
            synthesizer=synth,
            reranker_min_score=args.reranker_min_score,
            judge=judge,
        )
    finally:
        aclose_synth = getattr(synth, "aclose", None)
        if aclose_synth is not None:
            await aclose_synth()
        if judge is not None:
            await judge.aclose()

    if not args.no_write:
        _write_report(report, Path(args.output_dir))

    s = report.summary
    print(
        f"[{report.mode}] recall@5={s.context_recall_at_5:.4f} "
        f"mrr@5={s.mrr_at_5:.4f} ndcg@5={s.ndcg_at_5:.4f} "
        f"faithfulness={s.mean_faithfulness:.4f} relevance={s.mean_answer_relevance:.4f} "
        f"refusal={s.refusal_accuracy:.4f} p50={s.p50_ms:.1f}ms p95={s.p95_ms:.1f}ms"
    )

    if args.enforce_thresholds:
        ok, failures = s.passes_thresholds()
        if not ok:
            print(f"THRESHOLD GATE FAILED: {'; '.join(failures)}", file=sys.stderr)
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sentinel RAG public-standards quality evaluation")
    parser.add_argument("--mode", choices=("auto", "live", "offline"), default="auto")
    parser.add_argument(
        "--synthesizer", choices=("extractive", "openai_compatible"), default="extractive"
    )
    parser.add_argument("--reranker-min-score", type=float, default=None)
    parser.add_argument("--output-dir", default=str(_DEFAULT_OUTPUT_DIR))
    parser.add_argument("--no-write", action="store_true")
    parser.add_argument("--enforce-thresholds", action="store_true")
    parser.add_argument("--judge-base-url", default="")
    parser.add_argument("--judge-model", default="")
    args = parser.parse_args(argv)
    return asyncio.run(_main_async(args))


if __name__ == "__main__":
    raise SystemExit(main())
