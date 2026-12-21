"""Post-authz CPU/ONNX Cross-Encoder Reranker and deterministic offline lexical reranker.

Security invariant (ADR-002 & ADR-007):
Reranking executes strictly AFTER OpenFGA BatchCheck and PostgreSQL FORCE RLS child chunk
hydration, accepting exclusively PII-scrubbed RetrievedChildChunk instances.
"""

from __future__ import annotations

import math
import re
import threading
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from fastembed.rerank.cross_encoder import TextCrossEncoder

from backend.app.core.config import (
    Settings,
    _enforce_airgap_onnx_in_deployed_envs,
    get_settings,
)
from backend.app.retrieval.embeddings import DEFAULT_ONNX_THREADS
from backend.app.retrieval.service import MAX_QUERY_CHARS, RetrievedChildChunk

DEFAULT_RERANKER_MODEL = "Xenova/ms-marco-MiniLM-L-6-v2"
DEFAULT_RERANK_MIN_SCORE = 0.05

_TOKEN_RE = re.compile(r"[a-z0-9]{2,64}")


def calibrate_logit_sigmoid(logit: float) -> float:
    """Map an unbounded cross-encoder logit monotonically into [0.0, 1.0] without overflow."""
    if not math.isfinite(logit):
        return 0.0
    if logit >= 0.0:
        exp_neg = math.exp(-logit)
        return 1.0 / (1.0 + exp_neg)
    exp_pos = math.exp(logit)
    return exp_pos / (1.0 + exp_pos)


@dataclass(frozen=True, slots=True)
class RerankedChildChunk:
    """Authorized, RLS-hydrated child chunk scored and ranked by a CrossEncoderReranker."""

    chunk: RetrievedChildChunk
    rerank_score: float
    raw_score: float
    rerank_rank: int

    def __post_init__(self) -> None:
        if not math.isfinite(self.rerank_score) or not (0.0 <= self.rerank_score <= 1.0):
            msg = f"rerank_score must be in [0.0, 1.0], got {self.rerank_score}."
            raise ValueError(msg)
        if not math.isfinite(self.raw_score):
            msg = f"raw_score must be finite, got {self.raw_score}."
            raise ValueError(msg)
        if isinstance(self.rerank_rank, bool) or self.rerank_rank < 1:
            msg = f"rerank_rank must be an integer >= 1, got {self.rerank_rank}."
            raise ValueError(msg)


@runtime_checkable
class CrossEncoderReranker(Protocol):
    """Protocol for post-BatchCheck, post-FORCE-RLS child chunk cross-encoder rerankers."""

    @property
    def model_id(self) -> str:
        """Canonical reranker model version identifier used in Redis @model_version."""
        ...

    def rerank(
        self,
        *,
        query: str,
        chunks: Sequence[RetrievedChildChunk],
        top_n: int,
        min_score: float = DEFAULT_RERANK_MIN_SCORE,
    ) -> tuple[RerankedChildChunk, ...]:
        """Score strictly authorized scrubbed child chunks and select top_n >= min_score."""
        ...


def _validate_rerank_inputs(
    *,
    query: object,
    chunks: Sequence[RetrievedChildChunk],
    top_n: object,
    min_score: object,
) -> tuple[str, int, float]:
    if not isinstance(query, str):
        msg = f"query must be a str, got {type(query).__name__}."
        raise TypeError(msg)
    if "\x00" in query:
        raise ValueError("query must not contain null bytes.")
    cleaned_query = unicodedata.normalize("NFC", query).strip()
    if not cleaned_query:
        raise ValueError("query must be non-empty.")
    if len(cleaned_query) > MAX_QUERY_CHARS:
        msg = f"query length ({len(cleaned_query)}) exceeds maximum ({MAX_QUERY_CHARS})."
        raise ValueError(msg)

    if isinstance(top_n, bool) or not isinstance(top_n, int) or top_n < 1:
        raise ValueError("top_n must be an integer >= 1.")
    if (
        isinstance(min_score, bool)
        or not isinstance(min_score, (int, float))
        or not math.isfinite(float(min_score))
        or not (0.0 <= float(min_score) <= 1.0)
    ):
        raise ValueError("min_score must be a finite float in [0.0, 1.0].")

    for item in chunks:
        if not isinstance(item, RetrievedChildChunk):
            msg = (
                "CrossEncoderReranker accepts strictly post-authz RetrievedChildChunk "
                f"instances, got {type(item).__name__}."
            )
            raise TypeError(msg)

    return cleaned_query, top_n, float(min_score)


def format_scrubbed_chunk_for_rerank(chunk: RetrievedChildChunk) -> str:
    """Assemble PII-scrubbed heading breadcrumb, contextual prefix, and child passage text."""
    parts: list[str] = []
    if chunk.section_path:
        breadcrumb = " > ".join(seg for seg in chunk.section_path if seg)
        if breadcrumb:
            parts.append(f"[{breadcrumb}]")
    if chunk.contextual_prefix:
        parts.append(chunk.contextual_prefix)
    parts.append(chunk.text_content)
    return "\n".join(parts)


def _rank_and_filter_scored_chunks(
    *,
    chunks: Sequence[RetrievedChildChunk],
    calibrated_scores: Sequence[float],
    raw_scores: Sequence[float],
    top_n: int,
    min_score: float,
) -> tuple[RerankedChildChunk, ...]:
    if len(chunks) != len(calibrated_scores) or len(chunks) != len(raw_scores):
        raise RuntimeError("Reranker returned mismatched score count for input chunk batch.")

    surviving: list[tuple[RetrievedChildChunk, float, float]] = []
    for chunk, cal_score, raw_val in zip(chunks, calibrated_scores, raw_scores, strict=True):
        if not math.isfinite(cal_score) or not math.isfinite(raw_val):
            continue
        clamped = min(1.0, max(0.0, float(cal_score)))
        if clamped >= min_score:
            surviving.append((chunk, clamped, float(raw_val)))

    surviving.sort(
        key=lambda item: (
            -item[1],
            -item[0].rrf_score,
            item[0].chunk_index,
            str(item[0].chunk_id),
        )
    )
    selected = surviving[:top_n]
    return tuple(
        RerankedChildChunk(
            chunk=chunk,
            rerank_score=score,
            raw_score=raw_val,
            rerank_rank=rank_idx,
        )
        for rank_idx, (chunk, score, raw_val) in enumerate(selected, start=1)
    )


class FastEmbedCrossEncoderReranker:
    """Apple Silicon / CPU ONNX Runtime cross-encoder reranker (zero PyTorch, zero CUDA)."""

    def __init__(
        self,
        *,
        model_name: str = DEFAULT_RERANKER_MODEL,
        cache_dir: Path | None = Path(".data/models/fastembed"),
        local_files_only: bool = False,
        environment: str = "local",
        threads: int | None = DEFAULT_ONNX_THREADS,
        batch_size: int = 32,
    ) -> None:
        cleaned_model = model_name.strip()
        if not cleaned_model or "\x00" in cleaned_model:
            raise ValueError("Reranker model_name must be a non-empty string without null bytes.")
        if threads is not None and (isinstance(threads, bool) or threads < 1):
            raise ValueError("threads must be an integer >= 1 or None.")
        if isinstance(batch_size, bool) or batch_size < 1:
            raise ValueError("batch_size must be an integer >= 1.")
        _enforce_airgap_onnx_in_deployed_envs(
            local_files_only=local_files_only,
            environment=environment,
        )
        self._model_name = cleaned_model
        self._cache_dir = str(cache_dir.expanduser()) if cache_dir is not None else None
        self._local_files_only = local_files_only
        self._threads = threads
        self._batch_size = batch_size
        self._lock = threading.Lock()
        self._encoder: TextCrossEncoder | None = None

    @classmethod
    def from_settings(cls, settings: Settings | None = None) -> FastEmbedCrossEncoderReranker:
        """Construct FastEmbedCrossEncoderReranker honoring air-gap settings."""
        active = settings or get_settings()
        return cls(
            model_name=active.reranker_model,
            cache_dir=active.embedding_cache_dir,
            local_files_only=active.embedding_local_files_only,
            environment=active.environment,
            threads=active.onnx_intra_op_threads,
        )

    @property
    def model_id(self) -> str:
        """Configured ONNX cross-encoder model identifier."""
        return self._model_name

    def warm_model(self) -> None:
        """Eagerly load and verify local ONNX cross-encoder weights."""
        self._ensure_encoder()

    def _ensure_encoder(self) -> TextCrossEncoder:
        with self._lock:
            if self._encoder is None:
                self._encoder = TextCrossEncoder(
                    model_name=self._model_name,
                    cache_dir=self._cache_dir,
                    threads=self._threads,
                    cuda=False,
                    local_files_only=self._local_files_only,
                )
            return self._encoder

    def rerank(
        self,
        *,
        query: str,
        chunks: Sequence[RetrievedChildChunk],
        top_n: int,
        min_score: float = DEFAULT_RERANK_MIN_SCORE,
    ) -> tuple[RerankedChildChunk, ...]:
        """Score authorized PII-scrubbed child chunks on local ONNX Runtime CPU."""
        cleaned_query, checked_top_n, checked_min = _validate_rerank_inputs(
            query=query,
            chunks=chunks,
            top_n=top_n,
            min_score=min_score,
        )
        if not chunks:
            return ()

        passages = [format_scrubbed_chunk_for_rerank(c) for c in chunks]
        encoder = self._ensure_encoder()
        with self._lock:
            raw_logits = [
                float(val)
                for val in encoder.rerank(
                    cleaned_query,
                    passages,
                    batch_size=self._batch_size,
                )
            ]

        calibrated = [calibrate_logit_sigmoid(val) for val in raw_logits]
        return _rank_and_filter_scored_chunks(
            chunks=chunks,
            calibrated_scores=calibrated,
            raw_scores=raw_logits,
            top_n=checked_top_n,
            min_score=checked_min,
        )


class DeterministicLexicalReranker:
    """Zero-network calibrated lexical + phrase cross-scorer for deterministic offline CI."""

    @property
    def model_id(self) -> str:
        """Deterministic offline reranker version identifier."""
        return "deterministic-lexical-reranker-v1"

    @staticmethod
    def _tokenize(text: str) -> list[str]:
        lowered = text.casefold()
        tokens = _TOKEN_RE.findall(lowered)
        if tokens:
            return tokens
        compact = "".join(ch for ch in lowered if not ch.isspace())
        if len(compact) <= 3:
            return [compact]
        return [compact[i : i + 3] for i in range(len(compact) - 2)]

    def _score_pair(self, query: str, chunk: RetrievedChildChunk) -> float:
        passage = format_scrubbed_chunk_for_rerank(chunk)
        q_tokens = self._tokenize(query)
        p_tokens = self._tokenize(passage)
        if not q_tokens or not p_tokens:
            return 0.0

        q_set = set(q_tokens)
        p_set = set(p_tokens)
        shared_unigrams = q_set.intersection(p_set)
        if not shared_unigrams:
            return 0.0

        unigram_recall = len(shared_unigrams) / len(q_set)

        if len(q_tokens) >= 2 and len(p_tokens) >= 2:
            q_bigrams = {f"{q_tokens[i]}_{q_tokens[i + 1]}" for i in range(len(q_tokens) - 1)}
            p_bigrams = {f"{p_tokens[i]}_{p_tokens[i + 1]}" for i in range(len(p_tokens) - 1)}
            bigram_recall = len(q_bigrams.intersection(p_bigrams)) / len(q_bigrams)
        else:
            bigram_recall = unigram_recall

        phrase_bonus = 0.15 if query.casefold() in passage.casefold() else 0.0
        matched_tf = sum(1 for tok in p_tokens if tok in shared_unigrams)
        density_bonus = min(0.05, 0.025 * math.log1p(matched_tf))
        rrf_prior = min(0.03, max(0.0, chunk.rrf_score) * 0.03)

        score = (0.57 * unigram_recall) + (0.25 * bigram_recall) + phrase_bonus + density_bonus
        return min(1.0, max(0.0, score + rrf_prior))

    def rerank(
        self,
        *,
        query: str,
        chunks: Sequence[RetrievedChildChunk],
        top_n: int,
        min_score: float = DEFAULT_RERANK_MIN_SCORE,
    ) -> tuple[RerankedChildChunk, ...]:
        """Deterministically score authorized scrubbed child chunks without network/weights."""
        cleaned_query, checked_top_n, checked_min = _validate_rerank_inputs(
            query=query,
            chunks=chunks,
            top_n=top_n,
            min_score=min_score,
        )
        if not chunks:
            return ()

        scores = [self._score_pair(cleaned_query, c) for c in chunks]
        return _rank_and_filter_scored_chunks(
            chunks=chunks,
            calibrated_scores=scores,
            raw_scores=scores,
            top_n=checked_top_n,
            min_score=checked_min,
        )
