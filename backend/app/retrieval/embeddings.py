"""CPU/ONNX-friendly Dense + Sparse (BM25) hybrid embedders and deterministic offline embedder."""

from __future__ import annotations

import hashlib
import math
import re
import threading
import unicodedata
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from fastembed import SparseTextEmbedding, TextEmbedding

from backend.app.core.config import QdrantSettings, get_qdrant_settings

DEFAULT_DENSE_MODEL = "BAAI/bge-small-en-v1.5"
DEFAULT_SPARSE_MODEL = "Qdrant/bm25"
DEFAULT_DENSE_DIM = 384
DEFAULT_ONNX_THREADS = 2

_TOKEN_RE = re.compile(r"[a-z0-9]{2,64}")


@dataclass(frozen=True, slots=True)
class SparseEmbeddingVector:
    """Sorted unique non-negative term indices and positive BM25 term weights."""

    indices: tuple[int, ...]
    values: tuple[float, ...]

    def __post_init__(self) -> None:
        if len(self.indices) != len(self.values):
            raise ValueError("Sparse indices and values must have identical length.")
        prev_idx = -1
        for idx, val in zip(self.indices, self.values, strict=True):
            if idx < 0:
                raise ValueError("Sparse vector term indices must be non-negative integers.")
            if idx <= prev_idx:
                raise ValueError("Sparse vector term indices must be strictly sorted and unique.")
            if not math.isfinite(val):
                raise ValueError("Sparse vector term weights must be finite floats.")
            prev_idx = idx


@dataclass(frozen=True, slots=True)
class HybridVector:
    """Paired dense L2-normalized vector and sparse BM25 lexical term vector."""

    dense: tuple[float, ...]
    sparse: SparseEmbeddingVector


@runtime_checkable
class HybridEmbedder(Protocol):
    """Protocol for local CPU/ONNX and offline deterministic Dense + Sparse embedders."""

    @property
    def model_id(self) -> str:
        """Canonical model version identifier tied to one Qdrant collection."""
        ...

    @property
    def dense_dim(self) -> int:
        """Dimensionality of the named 'dense' vector."""
        ...

    def embed_documents(self, texts: Sequence[str]) -> list[HybridVector]:
        """Embed one or more PII-scrubbed child chunk passages."""
        ...

    def embed_query(self, text: str) -> HybridVector:
        """Embed a single user search query."""
        ...


def _canonicalize_embed_input(text: str) -> str:
    if not isinstance(text, str):
        msg = f"Embedder input must be a str, got {type(text).__name__}."
        raise TypeError(msg)
    if "\x00" in text:
        raise ValueError("Embedder input must not contain null bytes.")
    normalized = unicodedata.normalize("NFC", text).strip()
    if not normalized:
        raise ValueError("Embedder input must be non-empty after trimming.")
    return normalized


class FastEmbedHybridEmbedder:
    """Apple Silicon / CPU ONNX Runtime hybrid embedder (zero PyTorch, zero CUDA)."""

    def __init__(
        self,
        *,
        dense_model_name: str = DEFAULT_DENSE_MODEL,
        sparse_model_name: str = DEFAULT_SPARSE_MODEL,
        cache_dir: Path | None = Path(".data/models/fastembed"),
        local_files_only: bool = False,
        threads: int | None = DEFAULT_ONNX_THREADS,
    ) -> None:
        if threads is not None and (isinstance(threads, bool) or threads < 1):
            raise ValueError("threads must be an integer >= 1 or None.")
        self._dense_model_name = dense_model_name.strip()
        self._sparse_model_name = sparse_model_name.strip()
        if not self._dense_model_name or not self._sparse_model_name:
            raise ValueError("Dense and sparse model names must be non-empty.")
        self._dense_dim = int(TextEmbedding.get_embedding_size(self._dense_model_name))
        self._cache_dir = str(cache_dir.expanduser()) if cache_dir is not None else None
        self._local_files_only = local_files_only
        self._threads = threads
        self._lock = threading.Lock()
        self._dense_model: TextEmbedding | None = None
        self._sparse_model: SparseTextEmbedding | None = None

    @classmethod
    def from_settings(cls, settings: QdrantSettings | None = None) -> FastEmbedHybridEmbedder:
        """Construct FastEmbedHybridEmbedder from validated QdrantSettings."""
        active = settings or get_qdrant_settings()
        return cls(
            dense_model_name=active.embedding_dense_model,
            sparse_model_name=active.embedding_sparse_model,
            cache_dir=active.embedding_cache_dir,
            local_files_only=active.embedding_local_files_only,
            threads=active.onnx_intra_op_threads,
        )

    @property
    def model_id(self) -> str:
        """Combined dense + sparse model identifier."""
        return f"{self._dense_model_name}+{self._sparse_model_name}"

    @property
    def dense_dim(self) -> int:
        """Configured dense embedding dimension (384 for BAAI/bge-small-en-v1.5)."""
        return self._dense_dim

    def warm_models(self) -> None:
        """Eagerly load and verify local dense + sparse ONNX models at process startup."""
        self._ensure_models()

    def _ensure_models(self) -> tuple[TextEmbedding, SparseTextEmbedding]:
        with self._lock:
            if self._dense_model is None:
                self._dense_model = TextEmbedding(
                    model_name=self._dense_model_name,
                    cache_dir=self._cache_dir,
                    threads=self._threads,
                    cuda=False,
                    local_files_only=self._local_files_only,
                )
            if self._sparse_model is None:
                self._sparse_model = SparseTextEmbedding(
                    model_name=self._sparse_model_name,
                    cache_dir=self._cache_dir,
                    threads=self._threads,
                    cuda=False,
                    local_files_only=self._local_files_only,
                )
            return self._dense_model, self._sparse_model

    @staticmethod
    def _normalize_sparse(
        raw_indices: Sequence[int],
        raw_values: Sequence[float],
    ) -> SparseEmbeddingVector:
        merged: dict[int, float] = {}
        for raw_idx, raw_val in zip(raw_indices, raw_values, strict=True):
            idx = int(raw_idx)
            val = float(raw_val)
            if idx >= 0 and math.isfinite(val) and val > 0.0:
                merged[idx] = merged.get(idx, 0.0) + val
        ordered = sorted(merged.items())
        return SparseEmbeddingVector(
            indices=tuple(k for k, _ in ordered),
            values=tuple(v for _, v in ordered),
        )

    def embed_documents(self, texts: Sequence[str]) -> list[HybridVector]:
        """Embed PII-scrubbed child passages on local ONNX Runtime."""
        if not texts:
            return []
        cleaned = [_canonicalize_embed_input(t) for t in texts]
        dense_model, sparse_model = self._ensure_models()
        with self._lock:
            dense_vecs = list(dense_model.passage_embed(cleaned))
            sparse_vecs = list(sparse_model.passage_embed(cleaned))

        if len(dense_vecs) != len(cleaned) or len(sparse_vecs) != len(cleaned):
            raise RuntimeError("FastEmbed returned mismatched vector count for document batch.")

        results: list[HybridVector] = []
        for d_arr, s_emb in zip(dense_vecs, sparse_vecs, strict=True):
            d_tuple = tuple(float(x) for x in d_arr.tolist())
            if len(d_tuple) != self._dense_dim:
                msg = f"Expected {self._dense_dim}-d dense vector, got {len(d_tuple)}."
                raise RuntimeError(msg)
            s_vec = self._normalize_sparse(s_emb.indices.tolist(), s_emb.values.tolist())
            results.append(HybridVector(dense=d_tuple, sparse=s_vec))
        return results

    def embed_query(self, text: str) -> HybridVector:
        """Embed a single user search query on local ONNX Runtime."""
        cleaned = _canonicalize_embed_input(text)
        dense_model, sparse_model = self._ensure_models()
        with self._lock:
            dense_arr = next(iter(dense_model.query_embed(cleaned)))
            sparse_emb = next(iter(sparse_model.query_embed(cleaned)))

        d_tuple = tuple(float(x) for x in dense_arr.tolist())
        if len(d_tuple) != self._dense_dim:
            msg = f"Expected {self._dense_dim}-d query vector, got {len(d_tuple)}."
            raise RuntimeError(msg)
        s_vec = self._normalize_sparse(sparse_emb.indices.tolist(), sparse_emb.values.tolist())
        return HybridVector(dense=d_tuple, sparse=s_vec)


class DeterministicHashHybridEmbedder:
    """Zero-network feature-hashed Dense + Sparse BM25 embedder for offline deterministic CI."""

    def __init__(self, *, dense_dim: int = DEFAULT_DENSE_DIM) -> None:
        if dense_dim < 16 or dense_dim > 4096:
            raise ValueError("dense_dim must be between 16 and 4096.")
        self._dense_dim = dense_dim

    @property
    def model_id(self) -> str:
        """Deterministic offline embedder model ID."""
        return f"deterministic-blake2b-{self._dense_dim}+lexical-tf-v1"

    @property
    def dense_dim(self) -> int:
        """Configured dense feature-hash dimension."""
        return self._dense_dim

    @staticmethod
    def _tokenize(text: str) -> list[str]:
        lowered = text.casefold()
        tokens = _TOKEN_RE.findall(lowered)
        if tokens:
            return tokens
        # Fallback character 3-grams for punctuation/symbol-only non-empty inputs
        compact = "".join(ch for ch in lowered if not ch.isspace())
        if len(compact) <= 3:
            return [compact]
        return [compact[i : i + 3] for i in range(len(compact) - 2)]

    def _encode_one(self, text: str) -> HybridVector:
        cleaned = _canonicalize_embed_input(text)
        tokens = self._tokenize(cleaned)

        # 1. Signed CountSketch / random projection over unigrams + bigrams -> L2-normalized dense
        features: list[tuple[str, float]] = [(tok, 1.0) for tok in tokens]
        for idx in range(len(tokens) - 1):
            features.append((f"{tokens[idx]}_{tokens[idx + 1]}", 0.75))

        accum = [0.0] * self._dense_dim
        for feat, weight in features:
            digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=16).digest()
            for slot in range(2):
                word = int.from_bytes(digest[slot * 8 : (slot + 1) * 8], "big", signed=False)
                bucket = (word >> 1) % self._dense_dim
                sign = 1.0 if (word & 1) == 0 else -1.0
                accum[bucket] += sign * weight

        norm = math.sqrt(sum(v * v for v in accum))
        if norm == 0.0:
            accum[0] = 1.0
            norm = 1.0
        dense_vec = tuple(v / norm for v in accum)

        # 2. 31-bit non-negative term IDs with sublinear TF weights (1 + ln(tf)) for Qdrant IDF
        counts = Counter(tokens)
        sparse_map: dict[int, float] = {}
        for tok, tf in counts.items():
            term_hash = hashlib.blake2b(
                b"sparse:" + tok.encode("utf-8"),
                digest_size=4,
            ).digest()
            term_id = int.from_bytes(term_hash, "big", signed=False) & 0x7FFF_FFFF
            tf_weight = 1.0 + math.log(float(tf))
            sparse_map[term_id] = sparse_map.get(term_id, 0.0) + tf_weight

        ordered_sparse = sorted(sparse_map.items())
        return HybridVector(
            dense=dense_vec,
            sparse=SparseEmbeddingVector(
                indices=tuple(k for k, _ in ordered_sparse),
                values=tuple(v for _, v in ordered_sparse),
            ),
        )

    def embed_documents(self, texts: Sequence[str]) -> list[HybridVector]:
        """Deterministically embed passages without external model weights or network calls."""
        return [self._encode_one(t) for t in texts]

    def embed_query(self, text: str) -> HybridVector:
        """Deterministically embed a query string into the same hybrid feature space."""
        return self._encode_one(text)
