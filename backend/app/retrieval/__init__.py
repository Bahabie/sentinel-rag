"""Tiered Qdrant metadata-only hybrid indexing, ONNX embeddings, and RLS-hydrated retrieval."""

from __future__ import annotations

from typing import TYPE_CHECKING

from backend.app.retrieval.embeddings import (
    DEFAULT_DENSE_DIM,
    DEFAULT_DENSE_MODEL,
    DEFAULT_SPARSE_MODEL,
    DeterministicHashHybridEmbedder,
    FastEmbedHybridEmbedder,
    HybridEmbedder,
    HybridVector,
    SparseEmbeddingVector,
)
from backend.app.retrieval.expansion import (
    BBoxValidationError,
    ExpandedChildSpan,
    ExpandedCitation,
    ParentContextExpander,
    ParentExpansionResult,
    ValidatedBBox,
    parse_and_validate_chunk_bboxes,
)
from backend.app.retrieval.qdrant_store import (
    ALLOWED_QDRANT_PAYLOAD_KEYS,
    DENSE_VECTOR_NAME,
    FORBIDDEN_QDRANT_TEXT_KEYS,
    MIN_QDRANT_SERVER_VERSION,
    REQUIRED_HNSW_M,
    REQUIRED_HNSW_PAYLOAD_M,
    SENTINEL_QDRANT_POINT_NAMESPACE,
    SPARSE_VECTOR_NAME,
    ChildChunkForIndexing,
    EphemeralQdrantVectorIndexer,
    HybridSearchRawResult,
    QdrantHybridStore,
    ScoredPointMetadata,
    VectorIndexer,
    VectorStoreContractError,
    VectorStoreError,
    build_child_point_payload,
    compute_staged_point_id,
    parse_and_validate_scored_point,
    verify_collection_info_contract,
    verify_qdrant_server_version,
)
from backend.app.retrieval.reranker import (
    DEFAULT_RERANK_MIN_SCORE,
    DEFAULT_RERANKER_MODEL,
    CrossEncoderReranker,
    DeterministicLexicalReranker,
    FastEmbedCrossEncoderReranker,
    RerankedChildChunk,
    calibrate_logit_sigmoid,
    format_scrubbed_chunk_for_rerank,
)
from backend.app.retrieval.service import (
    AuthorizedRetrievalResult,
    HybridRetrievalService,
    RetrievedChildChunk,
)

if TYPE_CHECKING:
    from backend.app.retrieval.query_service import (
        DEFAULT_CACHE_PROMPT_VERSION,
        MAX_QUERY_RERANK_TOP_N,
        MAX_QUERY_TOP_K,
        GroundedQueryOutcome,
        GroundedQueryService,
    )

__all__ = [
    "ALLOWED_QDRANT_PAYLOAD_KEYS",
    "DEFAULT_CACHE_PROMPT_VERSION",
    "DEFAULT_DENSE_DIM",
    "DEFAULT_DENSE_MODEL",
    "DEFAULT_RERANKER_MODEL",
    "DEFAULT_RERANK_MIN_SCORE",
    "DEFAULT_SPARSE_MODEL",
    "DENSE_VECTOR_NAME",
    "FORBIDDEN_QDRANT_TEXT_KEYS",
    "MAX_QUERY_RERANK_TOP_N",
    "MAX_QUERY_TOP_K",
    "MIN_QDRANT_SERVER_VERSION",
    "REQUIRED_HNSW_M",
    "REQUIRED_HNSW_PAYLOAD_M",
    "SENTINEL_QDRANT_POINT_NAMESPACE",
    "SPARSE_VECTOR_NAME",
    "AuthorizedRetrievalResult",
    "BBoxValidationError",
    "ChildChunkForIndexing",
    "CrossEncoderReranker",
    "DeterministicHashHybridEmbedder",
    "DeterministicLexicalReranker",
    "EphemeralQdrantVectorIndexer",
    "ExpandedChildSpan",
    "ExpandedCitation",
    "FastEmbedCrossEncoderReranker",
    "FastEmbedHybridEmbedder",
    "GroundedQueryOutcome",
    "GroundedQueryService",
    "HybridEmbedder",
    "HybridRetrievalService",
    "HybridSearchRawResult",
    "HybridVector",
    "ParentContextExpander",
    "ParentExpansionResult",
    "QdrantHybridStore",
    "RerankedChildChunk",
    "RetrievedChildChunk",
    "ScoredPointMetadata",
    "SparseEmbeddingVector",
    "ValidatedBBox",
    "VectorIndexer",
    "VectorStoreContractError",
    "VectorStoreError",
    "build_child_point_payload",
    "calibrate_logit_sigmoid",
    "compute_staged_point_id",
    "format_scrubbed_chunk_for_rerank",
    "parse_and_validate_chunk_bboxes",
    "parse_and_validate_scored_point",
    "verify_collection_info_contract",
    "verify_qdrant_server_version",
]

_LAZY_QUERY_SERVICE_EXPORTS: frozenset[str] = frozenset(
    {
        "DEFAULT_CACHE_PROMPT_VERSION",
        "MAX_QUERY_RERANK_TOP_N",
        "MAX_QUERY_TOP_K",
        "GroundedQueryOutcome",
        "GroundedQueryService",
    }
)


def __getattr__(name: str) -> object:
    if name in _LAZY_QUERY_SERVICE_EXPORTS:
        from backend.app.retrieval import query_service

        return getattr(query_service, name)
    msg = f"module {__name__!r} has no attribute {name!r}"
    raise AttributeError(msg)
