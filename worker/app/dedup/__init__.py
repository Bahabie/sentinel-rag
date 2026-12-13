"""Two-tier intra-tenant SHA-256 hashing and chunk delta computation."""

from worker.app.dedup.differ import (
    ChunkDiffResult,
    CrossTenantDeduplicationError,
    ExistingChunkRef,
    compute_chunk_diff,
)
from worker.app.dedup.hashing import (
    SENTINEL_CHUNK_NAMESPACE,
    SENTINEL_VERSION_NAMESPACE,
    ChunkLevel,
    compute_bytes_sha256,
    compute_chunk_fingerprint,
    compute_deterministic_chunk_id,
    compute_deterministic_version_id,
    compute_text_sha256,
    normalize_text,
)

__all__ = [
    "ChunkDiffResult",
    "ChunkLevel",
    "CrossTenantDeduplicationError",
    "ExistingChunkRef",
    "SENTINEL_CHUNK_NAMESPACE",
    "SENTINEL_VERSION_NAMESPACE",
    "compute_bytes_sha256",
    "compute_chunk_diff",
    "compute_chunk_fingerprint",
    "compute_deterministic_chunk_id",
    "compute_deterministic_version_id",
    "compute_text_sha256",
    "normalize_text",
]
