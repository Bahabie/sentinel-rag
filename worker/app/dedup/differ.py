"""Strict intra-tenant two-tier document and chunk diffing engine."""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING
from uuid import UUID

from backend.app.security.context import NIL_UUID
from worker.app.dedup.hashing import ChunkLevel

if TYPE_CHECKING:
    from worker.app.chunking.types import ChunkRecord


class CrossTenantDeduplicationError(ValueError):
    """Raised on any attempt to compare or reuse chunk digests across tenants."""


def _require_valid_uuid(value: object, *, field_name: str) -> UUID:
    if not isinstance(value, UUID):
        msg = f"{field_name} must be a UUID instance, got {type(value).__name__}."
        raise CrossTenantDeduplicationError(msg)
    if value == NIL_UUID:
        msg = f"Nil {field_name} is forbidden in compute_chunk_diff."
        raise CrossTenantDeduplicationError(msg)
    return value


@dataclass(frozen=True, slots=True)
class ExistingChunkRef:
    """Lightweight projection of an already-persisted intra-tenant chunk."""

    tenant_id: UUID
    chunk_id: UUID
    chunk_level: ChunkLevel
    content_sha256: str
    chunk_fingerprint: str


@dataclass(frozen=True, slots=True)
class ChunkDiffResult:
    """Intra-tenant delta classifying chunks requiring embedding vs unchanged chunks."""

    tenant_id: UUID
    document_unchanged: bool
    to_embed: tuple[ChunkRecord, ...]
    unchanged: tuple[ChunkRecord, ...]
    removed_chunk_ids: tuple[UUID, ...]
    superseded_chunk_ids: tuple[UUID, ...] = ()

    @property
    def retired_chunk_ids(self) -> tuple[UUID, ...]:
        """Complete set of previous-version chunk IDs to prune once the new version activates."""
        return (*self.removed_chunk_ids, *self.superseded_chunk_ids)


def compute_chunk_diff(
    *,
    tenant_id: UUID,
    previous_document_sha256: str | None,
    new_document_sha256: str,
    previous_chunks: Sequence[ExistingChunkRef],
    candidate_chunks: Sequence[ChunkRecord],
) -> ChunkDiffResult:
    """Compute intra-tenant chunk delta while preserving multiplicity and retired IDs."""
    checked_tenant = _require_valid_uuid(tenant_id, field_name="tenant_id")

    for prev in previous_chunks:
        prev_tid = _require_valid_uuid(prev.tenant_id, field_name="previous_chunks.tenant_id")
        _require_valid_uuid(prev.chunk_id, field_name="previous_chunks.chunk_id")
        if prev_tid != checked_tenant:
            msg = (
                f"Cross-tenant ExistingChunkRef ({prev_tid}) passed into "
                f"compute_chunk_diff for tenant {checked_tenant}."
            )
            raise CrossTenantDeduplicationError(msg)

    for cand in candidate_chunks:
        cand_tid = _require_valid_uuid(cand.tenant_id, field_name="candidate_chunks.tenant_id")
        _require_valid_uuid(cand.id, field_name="candidate_chunks.id")
        if cand_tid != checked_tenant:
            msg = (
                f"Cross-tenant candidate ChunkRecord ({cand_tid}) passed into "
                f"compute_chunk_diff for tenant {checked_tenant}."
            )
            raise CrossTenantDeduplicationError(msg)

    if previous_document_sha256 is not None and previous_document_sha256 == new_document_sha256:
        return ChunkDiffResult(
            tenant_id=checked_tenant,
            document_unchanged=True,
            to_embed=(),
            unchanged=tuple(candidate_chunks),
            removed_chunk_ids=(),
            superseded_chunk_ids=(),
        )

    available_prev: dict[tuple[ChunkLevel, str], deque[tuple[int, ExistingChunkRef]]] = defaultdict(
        deque
    )
    for idx, prev in enumerate(previous_chunks):
        available_prev[(prev.chunk_level, prev.chunk_fingerprint)].append((idx, prev))

    to_embed: list[ChunkRecord] = []
    unchanged: list[ChunkRecord] = []
    consumed_prev_indices: set[int] = set()
    superseded_by_index: dict[int, UUID] = {}

    for cand in candidate_chunks:
        key = (cand.chunk_level, cand.chunk_fingerprint)
        pool = available_prev.get(key)
        if pool:
            matched_idx, matched_prev = pool.popleft()
            consumed_prev_indices.add(matched_idx)
            unchanged.append(cand)
            if matched_prev.chunk_id != cand.id:
                superseded_by_index[matched_idx] = matched_prev.chunk_id
        else:
            to_embed.append(cand)

    removed_ids = tuple(
        prev.chunk_id
        for idx, prev in enumerate(previous_chunks)
        if idx not in consumed_prev_indices
    )
    superseded_ids = tuple(
        superseded_by_index[idx]
        for idx in range(len(previous_chunks))
        if idx in superseded_by_index
    )

    return ChunkDiffResult(
        tenant_id=checked_tenant,
        document_unchanged=False,
        to_embed=tuple(to_embed),
        unchanged=tuple(unchanged),
        removed_chunk_ids=removed_ids,
        superseded_chunk_ids=superseded_ids,
    )
