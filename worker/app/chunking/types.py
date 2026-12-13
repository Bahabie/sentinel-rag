"""Data models and token-counting primitives for hierarchical Parent-Child chunking."""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from dataclasses import dataclass
from uuid import UUID

from worker.app.parsers.types import ChunkLevel, NormalizedBBox

TokenCounter = Callable[[str], int]

_SUBWORD_TOKEN_RE = re.compile(r"[A-Za-z0-9]+|[^\sA-Za-z0-9]")


def default_token_counter(text: str) -> int:
    """Offline deterministic BPE-approximating token counter with zero network fetches."""
    if not text:
        return 0
    total = 0
    for match in _SUBWORD_TOKEN_RE.finditer(text):
        span_len = match.end() - match.start()
        if span_len <= 6:
            total += 1
        else:
            total += max(1, math.ceil(span_len / 4))
    return total


@dataclass(frozen=True, slots=True)
class ChunkingConfig:
    """Token budget and overlap parameters for hierarchical Parent-Child chunking."""

    parent_min_tokens: int = 512
    parent_target_tokens: int = 768
    parent_max_tokens: int = 1024
    child_target_tokens: int = 192
    child_max_tokens: int = 256
    child_overlap_tokens: int = 32

    def __post_init__(self) -> None:
        if not (1 <= self.parent_min_tokens <= self.parent_target_tokens <= self.parent_max_tokens):
            msg = (
                "Parent token bounds must satisfy "
                "1 <= parent_min_tokens <= parent_target_tokens <= parent_max_tokens."
            )
            raise ValueError(msg)
        if not (1 <= self.child_target_tokens <= self.child_max_tokens <= self.parent_max_tokens):
            msg = (
                "Child token bounds must satisfy "
                "1 <= child_target_tokens <= child_max_tokens <= parent_max_tokens."
            )
            raise ValueError(msg)
        if not (0 <= self.child_overlap_tokens < self.child_max_tokens):
            msg = "child_overlap_tokens must satisfy 0 <= child_overlap_tokens < child_max_tokens."
            raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class ChunkDraft:
    """Pre-enrichment hierarchical chunk draft with structural and visual provenance."""

    chunk_level: ChunkLevel
    chunk_index: int
    parent_index: int | None
    section_path: tuple[str, ...]
    text_content: str
    token_count: int
    page_no: int | None
    bboxes: tuple[NormalizedBBox, ...]


@dataclass(frozen=True, slots=True)
class ChunkRecord:
    """Tenant-bound chunk finalized with deterministic UUIDv5 ID and SHA-256 digests."""

    tenant_id: UUID
    id: UUID
    document_id: UUID
    version_num: int
    parent_chunk_id: UUID | None
    chunk_level: ChunkLevel
    chunk_index: int
    section_path: tuple[str, ...]
    text_content: str
    contextual_prefix: str | None
    token_count: int
    content_sha256: str
    chunk_fingerprint: str
    page_no: int | None
    bboxes: tuple[NormalizedBBox, ...]
