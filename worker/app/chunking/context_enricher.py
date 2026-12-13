"""Pluggable Contextual Retrieval enricher interface and no-op default."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol, runtime_checkable

from worker.app.chunking.types import ChunkDraft
from worker.app.parsers.types import ParsedDocument


@runtime_checkable
class ContextEnricher(Protocol):
    """Protocol for attaching Contextual Retrieval document/section prefixes to chunks."""

    async def enrich_chunks(
        self,
        *,
        document_title: str,
        parsed_document: ParsedDocument,
        chunks: Sequence[ChunkDraft],
    ) -> Sequence[str | None]:
        """Return a sequence of nullable contextual prefixes aligned 1:1 with chunks."""
        ...


class NoOpContextEnricher:
    """Default Phase 2A enricher making zero external LLM/network calls."""

    async def enrich_chunks(
        self,
        *,
        document_title: str,
        parsed_document: ParsedDocument,
        chunks: Sequence[ChunkDraft],
    ) -> Sequence[str | None]:
        """Return None for every chunk draft."""
        del document_title, parsed_document
        return [None] * len(chunks)
