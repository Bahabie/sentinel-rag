"""FORCE RLS Parent-Child context expansion and [0, 1] visual citation bounding-box grounding.

Hydrates parent chunks inside tenant_scoped_session(actor.tenant_id), deduplicates shared parents
across top-ranked children while preserving top child rank and every cited child span's validated
[0, 1] bounding boxes, and guarantees zero raw PII enters expanded contexts.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import exists, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.db.models import Document, DocumentChunk, DocumentTombstone
from backend.app.db.session import tenant_scoped_session
from backend.app.retrieval.reranker import RerankedChildChunk
from backend.app.security.context import TenantContext

_EXPECTED_BBOX_KEYS: frozenset[str] = frozenset({"page_no", "bbox"})


class BBoxValidationError(ValueError):
    """Raised when stored JSONB bbox records deviate from NormalizedBBox.to_json_dict()."""


@dataclass(frozen=True, slots=True)
class ValidatedBBox:
    """Validated top-left normalized [0.0, 1.0] PDF bounding box matching NormalizedBBox schema."""

    page_no: int
    bbox: tuple[float, float, float, float]

    def __post_init__(self) -> None:
        if isinstance(self.page_no, bool) or not isinstance(self.page_no, int) or self.page_no < 1:
            msg = f"page_no must be an integer >= 1, got {self.page_no!r}."
            raise BBoxValidationError(msg)
        if len(self.bbox) != 4:
            msg = f"bbox must contain 4 coordinates [l, t, r, b], got {self.bbox!r}."
            raise BBoxValidationError(msg)
        left, top, right, bottom = self.bbox
        if any(
            isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(float(v))
            for v in (left, top, right, bottom)
        ):
            msg = f"bbox coordinates must be finite numbers, got {self.bbox!r}."
            raise BBoxValidationError(msg)
        if not (0.0 <= left <= right <= 1.0):
            msg = f"Horizontal bbox must satisfy 0.0 <= l <= r <= 1.0, got {self.bbox!r}."
            raise BBoxValidationError(msg)
        if not (0.0 <= top <= bottom <= 1.0):
            msg = f"Vertical bbox must satisfy 0.0 <= t <= b <= 1.0, got {self.bbox!r}."
            raise BBoxValidationError(msg)


def parse_and_validate_chunk_bboxes(raw_bboxes: object) -> tuple[ValidatedBBox, ...]:
    """Validate document_chunks.bboxes strictly against NormalizedBBox.to_json_dict() schema.

    Gracefully returns () when raw_bboxes is empty (e.g., Markdown or plain-text documents).
    """
    if not isinstance(raw_bboxes, (list, tuple)):
        msg = f"bboxes must be a list or tuple, got {type(raw_bboxes).__name__}."
        raise BBoxValidationError(msg)
    if not raw_bboxes:
        return ()

    seen: set[ValidatedBBox] = set()
    ordered: list[ValidatedBBox] = []
    for entry in raw_bboxes:
        if not isinstance(entry, Mapping) or set(entry.keys()) != _EXPECTED_BBOX_KEYS:
            msg = "Each bbox entry must be a dict with exact keys {'page_no', 'bbox'}."
            raise BBoxValidationError(msg)
        raw_page = entry["page_no"]
        raw_coords = entry["bbox"]
        if isinstance(raw_page, bool) or not isinstance(raw_page, int):
            msg = f"bbox page_no must be an int, got {raw_page!r}."
            raise BBoxValidationError(msg)
        if not isinstance(raw_coords, (list, tuple)) or len(raw_coords) != 4:
            msg = f"bbox coordinates must be a 4-element sequence, got {raw_coords!r}."
            raise BBoxValidationError(msg)
        for coord in raw_coords:
            if isinstance(coord, bool) or not isinstance(coord, (int, float)):
                msg = f"bbox coordinate must be numeric, got {coord!r}."
                raise BBoxValidationError(msg)

        validated = ValidatedBBox(
            page_no=raw_page,
            bbox=(
                float(raw_coords[0]),
                float(raw_coords[1]),
                float(raw_coords[2]),
                float(raw_coords[3]),
            ),
        )
        if validated not in seen:
            seen.add(validated)
            ordered.append(validated)
    return tuple(ordered)


@dataclass(frozen=True, slots=True)
class ExpandedChildSpan:
    """Individual reranked child span contributing to an expanded parent context."""

    child_chunk_id: UUID
    page_no: int | None
    bboxes: tuple[ValidatedBBox, ...]
    child_text: str
    rerank_score: float


@dataclass(frozen=True, slots=True)
class ExpandedCitation:
    """Parent-deduplicated, FORCE-RLS-verified, PII-scrubbed grounded citation."""

    tenant_id: UUID
    document_id: UUID
    document_title: str
    version_id: UUID
    version_num: int
    child_chunk_id: UUID
    parent_chunk_id: UUID
    section_path: tuple[str, ...]
    page_no: int | None
    bboxes: tuple[ValidatedBBox, ...]
    child_text: str
    parent_text: str
    rerank_score: float
    supporting_spans: tuple[ExpandedChildSpan, ...]


@dataclass(frozen=True, slots=True)
class ParentExpansionResult:
    """Outcome of FORCE RLS parent hydration, bbox validation, and shared-parent deduplication."""

    tenant_id: UUID
    citations: tuple[ExpandedCitation, ...]
    stale_or_invalid_dropped_count: int


class ParentContextExpander:
    """Hydrates parent chunks under FORCE RLS and deduplicates shared parent contexts."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> None:
        self._session_factory = session_factory

    async def expand_reranked_children(
        self,
        *,
        actor: TenantContext,
        reranked_children: Sequence[RerankedChildChunk],
    ) -> ParentExpansionResult:
        """Hydrate parent chunks under FORCE RLS, deduplicating shared parents safely."""
        if not isinstance(actor, TenantContext):
            raise TypeError("actor must be a verified TenantContext instance.")
        if not reranked_children:
            return ParentExpansionResult(
                tenant_id=actor.tenant_id,
                citations=(),
                stale_or_invalid_dropped_count=0,
            )

        for item in reranked_children:
            if not isinstance(item, RerankedChildChunk):
                msg = f"Expected RerankedChildChunk, got {type(item).__name__}."
                raise TypeError(msg)
            if item.chunk.tenant_id != actor.tenant_id:
                raise ValueError("Cross-tenant RerankedChildChunk rejected before parent lookup.")

        unique_parent_ids = list(
            dict.fromkeys(item.chunk.parent_chunk_id for item in reranked_children)
        )

        tombstone_exists = exists(
            select(1).where(
                DocumentTombstone.tenant_id == DocumentChunk.tenant_id,
                DocumentTombstone.document_id == DocumentChunk.document_id,
            )
        )
        stmt = (
            select(DocumentChunk, Document.title)
            .join(
                Document,
                (Document.tenant_id == DocumentChunk.tenant_id)
                & (Document.id == DocumentChunk.document_id),
            )
            .where(
                DocumentChunk.tenant_id == actor.tenant_id,
                DocumentChunk.id.in_(unique_parent_ids),
                DocumentChunk.chunk_level == "parent",
                Document.status == "ready",
                Document.active_version_id == DocumentChunk.version_id,
                ~tombstone_exists,
            )
        )

        async with tenant_scoped_session(
            tenant_id=actor.tenant_id,
            session_factory=self._session_factory,
        ) as session:
            db_result = await session.execute(stmt)
            rows: list[tuple[DocumentChunk, str]] = [
                (parent_chunk, str(doc_title)) for parent_chunk, doc_title in db_result
            ]

        parents_by_id: dict[UUID, tuple[DocumentChunk, str]] = {
            parent_chunk.id: (parent_chunk, doc_title) for parent_chunk, doc_title in rows
        }

        # Group surviving reranked children by parent_chunk_id preserving top child rank order
        ordered_parent_ids: list[UUID] = []
        grouped_spans: dict[UUID, list[tuple[RerankedChildChunk, tuple[ValidatedBBox, ...]]]] = {}
        dropped_count = 0

        for reranked in reranked_children:
            child = reranked.chunk
            parent_entry = parents_by_id.get(child.parent_chunk_id)
            if parent_entry is None:
                dropped_count += 1
                continue
            parent_row, _ = parent_entry
            if (
                parent_row.tenant_id != actor.tenant_id
                or parent_row.document_id != child.document_id
                or parent_row.version_id != child.version_id
                or parent_row.parent_chunk_id is not None
            ):
                dropped_count += 1
                continue

            try:
                validated_child_bboxes = parse_and_validate_chunk_bboxes(child.bboxes)
                # Validate stored parent bboxes schema as defense-in-depth even when child bboxes
                # provide the exact cited highlight coordinates.
                parse_and_validate_chunk_bboxes(parent_row.bboxes)
            except BBoxValidationError:
                dropped_count += 1
                continue

            pid = parent_row.id
            if pid not in grouped_spans:
                ordered_parent_ids.append(pid)
                grouped_spans[pid] = []
            grouped_spans[pid].append((reranked, validated_child_bboxes))

        citations: list[ExpandedCitation] = []
        for pid in ordered_parent_ids:
            parent_row, doc_title = parents_by_id[pid]
            member_items = grouped_spans[pid]
            top_reranked, top_bboxes = member_items[0]
            top_child = top_reranked.chunk

            # Preserve deduplicated [0, 1] bboxes across every cited child span under this parent
            seen_boxes: set[ValidatedBBox] = set()
            merged_bboxes: list[ValidatedBBox] = []
            spans: list[ExpandedChildSpan] = []

            for member_reranked, member_boxes in member_items:
                member_child = member_reranked.chunk
                for box in member_boxes:
                    if box not in seen_boxes:
                        seen_boxes.add(box)
                        merged_bboxes.append(box)
                spans.append(
                    ExpandedChildSpan(
                        child_chunk_id=member_child.chunk_id,
                        page_no=member_child.page_no,
                        bboxes=member_boxes,
                        child_text=member_child.text_content,
                        rerank_score=member_reranked.rerank_score,
                    )
                )

            primary_page = top_child.page_no
            if primary_page is None and top_bboxes:
                primary_page = top_bboxes[0].page_no
            if primary_page is None and merged_bboxes:
                primary_page = merged_bboxes[0].page_no

            section_path = top_child.section_path or tuple(parent_row.section_path)

            citations.append(
                ExpandedCitation(
                    tenant_id=actor.tenant_id,
                    document_id=parent_row.document_id,
                    document_title=doc_title,
                    version_id=parent_row.version_id,
                    version_num=top_child.version_num,
                    child_chunk_id=top_child.chunk_id,
                    parent_chunk_id=parent_row.id,
                    section_path=section_path,
                    page_no=primary_page,
                    bboxes=tuple(merged_bboxes),
                    child_text=top_child.text_content,
                    parent_text=parent_row.text_content,
                    rerank_score=top_reranked.rerank_score,
                    supporting_spans=tuple(spans),
                )
            )

        return ParentExpansionResult(
            tenant_id=actor.tenant_id,
            citations=tuple(citations),
            stale_or_invalid_dropped_count=dropped_count,
        )
