"""Unit tests for Parent-Child chunking, ContextEnricher hook, and intra-tenant diffing."""

from __future__ import annotations

from collections.abc import Sequence
from uuid import uuid4

import pytest

from worker.app.chunking import (
    ChunkDraft,
    ChunkingConfig,
    ContextEnricher,
    HierarchicalChunker,
    NoOpContextEnricher,
    compute_document_text_sha256,
    finalize_chunk_records,
)
from worker.app.dedup import (
    CrossTenantDeduplicationError,
    ExistingChunkRef,
    compute_chunk_diff,
)
from worker.app.parsers.types import NormalizedBBox, ParsedDocument, ParsedElement


class _HeadingPrefixEnricher:
    """Deterministic test ContextEnricher prepending document title and section breadcrumb."""

    async def enrich_chunks(
        self,
        *,
        document_title: str,
        parsed_document: ParsedDocument,
        chunks: Sequence[ChunkDraft],
    ) -> Sequence[str | None]:
        del parsed_document
        return [
            f"Document: {document_title} | Section: {' > '.join(chunk.section_path)}"
            for chunk in chunks
        ]


def _make_prose_sentences(prefix: str, count: int) -> str:
    return " ".join(
        f"{prefix} sentence {idx} validates multi-tenant PostgreSQL RLS isolation boundaries."
        for idx in range(count)
    )


def _build_large_parsed_document(*, sec2_text: str | None = None) -> ParsedDocument:
    sec1_body = _make_prose_sentences("Falcon", 80)
    sec2_body = sec2_text or _make_prose_sentences("Orion", 35)
    table_rows = [
        "| ControlID | Subsystem | EnforcementRule |",
        "|---|---|---|",
        *[
            f"| CTRL-{idx:03d} | PostgreSQL-RLS | Enforce composite tenant_id key invariant |"
            for idx in range(1, 45)
        ],
    ]
    elements = (
        ParsedElement(
            kind="heading",
            text="1. Retrieval Architecture",
            section_path=("1. Retrieval Architecture",),
            heading_level=1,
            reading_order=0,
            page_no=1,
            bboxes=(NormalizedBBox(page_no=1, l=0.1, t=0.08, r=0.8, b=0.12),),
        ),
        ParsedElement(
            kind="paragraph",
            text=sec1_body,
            section_path=("1. Retrieval Architecture",),
            heading_level=None,
            reading_order=1,
            page_no=1,
            bboxes=(NormalizedBBox(page_no=1, l=0.1, t=0.14, r=0.9, b=0.75),),
        ),
        ParsedElement(
            kind="heading",
            text="2. Tenant Policy Controls",
            section_path=("2. Tenant Policy Controls",),
            heading_level=1,
            reading_order=2,
            page_no=2,
            bboxes=(NormalizedBBox(page_no=2, l=0.1, t=0.08, r=0.8, b=0.12),),
        ),
        ParsedElement(
            kind="paragraph",
            text=sec2_body,
            section_path=("2. Tenant Policy Controls",),
            heading_level=None,
            reading_order=3,
            page_no=2,
            bboxes=(NormalizedBBox(page_no=2, l=0.1, t=0.15, r=0.9, b=0.45),),
        ),
        ParsedElement(
            kind="heading",
            text="3. Security Matrix",
            section_path=("3. Security Matrix",),
            heading_level=1,
            reading_order=4,
            page_no=3,
            bboxes=(NormalizedBBox(page_no=3, l=0.1, t=0.08, r=0.7, b=0.12),),
        ),
        ParsedElement(
            kind="table",
            text="\n".join(table_rows),
            section_path=("3. Security Matrix",),
            heading_level=None,
            reading_order=5,
            page_no=3,
            bboxes=(NormalizedBBox(page_no=3, l=0.1, t=0.14, r=0.9, b=0.88),),
        ),
    )
    return ParsedDocument(
        source_name="architecture.pdf",
        mime_type="application/pdf",
        parser_name="docling",
        parser_version="2.158.0",
        page_count=3,
        elements=elements,
    )


async def test_parent_child_chunking_bounds_overlap_and_table_headers() -> None:
    """Parents respect section bounds & 1024 budget; children stay <=256 with headers."""
    parsed = _build_large_parsed_document()
    config = ChunkingConfig(
        parent_min_tokens=512,
        parent_target_tokens=768,
        parent_max_tokens=1024,
        child_target_tokens=192,
        child_max_tokens=256,
        child_overlap_tokens=32,
    )
    chunker = HierarchicalChunker(config=config)
    drafts = chunker.chunk(parsed)

    parents = [d for d in drafts if d.chunk_level == "parent"]
    children = [d for d in drafts if d.chunk_level == "child"]

    assert len(parents) >= 3
    assert len(children) > len(parents)

    for parent in parents:
        assert parent.parent_index is None
        assert 1 <= parent.token_count <= config.parent_max_tokens
        assert len(parent.section_path) == 1
        assert parent.bboxes

    for child in children:
        assert child.parent_index is not None
        assert 0 <= child.parent_index < len(parents)
        assert 1 <= child.token_count <= config.child_max_tokens
        assert child.section_path == parents[child.parent_index].section_path
        assert child.bboxes

    # Verify bounded overlap between consecutive prose children under Section 1's first parent.
    sec1_children = [
        c
        for c in children
        if c.parent_index == 0 and c.section_path == ("1. Retrieval Architecture",)
    ]
    assert len(sec1_children) >= 2
    assert "Falcon sentence" in sec1_children[0].text_content
    shared_words = set(sec1_children[0].text_content.split()[-15:]).intersection(
        sec1_children[1].text_content.split()[:20]
    )
    assert len(shared_words) >= 3

    # Verify split Markdown table children repeat the Markdown table header row.
    table_children = [
        c
        for c in children
        if c.section_path == ("3. Security Matrix",) and "| CTRL-" in c.text_content
    ]
    assert len(table_children) >= 2
    for tbl_child in table_children:
        assert tbl_child.text_content.startswith(
            "| ControlID | Subsystem | EnforcementRule |\n|---|---|---|"
        )


async def test_context_enricher_and_intra_tenant_chunk_diff() -> None:
    """Editing one section marks only modified chunks; cross-tenant inputs fail closed."""
    tenant_a = uuid4()
    tenant_b = uuid4()
    doc_id = uuid4()
    chunker = HierarchicalChunker()

    noop = NoOpContextEnricher()
    custom = _HeadingPrefixEnricher()
    assert isinstance(noop, ContextEnricher)
    assert isinstance(custom, ContextEnricher)

    v1_doc = _build_large_parsed_document()
    v1_sha = compute_document_text_sha256(v1_doc)
    v1_drafts = chunker.chunk(v1_doc)
    v1_prefixes = await noop.enrich_chunks(
        document_title="Arch Spec",
        parsed_document=v1_doc,
        chunks=v1_drafts,
    )
    v1_records = finalize_chunk_records(
        tenant_id=tenant_a,
        document_id=doc_id,
        version_num=1,
        drafts=v1_drafts,
        contextual_prefixes=v1_prefixes,
    )

    # Custom enricher updates contextual_prefix & chunk_fingerprint while keeping content_sha256.
    enriched_prefixes = await custom.enrich_chunks(
        document_title="Arch Spec",
        parsed_document=v1_doc,
        chunks=v1_drafts,
    )
    enriched_records = finalize_chunk_records(
        tenant_id=tenant_a,
        document_id=doc_id,
        version_num=1,
        drafts=v1_drafts,
        contextual_prefixes=enriched_prefixes,
    )
    assert enriched_records[0].contextual_prefix is not None
    assert enriched_records[0].content_sha256 == v1_records[0].content_sha256
    assert enriched_records[0].chunk_fingerprint != v1_records[0].chunk_fingerprint

    prev_refs = [
        ExistingChunkRef(
            tenant_id=rec.tenant_id,
            chunk_id=rec.id,
            chunk_level=rec.chunk_level,
            content_sha256=rec.content_sha256,
            chunk_fingerprint=rec.chunk_fingerprint,
        )
        for rec in v1_records
    ]

    # Tier 1: Identical document short-circuits with 0 chunks to embed.
    identical_diff = compute_chunk_diff(
        tenant_id=tenant_a,
        previous_document_sha256=v1_sha,
        new_document_sha256=v1_sha,
        previous_chunks=prev_refs,
        candidate_chunks=v1_records,
    )
    assert identical_diff.document_unchanged is True
    assert identical_diff.to_embed == ()
    assert len(identical_diff.unchanged) == len(v1_records)

    # Tier 2: Edit only Section 2 paragraph; Sections 1 & 3 must remain unchanged.
    v2_doc = _build_large_parsed_document(
        sec2_text="Section two was updated to add stricter idle session timeouts."
    )
    v2_sha = compute_document_text_sha256(v2_doc)
    v2_drafts = chunker.chunk(v2_doc)
    v2_prefixes = await noop.enrich_chunks(
        document_title="Arch Spec",
        parsed_document=v2_doc,
        chunks=v2_drafts,
    )
    v2_records = finalize_chunk_records(
        tenant_id=tenant_a,
        document_id=doc_id,
        version_num=2,
        drafts=v2_drafts,
        contextual_prefixes=v2_prefixes,
    )

    delta = compute_chunk_diff(
        tenant_id=tenant_a,
        previous_document_sha256=v1_sha,
        new_document_sha256=v2_sha,
        previous_chunks=prev_refs,
        candidate_chunks=v2_records,
    )
    assert delta.document_unchanged is False
    assert len(delta.to_embed) >= 2
    assert len(delta.unchanged) >= 4
    assert all(c.section_path == ("2. Tenant Policy Controls",) for c in delta.to_embed)
    assert all(c.section_path != ("2. Tenant Policy Controls",) for c in delta.unchanged)
    assert len(delta.removed_chunk_ids) >= 2

    # Cross-tenant hash reuse attempt must fail closed.
    forged_ref = ExistingChunkRef(
        tenant_id=tenant_b,
        chunk_id=uuid4(),
        chunk_level="child",
        content_sha256=v1_records[0].content_sha256,
        chunk_fingerprint=v1_records[0].chunk_fingerprint,
    )
    with pytest.raises(CrossTenantDeduplicationError, match="Cross-tenant"):
        compute_chunk_diff(
            tenant_id=tenant_a,
            previous_document_sha256=None,
            new_document_sha256=v2_sha,
            previous_chunks=[forged_ref],
            candidate_chunks=v2_records,
        )


def test_compute_chunk_diff_tracks_duplicate_multiplicity_and_superseded_ids() -> None:
    """Deleting one of two duplicate chunks and bumping version tracks removed + superseded IDs."""
    tenant_a = uuid4()
    doc_id = uuid4()

    # v1 contains one unique intro paragraph plus TWO identical boilerplate paragraphs in Sec 1.
    v1_drafts = (
        ChunkDraft(
            chunk_level="parent",
            chunk_index=0,
            parent_index=None,
            section_path=("1. Policy",),
            text_content="Intro paragraph.\n\nNo exceptions recorded.\n\nNo exceptions recorded.",
            token_count=12,
            page_no=1,
            bboxes=(),
        ),
        ChunkDraft(
            chunk_level="child",
            chunk_index=0,
            parent_index=0,
            section_path=("1. Policy",),
            text_content="Intro paragraph.",
            token_count=3,
            page_no=1,
            bboxes=(),
        ),
        ChunkDraft(
            chunk_level="child",
            chunk_index=1,
            parent_index=0,
            section_path=("1. Policy",),
            text_content="No exceptions recorded.",
            token_count=4,
            page_no=1,
            bboxes=(),
        ),
        ChunkDraft(
            chunk_level="child",
            chunk_index=2,
            parent_index=0,
            section_path=("1. Policy",),
            text_content="No exceptions recorded.",
            token_count=4,
            page_no=1,
            bboxes=(),
        ),
    )
    v1_records = finalize_chunk_records(
        tenant_id=tenant_a,
        document_id=doc_id,
        version_num=1,
        drafts=v1_drafts,
        contextual_prefixes=[None] * len(v1_drafts),
    )
    assert v1_records[2].chunk_fingerprint == v1_records[3].chunk_fingerprint
    assert v1_records[2].id != v1_records[3].id

    prev_refs = [
        ExistingChunkRef(
            tenant_id=rec.tenant_id,
            chunk_id=rec.id,
            chunk_level=rec.chunk_level,
            content_sha256=rec.content_sha256,
            chunk_fingerprint=rec.chunk_fingerprint,
        )
        for rec in v1_records
    ]

    # v2 deletes the second duplicate "No exceptions recorded." child chunk.
    v2_drafts = (
        ChunkDraft(
            chunk_level="parent",
            chunk_index=0,
            parent_index=None,
            section_path=("1. Policy",),
            text_content="Intro paragraph.\n\nNo exceptions recorded.",
            token_count=8,
            page_no=1,
            bboxes=(),
        ),
        ChunkDraft(
            chunk_level="child",
            chunk_index=0,
            parent_index=0,
            section_path=("1. Policy",),
            text_content="Intro paragraph.",
            token_count=3,
            page_no=1,
            bboxes=(),
        ),
        ChunkDraft(
            chunk_level="child",
            chunk_index=1,
            parent_index=0,
            section_path=("1. Policy",),
            text_content="No exceptions recorded.",
            token_count=4,
            page_no=1,
            bboxes=(),
        ),
    )
    v2_records = finalize_chunk_records(
        tenant_id=tenant_a,
        document_id=doc_id,
        version_num=2,
        drafts=v2_drafts,
        contextual_prefixes=[None] * len(v2_drafts),
    )

    diff = compute_chunk_diff(
        tenant_id=tenant_a,
        previous_document_sha256="a" * 64,
        new_document_sha256="b" * 64,
        previous_chunks=prev_refs,
        candidate_chunks=v2_records,
    )

    # Parent changed; second duplicate child was deleted; intro + first duplicate are unchanged
    # in content/fingerprint, with their v1 chunk IDs recorded in superseded_chunk_ids.
    assert [c.id for c in diff.to_embed] == [v2_records[0].id]
    assert [c.id for c in diff.unchanged] == [v2_records[1].id, v2_records[2].id]
    assert diff.removed_chunk_ids == (v1_records[0].id, v1_records[3].id)
    assert diff.superseded_chunk_ids == (v1_records[1].id, v1_records[2].id)
    assert set(diff.retired_chunk_ids) == {rec.id for rec in v1_records}

    # Non-UUID string tenant_id must fail closed instead of bypassing `== NIL_UUID`.
    bad_tenant: object = "00000000-0000-0000-0000-000000000000"
    with pytest.raises(CrossTenantDeduplicationError, match="UUID instance"):
        compute_chunk_diff(
            tenant_id=bad_tenant,  # type: ignore[arg-type]
            previous_document_sha256=None,
            new_document_sha256="b" * 64,
            previous_chunks=[],
            candidate_chunks=[],
        )
