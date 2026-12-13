"""PgBouncer-safe tenant ingestion pipeline coordinating parse, chunk, diff, and RLS storage."""

from __future__ import annotations

import asyncio
import hashlib
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.db.models import Document, DocumentChunk, DocumentVersion
from backend.app.db.session import tenant_scoped_session
from backend.app.security.context import NIL_UUID
from worker.app.chunking.chunker import (
    HierarchicalChunker,
    compute_document_text_sha256,
    finalize_chunk_records,
)
from worker.app.chunking.context_enricher import ContextEnricher, NoOpContextEnricher
from worker.app.chunking.types import ChunkRecord
from worker.app.config import get_worker_settings
from worker.app.dedup.differ import ChunkDiffResult, ExistingChunkRef, compute_chunk_diff
from worker.app.dedup.hashing import (
    ChunkLevel,
    compute_bytes_sha256,
    compute_deterministic_version_id,
)
from worker.app.parsers.base import DocumentParseError, DocumentParser
from worker.app.parsers.docling_parser import DoclingParser
from worker.app.parsers.types import NormalizedBBox, ParsedDocument, ParseOptions


@dataclass(frozen=True, slots=True)
class IngestionRequest:
    """Tenant-bound document ingestion request payload."""

    tenant_id: UUID
    document_id: UUID
    title: str
    source_uri: str
    filename: str
    content: bytes
    created_by: str
    mime_type: str | None = None


@dataclass(frozen=True, slots=True)
class IngestionResult:
    """Outcome of parsing, Parent-Child chunking, and intra-tenant SHA-256 diffing."""

    tenant_id: UUID
    document_id: UUID
    version_id: UUID
    version_num: int
    document_sha256: str
    document_unchanged: bool
    parsed_document: ParsedDocument | None
    diff: ChunkDiffResult


_MAX_TITLE_LEN = 512
_MAX_FILENAME_LEN = 512
_MAX_SOURCE_URI_LEN = 2048
_MAX_CREATED_BY_LEN = 255
_MAX_MIME_TYPE_LEN = 128


def _derive_version_id(*, tenant_id: UUID, document_id: UUID, version_num: int) -> UUID:
    return compute_deterministic_version_id(
        tenant_id=tenant_id,
        document_id=document_id,
        version_num=version_num,
    )


def _advisory_lock_keys(*, tenant_id: UUID, document_id: UUID) -> tuple[int, int]:
    """Derive deterministic (int4, int4) transaction-scoped advisory lock keys."""
    digest = hashlib.sha256(tenant_id.bytes + document_id.bytes).digest()
    key_hi = int.from_bytes(digest[:4], byteorder="big", signed=True)
    key_lo = int.from_bytes(digest[4:8], byteorder="big", signed=True)
    return key_hi, key_lo


def _validate_bounded_str(value: object, *, field_name: str, max_len: int) -> None:
    if not isinstance(value, str):
        msg = f"{field_name} must be a str, got {type(value).__name__}."
        raise TypeError(msg)
    if "\x00" in value:
        msg = f"{field_name} must not contain null bytes."
        raise ValueError(msg)
    if not value.strip():
        msg = f"{field_name} must be non-empty."
        raise ValueError(msg)
    if len(value) > max_len:
        msg = f"{field_name} length ({len(value)}) exceeds maximum ({max_len})."
        raise ValueError(msg)


def _validate_ingestion_request(
    request: IngestionRequest,
    *,
    max_file_size_bytes: int,
) -> None:
    """Enforce zero-trust boundary types, non-nil UUIDs, and byte limits before DB checkout."""
    if not isinstance(request.tenant_id, UUID):
        msg = f"tenant_id must be a UUID instance, got {type(request.tenant_id).__name__}."
        raise TypeError(msg)
    if request.tenant_id == NIL_UUID:
        raise ValueError("Nil tenant_id is forbidden for document ingestion.")

    if not isinstance(request.document_id, UUID):
        msg = f"document_id must be a UUID instance, got {type(request.document_id).__name__}."
        raise TypeError(msg)
    if request.document_id == NIL_UUID:
        raise ValueError("Nil document_id is forbidden for document ingestion.")

    if not isinstance(request.content, bytes):
        msg = f"content must be bytes, got {type(request.content).__name__}."
        raise TypeError(msg)
    if not request.content:
        raise DocumentParseError("Cannot parse empty document payload.")
    if len(request.content) > max_file_size_bytes:
        msg = (
            f"Document size ({len(request.content)} bytes) exceeds max_file_size_bytes "
            f"({max_file_size_bytes} bytes)."
        )
        raise DocumentParseError(msg)

    _validate_bounded_str(request.title, field_name="title", max_len=_MAX_TITLE_LEN)
    _validate_bounded_str(request.filename, field_name="filename", max_len=_MAX_FILENAME_LEN)
    _validate_bounded_str(
        request.source_uri,
        field_name="source_uri",
        max_len=_MAX_SOURCE_URI_LEN,
    )
    _validate_bounded_str(
        request.created_by,
        field_name="created_by",
        max_len=_MAX_CREATED_BY_LEN,
    )
    if request.mime_type is not None:
        _validate_bounded_str(
            request.mime_type,
            field_name="mime_type",
            max_len=_MAX_MIME_TYPE_LEN,
        )


def _row_to_chunk_record(row: DocumentChunk, *, version_num: int) -> ChunkRecord:
    parsed_boxes: list[NormalizedBBox] = []
    for entry in row.bboxes:
        coords = entry["bbox"]
        parsed_boxes.append(
            NormalizedBBox(
                page_no=int(entry["page_no"]),
                l=float(coords[0]),
                t=float(coords[1]),
                r=float(coords[2]),
                b=float(coords[3]),
            )
        )
    level: ChunkLevel = "parent" if row.chunk_level == "parent" else "child"
    return ChunkRecord(
        tenant_id=row.tenant_id,
        id=row.id,
        document_id=row.document_id,
        version_num=version_num,
        parent_chunk_id=row.parent_chunk_id,
        chunk_level=level,
        chunk_index=row.chunk_index,
        section_path=tuple(row.section_path),
        text_content=row.text_content,
        contextual_prefix=row.contextual_prefix,
        token_count=row.token_count,
        content_sha256=row.content_sha256,
        chunk_fingerprint=row.chunk_fingerprint,
        page_no=row.page_no,
        bboxes=tuple(parsed_boxes),
    )


def _row_to_existing_ref(row: DocumentChunk) -> ExistingChunkRef:
    level: ChunkLevel = "parent" if row.chunk_level == "parent" else "child"
    return ExistingChunkRef(
        tenant_id=row.tenant_id,
        chunk_id=row.id,
        chunk_level=level,
        content_sha256=row.content_sha256,
        chunk_fingerprint=row.chunk_fingerprint,
    )


async def _load_latest_version_state(
    session: AsyncSession,
    *,
    tenant_id: UUID,
    document_id: UUID,
    lock_document: bool,
) -> tuple[Document | None, DocumentVersion | None, list[DocumentChunk]]:
    doc_stmt = select(Document).where(
        Document.tenant_id == tenant_id,
        Document.id == document_id,
    )
    if lock_document:
        doc_stmt = doc_stmt.with_for_update()
    doc_row = await session.scalar(doc_stmt)

    ver_stmt = (
        select(DocumentVersion)
        .where(
            DocumentVersion.tenant_id == tenant_id,
            DocumentVersion.document_id == document_id,
        )
        .order_by(DocumentVersion.version_num.desc())
        .limit(1)
    )
    latest_version = await session.scalar(ver_stmt)
    if latest_version is None:
        return doc_row, None, []

    chunks_stmt = (
        select(DocumentChunk)
        .where(
            DocumentChunk.tenant_id == tenant_id,
            DocumentChunk.version_id == latest_version.id,
        )
        .order_by(DocumentChunk.chunk_level.desc(), DocumentChunk.chunk_index.asc())
    )
    chunk_rows = list((await session.scalars(chunks_stmt)).all())
    return doc_row, latest_version, chunk_rows


class TenantIngestionPipeline:
    """Executes out-of-transaction parsing/chunking and RLS-enforced intra-tenant persistence."""

    def __init__(
        self,
        *,
        parser: DocumentParser | None = None,
        chunker: HierarchicalChunker | None = None,
        context_enricher: ContextEnricher | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> None:
        settings = get_worker_settings()
        self._parser = parser or DoclingParser(settings.to_parse_options())
        self._chunker = chunker or HierarchicalChunker(settings.to_chunking_config())
        self._context_enricher = context_enricher or NoOpContextEnricher()
        self._session_factory = session_factory
        parser_opts = getattr(self._parser, "options", None)
        self._max_file_size_bytes = (
            parser_opts.max_file_size_bytes
            if isinstance(parser_opts, ParseOptions)
            else settings.max_file_size_bytes
        )

    async def ingest(self, request: IngestionRequest) -> IngestionResult:
        """Parse, chunk, diff, and persist a document version strictly within request.tenant_id."""
        _validate_ingestion_request(request, max_file_size_bytes=self._max_file_size_bytes)

        raw_bytes_sha256 = compute_bytes_sha256(request.content)

        # Phase 1: Fast pre-parse byte-SHA short-circuit in a brief RLS transaction.
        async with tenant_scoped_session(
            tenant_id=request.tenant_id,
            session_factory=self._session_factory,
        ) as read_session:
            _, pre_version, pre_chunks = await _load_latest_version_state(
                read_session,
                tenant_id=request.tenant_id,
                document_id=request.document_id,
                lock_document=False,
            )
            if (
                pre_version is not None
                and pre_version.parse_metadata_json.get("raw_bytes_sha256") == raw_bytes_sha256
            ):
                existing_records = tuple(
                    _row_to_chunk_record(row, version_num=pre_version.version_num)
                    for row in pre_chunks
                )
                existing_refs = tuple(_row_to_existing_ref(row) for row in pre_chunks)
                unchanged_diff = compute_chunk_diff(
                    tenant_id=request.tenant_id,
                    previous_document_sha256=pre_version.content_sha256,
                    new_document_sha256=pre_version.content_sha256,
                    previous_chunks=existing_refs,
                    candidate_chunks=existing_records,
                )
                return IngestionResult(
                    tenant_id=request.tenant_id,
                    document_id=request.document_id,
                    version_id=pre_version.id,
                    version_num=pre_version.version_num,
                    document_sha256=pre_version.content_sha256,
                    document_unchanged=True,
                    parsed_document=None,
                    diff=unchanged_diff,
                )

        # Phase 2: CPU-bound layout parsing, Parent-Child chunking, and ContextEnricher hook
        # run strictly OUTSIDE any database transaction to protect PgBouncer 15s idle timeouts.
        parsed = await asyncio.to_thread(
            self._parser.parse_bytes,
            request.content,
            filename=request.filename,
            mime_type=request.mime_type,
        )
        canonical_doc_sha256 = compute_document_text_sha256(parsed)
        drafts = self._chunker.chunk(parsed)
        # Phase 2B boundary: insert Presidio PII redaction before external ContextEnricher
        prefixes = await self._context_enricher.enrich_chunks(
            document_title=request.title,
            parsed_document=parsed,
            chunks=drafts,
        )

        # Phase 3: Intra-tenant Tier-1/Tier-2 diff and persistence under PgBouncer FORCE RLS.
        async with tenant_scoped_session(
            tenant_id=request.tenant_id,
            session_factory=self._session_factory,
        ) as write_session:
            lock_hi, lock_lo = _advisory_lock_keys(
                tenant_id=request.tenant_id,
                document_id=request.document_id,
            )
            await write_session.execute(
                text("SELECT pg_advisory_xact_lock(:k1, :k2)"),
                {"k1": lock_hi, "k2": lock_lo},
            )
            doc_row, latest_version, latest_chunks = await _load_latest_version_state(
                write_session,
                tenant_id=request.tenant_id,
                document_id=request.document_id,
                lock_document=True,
            )

            prev_refs = tuple(_row_to_existing_ref(row) for row in latest_chunks)
            prev_doc_sha = latest_version.content_sha256 if latest_version is not None else None

            if latest_version is not None and prev_doc_sha == canonical_doc_sha256:
                existing_records = tuple(
                    _row_to_chunk_record(row, version_num=latest_version.version_num)
                    for row in latest_chunks
                )
                unchanged_diff = compute_chunk_diff(
                    tenant_id=request.tenant_id,
                    previous_document_sha256=prev_doc_sha,
                    new_document_sha256=canonical_doc_sha256,
                    previous_chunks=prev_refs,
                    candidate_chunks=existing_records,
                )
                return IngestionResult(
                    tenant_id=request.tenant_id,
                    document_id=request.document_id,
                    version_id=latest_version.id,
                    version_num=latest_version.version_num,
                    document_sha256=canonical_doc_sha256,
                    document_unchanged=True,
                    parsed_document=parsed,
                    diff=unchanged_diff,
                )

            next_version_num = latest_version.version_num + 1 if latest_version is not None else 1
            candidate_chunks = finalize_chunk_records(
                tenant_id=request.tenant_id,
                document_id=request.document_id,
                version_num=next_version_num,
                drafts=drafts,
                contextual_prefixes=prefixes,
            )
            diff = compute_chunk_diff(
                tenant_id=request.tenant_id,
                previous_document_sha256=prev_doc_sha,
                new_document_sha256=canonical_doc_sha256,
                previous_chunks=prev_refs,
                candidate_chunks=candidate_chunks,
            )

            if doc_row is None:
                doc_row = Document(
                    tenant_id=request.tenant_id,
                    id=request.document_id,
                    title=request.title,
                    source_uri=request.source_uri,
                    content_sha256=canonical_doc_sha256,
                    mime_type=parsed.mime_type,
                    status="ready",
                    created_by=request.created_by,
                )
                write_session.add(doc_row)
            else:
                doc_row.title = request.title
                doc_row.source_uri = request.source_uri
                doc_row.content_sha256 = canonical_doc_sha256
                doc_row.mime_type = parsed.mime_type
                doc_row.status = "ready"

            version_id = _derive_version_id(
                tenant_id=request.tenant_id,
                document_id=request.document_id,
                version_num=next_version_num,
            )
            version_row = DocumentVersion(
                tenant_id=request.tenant_id,
                id=version_id,
                document_id=request.document_id,
                version_num=next_version_num,
                content_sha256=canonical_doc_sha256,
                parser_name=parsed.parser_name,
                parser_version=parsed.parser_version,
                status="ready",
                page_count=parsed.page_count,
                parse_metadata_json={
                    "raw_bytes_sha256": raw_bytes_sha256,
                    "total_chunks": len(candidate_chunks),
                    "chunks_to_embed": len(diff.to_embed),
                    "unchanged_chunks": len(diff.unchanged),
                },
            )
            write_session.add(version_row)
            await write_session.flush()

            parent_rows = [
                DocumentChunk(
                    tenant_id=rec.tenant_id,
                    id=rec.id,
                    document_id=rec.document_id,
                    version_id=version_id,
                    parent_chunk_id=None,
                    chunk_level="parent",
                    chunk_index=rec.chunk_index,
                    section_path=list(rec.section_path),
                    text_content=rec.text_content,
                    contextual_prefix=rec.contextual_prefix,
                    token_count=rec.token_count,
                    content_sha256=rec.content_sha256,
                    chunk_fingerprint=rec.chunk_fingerprint,
                    page_no=rec.page_no,
                    bboxes=[box.to_json_dict() for box in rec.bboxes],
                )
                for rec in candidate_chunks
                if rec.chunk_level == "parent"
            ]
            write_session.add_all(parent_rows)
            await write_session.flush()

            child_rows = [
                DocumentChunk(
                    tenant_id=rec.tenant_id,
                    id=rec.id,
                    document_id=rec.document_id,
                    version_id=version_id,
                    parent_chunk_id=rec.parent_chunk_id,
                    chunk_level="child",
                    chunk_index=rec.chunk_index,
                    section_path=list(rec.section_path),
                    text_content=rec.text_content,
                    contextual_prefix=rec.contextual_prefix,
                    token_count=rec.token_count,
                    content_sha256=rec.content_sha256,
                    chunk_fingerprint=rec.chunk_fingerprint,
                    page_no=rec.page_no,
                    bboxes=[box.to_json_dict() for box in rec.bboxes],
                )
                for rec in candidate_chunks
                if rec.chunk_level == "child"
            ]
            write_session.add_all(child_rows)
            await write_session.flush()

            return IngestionResult(
                tenant_id=request.tenant_id,
                document_id=request.document_id,
                version_id=version_id,
                version_num=next_version_num,
                document_sha256=canonical_doc_sha256,
                document_unchanged=False,
                parsed_document=parsed,
                diff=diff,
            )
