"""PgBouncer-safe tenant ingestion pipeline with Presidio PII scrubbing and atomic version swap."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from uuid import UUID

from sqlalchemy import select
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
from worker.app.chunking.types import ChunkDraft, ChunkRecord
from worker.app.config import get_worker_settings
from worker.app.dedup.differ import ChunkDiffResult, ExistingChunkRef, compute_chunk_diff
from worker.app.dedup.hashing import (
    ChunkLevel,
    compute_bytes_sha256,
    compute_deterministic_version_id,
)
from worker.app.ingestion.lifecycle import (
    VersionPublishError,
    acquire_document_lock,
    assert_not_tombstoned,
    publish_active_version,
)
from worker.app.parsers.base import DocumentParseError, DocumentParser
from worker.app.parsers.docling_parser import DoclingParser
from worker.app.parsers.types import NormalizedBBox, ParsedDocument, ParseOptions
from worker.app.pii.config import get_pii_vault_settings
from worker.app.pii.scrubber import PendingVaultEntry, PiiScrubber, PresidioPiiScrubber
from worker.app.pii.vault import persist_vault_entries

BeforePublishHook = Callable[[AsyncSession], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class IngestionMetadata:
    """Document metadata projection without raw document bytes (used across workflow steps)."""

    tenant_id: UUID
    document_id: UUID
    title: str
    source_uri: str
    filename: str
    created_by: str
    mime_type: str | None = None
    connector_id: str | None = None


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
    connector_id: str | None = None

    def to_metadata(self) -> IngestionMetadata:
        """Project validated metadata fields without raw payload bytes."""
        return IngestionMetadata(
            tenant_id=self.tenant_id,
            document_id=self.document_id,
            title=self.title,
            source_uri=self.source_uri,
            filename=self.filename,
            created_by=self.created_by,
            mime_type=self.mime_type,
            connector_id=self.connector_id,
        )


@dataclass(frozen=True, slots=True)
class ScrubbedChunkSet:
    """PII-scrubbed document, chunk drafts, contextual prefixes, and encrypted vault entries."""

    scrubbed_title: str
    scrubbed_document: ParsedDocument
    canonical_doc_sha256: str
    drafts: tuple[ChunkDraft, ...]
    contextual_prefixes: tuple[str | None, ...]
    vault_entries: tuple[PendingVaultEntry, ...]
    redaction_counts: dict[str, int]
    pii_policy_version: str


@dataclass(frozen=True, slots=True)
class IngestionResult:
    """Outcome of parsing, PII scrubbing, Parent-Child chunking, diffing, and atomic publish."""

    tenant_id: UUID
    document_id: UUID
    version_id: UUID
    version_num: int
    document_sha256: str
    document_unchanged: bool
    parsed_document: ParsedDocument | None
    diff: ChunkDiffResult
    pii_redaction_count: int = 0
    pii_redactions_by_type: dict[str, int] = field(default_factory=dict)


_MAX_TITLE_LEN = 512
_MAX_FILENAME_LEN = 512
_MAX_SOURCE_URI_LEN = 2048
_MAX_CREATED_BY_LEN = 255
_MAX_MIME_TYPE_LEN = 128
_MAX_CONNECTOR_ID_LEN = 128


def _derive_version_id(*, tenant_id: UUID, document_id: UUID, version_num: int) -> UUID:
    return compute_deterministic_version_id(
        tenant_id=tenant_id,
        document_id=document_id,
        version_num=version_num,
    )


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


def validate_ingestion_metadata(meta: IngestionMetadata) -> None:
    """Validate non-nil UUIDs and string bounds on document ingestion metadata."""
    if not isinstance(meta.tenant_id, UUID):
        msg = f"tenant_id must be a UUID instance, got {type(meta.tenant_id).__name__}."
        raise TypeError(msg)
    if meta.tenant_id == NIL_UUID:
        raise ValueError("Nil tenant_id is forbidden for document ingestion.")

    if not isinstance(meta.document_id, UUID):
        msg = f"document_id must be a UUID instance, got {type(meta.document_id).__name__}."
        raise TypeError(msg)
    if meta.document_id == NIL_UUID:
        raise ValueError("Nil document_id is forbidden for document ingestion.")

    _validate_bounded_str(meta.title, field_name="title", max_len=_MAX_TITLE_LEN)
    _validate_bounded_str(meta.filename, field_name="filename", max_len=_MAX_FILENAME_LEN)
    _validate_bounded_str(
        meta.source_uri,
        field_name="source_uri",
        max_len=_MAX_SOURCE_URI_LEN,
    )
    _validate_bounded_str(
        meta.created_by,
        field_name="created_by",
        max_len=_MAX_CREATED_BY_LEN,
    )
    if meta.mime_type is not None:
        _validate_bounded_str(
            meta.mime_type,
            field_name="mime_type",
            max_len=_MAX_MIME_TYPE_LEN,
        )
    if meta.connector_id is not None:
        _validate_bounded_str(
            meta.connector_id,
            field_name="connector_id",
            max_len=_MAX_CONNECTOR_ID_LEN,
        )


def validate_ingestion_request(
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

    validate_ingestion_metadata(request.to_metadata())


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
    """Executes out-of-transaction parsing/PII-scrubbing/chunking and atomic RLS persistence."""

    def __init__(
        self,
        *,
        parser: DocumentParser | None = None,
        chunker: HierarchicalChunker | None = None,
        context_enricher: ContextEnricher | None = None,
        pii_scrubber: PiiScrubber | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        before_publish_hook: BeforePublishHook | None = None,
    ) -> None:
        settings = get_worker_settings()
        pii_settings = get_pii_vault_settings()
        self._parser = parser or DoclingParser(settings.to_parse_options())
        self._chunker = chunker or HierarchicalChunker(settings.to_chunking_config())
        self._context_enricher = context_enricher or NoOpContextEnricher()
        self._pii_scrubber = pii_scrubber or PresidioPiiScrubber(
            pii_settings,
            score_threshold=settings.pii_score_threshold,
        )
        self._session_factory = session_factory
        self._before_publish_hook = before_publish_hook
        parser_opts = getattr(self._parser, "options", None)
        self._max_file_size_bytes = (
            parser_opts.max_file_size_bytes
            if isinstance(parser_opts, ParseOptions)
            else settings.max_file_size_bytes
        )

    @property
    def max_file_size_bytes(self) -> int:
        """Maximum accepted raw document byte size."""
        return self._max_file_size_bytes

    async def precheck(
        self,
        meta: IngestionMetadata,
        *,
        raw_bytes_sha256: str,
    ) -> IngestionResult | None:
        """Reject tombstoned documents and short-circuit byte-identical + policy-identical runs."""
        validate_ingestion_metadata(meta)
        async with tenant_scoped_session(
            tenant_id=meta.tenant_id,
            session_factory=self._session_factory,
        ) as read_session:
            await assert_not_tombstoned(
                read_session,
                tenant_id=meta.tenant_id,
                document_id=meta.document_id,
            )
            doc_row, pre_version, pre_chunks = await _load_latest_version_state(
                read_session,
                tenant_id=meta.tenant_id,
                document_id=meta.document_id,
                lock_document=False,
            )
            if (
                doc_row is not None
                and pre_version is not None
                and doc_row.active_version_id == pre_version.id
                and pre_version.parse_metadata_json.get("raw_bytes_sha256") == raw_bytes_sha256
                and pre_version.parse_metadata_json.get("pii_policy_version")
                == self._pii_scrubber.policy_version
            ):
                existing_records = tuple(
                    _row_to_chunk_record(row, version_num=pre_version.version_num)
                    for row in pre_chunks
                )
                existing_refs = tuple(_row_to_existing_ref(row) for row in pre_chunks)
                unchanged_diff = compute_chunk_diff(
                    tenant_id=meta.tenant_id,
                    previous_document_sha256=pre_version.content_sha256,
                    new_document_sha256=pre_version.content_sha256,
                    previous_chunks=existing_refs,
                    candidate_chunks=existing_records,
                )
                raw_counts = pre_version.parse_metadata_json.get("pii_redactions_by_type", {})
                by_type = (
                    {str(k): int(v) for k, v in raw_counts.items()}
                    if isinstance(raw_counts, dict)
                    else {}
                )
                return IngestionResult(
                    tenant_id=meta.tenant_id,
                    document_id=meta.document_id,
                    version_id=pre_version.id,
                    version_num=pre_version.version_num,
                    document_sha256=pre_version.content_sha256,
                    document_unchanged=True,
                    parsed_document=None,
                    diff=unchanged_diff,
                    pii_redaction_count=int(
                        pre_version.parse_metadata_json.get("pii_redaction_count", 0)
                    ),
                    pii_redactions_by_type=by_type,
                )
        return None

    async def parse(
        self,
        *,
        content: bytes,
        filename: str,
        mime_type: str | None = None,
    ) -> ParsedDocument:
        """Run CPU-bound layout parsing strictly outside any PgBouncer database transaction."""
        return await asyncio.to_thread(
            self._parser.parse_bytes,
            content,
            filename=filename,
            mime_type=mime_type,
        )

    async def scrub_and_chunk(
        self,
        meta: IngestionMetadata,
        parsed: ParsedDocument,
    ) -> ScrubbedChunkSet:
        """Scrub PII before chunking and ContextEnricher so raw PII never leaves memory."""
        validate_ingestion_metadata(meta)
        scrub_outcome = await asyncio.to_thread(
            self._pii_scrubber.scrub_document,
            tenant_id=meta.tenant_id,
            document_id=meta.document_id,
            title=meta.title,
            parsed=parsed,
        )
        canonical_doc_sha256 = compute_document_text_sha256(scrub_outcome.document)
        drafts = self._chunker.chunk(scrub_outcome.document)
        prefixes = await self._context_enricher.enrich_chunks(
            document_title=scrub_outcome.title,
            parsed_document=scrub_outcome.document,
            chunks=drafts,
        )
        return ScrubbedChunkSet(
            scrubbed_title=scrub_outcome.title,
            scrubbed_document=scrub_outcome.document,
            canonical_doc_sha256=canonical_doc_sha256,
            drafts=drafts,
            contextual_prefixes=tuple(prefixes),
            vault_entries=scrub_outcome.vault_entries,
            redaction_counts=scrub_outcome.redaction_counts,
            pii_policy_version=scrub_outcome.policy_version,
        )

    async def persist_and_publish(
        self,
        meta: IngestionMetadata,
        *,
        raw_bytes_sha256: str,
        scrubbed: ScrubbedChunkSet,
    ) -> IngestionResult:
        """Persist version, chunks, and vault entries, validate counts, and swap active_version."""
        validate_ingestion_metadata(meta)
        async with tenant_scoped_session(
            tenant_id=meta.tenant_id,
            session_factory=self._session_factory,
        ) as write_session:
            await acquire_document_lock(
                write_session,
                tenant_id=meta.tenant_id,
                document_id=meta.document_id,
            )
            await assert_not_tombstoned(
                write_session,
                tenant_id=meta.tenant_id,
                document_id=meta.document_id,
            )
            doc_row, latest_version, latest_chunks = await _load_latest_version_state(
                write_session,
                tenant_id=meta.tenant_id,
                document_id=meta.document_id,
                lock_document=True,
            )

            prev_refs = tuple(_row_to_existing_ref(row) for row in latest_chunks)
            prev_doc_sha = latest_version.content_sha256 if latest_version is not None else None

            if latest_version is not None and prev_doc_sha == scrubbed.canonical_doc_sha256:
                await persist_vault_entries(
                    write_session,
                    tenant_id=meta.tenant_id,
                    document_id=meta.document_id,
                    version_num=latest_version.version_num,
                    entries=scrubbed.vault_entries,
                )
                if doc_row is not None and doc_row.title != scrubbed.scrubbed_title:
                    doc_row.title = scrubbed.scrubbed_title
                    await write_session.flush()
                if doc_row is not None and doc_row.active_version_id != latest_version.id:
                    expected_p = sum(1 for r in latest_chunks if r.chunk_level == "parent")
                    expected_c = sum(1 for r in latest_chunks if r.chunk_level == "child")
                    await publish_active_version(
                        write_session,
                        tenant_id=meta.tenant_id,
                        document_id=meta.document_id,
                        version_id=latest_version.id,
                        version_num=latest_version.version_num,
                        expected_parents=expected_p,
                        expected_children=expected_c,
                    )
                existing_records = tuple(
                    _row_to_chunk_record(row, version_num=latest_version.version_num)
                    for row in latest_chunks
                )
                unchanged_diff = compute_chunk_diff(
                    tenant_id=meta.tenant_id,
                    previous_document_sha256=prev_doc_sha,
                    new_document_sha256=scrubbed.canonical_doc_sha256,
                    previous_chunks=prev_refs,
                    candidate_chunks=existing_records,
                )
                return IngestionResult(
                    tenant_id=meta.tenant_id,
                    document_id=meta.document_id,
                    version_id=latest_version.id,
                    version_num=latest_version.version_num,
                    document_sha256=scrubbed.canonical_doc_sha256,
                    document_unchanged=True,
                    parsed_document=scrubbed.scrubbed_document,
                    diff=unchanged_diff,
                    pii_redaction_count=sum(scrubbed.redaction_counts.values()),
                    pii_redactions_by_type=dict(scrubbed.redaction_counts),
                )

            next_version_num = latest_version.version_num + 1 if latest_version is not None else 1
            candidate_chunks = finalize_chunk_records(
                tenant_id=meta.tenant_id,
                document_id=meta.document_id,
                version_num=next_version_num,
                drafts=scrubbed.drafts,
                contextual_prefixes=scrubbed.contextual_prefixes,
            )
            diff = compute_chunk_diff(
                tenant_id=meta.tenant_id,
                previous_document_sha256=prev_doc_sha,
                new_document_sha256=scrubbed.canonical_doc_sha256,
                previous_chunks=prev_refs,
                candidate_chunks=candidate_chunks,
            )

            doc_metadata: dict[str, object] = (
                dict(doc_row.metadata_json) if doc_row is not None else {}
            )
            if meta.connector_id is not None:
                doc_metadata["connector_id"] = meta.connector_id

            if doc_row is None:
                doc_row = Document(
                    tenant_id=meta.tenant_id,
                    id=meta.document_id,
                    title=scrubbed.scrubbed_title,
                    source_uri=meta.source_uri,
                    content_sha256=scrubbed.canonical_doc_sha256,
                    mime_type=scrubbed.scrubbed_document.mime_type,
                    status="processing",
                    metadata_json=doc_metadata,
                    created_by=meta.created_by,
                )
                write_session.add(doc_row)
            else:
                doc_row.title = scrubbed.scrubbed_title
                doc_row.source_uri = meta.source_uri
                doc_row.content_sha256 = scrubbed.canonical_doc_sha256
                doc_row.mime_type = scrubbed.scrubbed_document.mime_type
                doc_row.metadata_json = doc_metadata

            total_redactions = sum(scrubbed.redaction_counts.values())
            version_id = _derive_version_id(
                tenant_id=meta.tenant_id,
                document_id=meta.document_id,
                version_num=next_version_num,
            )
            version_row = DocumentVersion(
                tenant_id=meta.tenant_id,
                id=version_id,
                document_id=meta.document_id,
                version_num=next_version_num,
                content_sha256=scrubbed.canonical_doc_sha256,
                parser_name=scrubbed.scrubbed_document.parser_name,
                parser_version=scrubbed.scrubbed_document.parser_version,
                status="ready",
                page_count=scrubbed.scrubbed_document.page_count,
                parse_metadata_json={
                    "chunks_to_embed": len(diff.to_embed),
                    "pii_policy_version": scrubbed.pii_policy_version,
                    "pii_redaction_count": total_redactions,
                    "pii_redactions_by_type": dict(scrubbed.redaction_counts),
                    "raw_bytes_sha256": raw_bytes_sha256,
                    "total_chunks": len(candidate_chunks),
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

            await persist_vault_entries(
                write_session,
                tenant_id=meta.tenant_id,
                document_id=meta.document_id,
                version_num=next_version_num,
                entries=scrubbed.vault_entries,
            )
            await write_session.flush()

            if self._before_publish_hook is not None:
                await self._before_publish_hook(write_session)

            await publish_active_version(
                write_session,
                tenant_id=meta.tenant_id,
                document_id=meta.document_id,
                version_id=version_id,
                version_num=next_version_num,
                expected_parents=len(parent_rows),
                expected_children=len(child_rows),
            )

            return IngestionResult(
                tenant_id=meta.tenant_id,
                document_id=meta.document_id,
                version_id=version_id,
                version_num=next_version_num,
                document_sha256=scrubbed.canonical_doc_sha256,
                document_unchanged=False,
                parsed_document=scrubbed.scrubbed_document,
                diff=diff,
                pii_redaction_count=total_redactions,
                pii_redactions_by_type=dict(scrubbed.redaction_counts),
            )

    async def verify_short_circuit_still_live(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        expected_version_id: UUID,
    ) -> None:
        """Acquire document lock and fail closed if tombstoned or deactivated mid-flight."""
        if not isinstance(tenant_id, UUID) or tenant_id == NIL_UUID:
            raise ValueError("tenant_id must be a non-nil UUID.")
        if not isinstance(document_id, UUID) or document_id == NIL_UUID:
            raise ValueError("document_id must be a non-nil UUID.")
        if not isinstance(expected_version_id, UUID) or expected_version_id == NIL_UUID:
            raise ValueError("expected_version_id must be a non-nil UUID.")

        async with tenant_scoped_session(
            tenant_id=tenant_id,
            session_factory=self._session_factory,
        ) as session:
            await acquire_document_lock(
                session,
                tenant_id=tenant_id,
                document_id=document_id,
            )
            await assert_not_tombstoned(
                session,
                tenant_id=tenant_id,
                document_id=document_id,
            )
            doc_row = await session.scalar(
                select(Document).where(
                    Document.tenant_id == tenant_id,
                    Document.id == document_id,
                )
            )
            if (
                doc_row is None
                or doc_row.status != "ready"
                or doc_row.active_version_id != expected_version_id
            ):
                msg = (
                    f"Short-circuited version {expected_version_id} for document "
                    f"{document_id} is no longer the live ready active_version."
                )
                raise VersionPublishError(msg)

    async def ingest(self, request: IngestionRequest) -> IngestionResult:
        """Parse, scrub PII, chunk, diff, and atomically publish a document version under RLS."""
        validate_ingestion_request(request, max_file_size_bytes=self._max_file_size_bytes)
        meta = request.to_metadata()
        raw_bytes_sha256 = compute_bytes_sha256(request.content)

        short_circuit = await self.precheck(meta, raw_bytes_sha256=raw_bytes_sha256)
        if short_circuit is not None:
            return short_circuit

        raw_parsed = await self.parse(
            content=request.content,
            filename=request.filename,
            mime_type=request.mime_type,
        )
        scrubbed = await self.scrub_and_chunk(meta, raw_parsed)
        del raw_parsed
        return await self.persist_and_publish(
            meta,
            raw_bytes_sha256=raw_bytes_sha256,
            scrubbed=scrubbed,
        )
