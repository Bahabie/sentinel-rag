"""Zero-trust document lifecycle, sharing, deletion, and authorized PDF page rendering endpoints."""

from __future__ import annotations

import hashlib
import logging
import unicodedata
import zipfile
from io import BytesIO
from pathlib import PurePosixPath
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Path,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)
from sqlalchemy import exists, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.api.query_routes import get_openfga_authorizer, get_query_runtime
from backend.app.api.routes import extract_sanitized_doc_status_fields, require_document_read_role
from backend.app.api.schemas import (
    DocumentDeleteResponse,
    DocumentDetailResponse,
    DocumentShareEntry,
    DocumentShareGrantRequest,
    DocumentShareListResponse,
    DocumentShareMutationResponse,
    DocumentUploadResponse,
)
from backend.app.authz.identifiers import AuthzIdentifierError, validate_actor_id, validate_group_id
from backend.app.authz.service import OpenFgaAuthorizer
from backend.app.crypto.hkdf_aead import PII_DETOKENIZE_ROLES
from backend.app.db.models import AuditLog, Document, DocumentTombstone, DocumentVersion
from backend.app.db.session import InactiveTenantError, tenant_scoped_session
from backend.app.documents.artifact_store import DocumentArtifactIntegrityError
from backend.app.documents.contracts import (
    IngestionWorkflowInput,
    StagedArtifactRef,
    encode_upload_request_envelope,
)
from backend.app.documents.pdf_renderer import (
    PdfPageNotFoundError,
    PdfRenderError,
    PdfRenderLimitExceededError,
    PdfRenderSaturatedError,
)
from backend.app.memory.pii_redactor import redact_query_pii
from backend.app.security.context import NIL_UUID, TenantContext, get_tenant_context

logger = logging.getLogger(__name__)

document_router = APIRouter()

DOCUMENT_UPLOAD_ROLES: frozenset[str] = frozenset({"analyst", "editor", "admin"})
_UPLOAD_CHUNK_BYTES = 64 * 1024
_MAX_TITLE_LEN = 512

_EXT_TO_MIME: dict[str, str] = {
    ".pdf": "application/pdf",
    ".md": "text/markdown",
    ".markdown": "text/markdown",
    ".txt": "text/plain",
}
_CANONICAL_MIME_EXT: dict[str, str] = {
    "application/pdf": "pdf",
    "text/markdown": "md",
    "text/plain": "txt",
}
_MIME_ALIASES: dict[str, str] = {
    "application/pdf": "application/pdf",
    "text/markdown": "text/markdown",
    "text/x-markdown": "text/markdown",
    "text/plain": "text/plain",
}


def require_document_upload_role() -> TenantContext:
    """Enforce caller holds analyst, editor, or admin role before accepting uploads."""
    ctx = get_tenant_context()
    if not DOCUMENT_UPLOAD_ROLES.intersection(ctx.roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Caller lacks required role to upload documents.",
        )
    return ctx


def _extract_client_ip(request: Request) -> str | None:
    raw_host = request.client.host if request.client is not None else None
    return raw_host[:64] if isinstance(raw_host, str) and raw_host else None


def _reject_archive_payload(content: bytes) -> None:
    if content.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"\x1f\x8b")):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Archive payloads (ZIP/GZIP) are forbidden.",
        )
    if len(content) >= 262 and content[257:262] == b"ustar":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Archive payloads (TAR) are forbidden.",
        )
    if zipfile.is_zipfile(BytesIO(content)):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Archive payloads (ZIP polyglot) are forbidden.",
        )


def _validate_and_resolve_upload(
    *,
    raw_filename: str | None,
    raw_content_type: str | None,
    content: bytes,
) -> tuple[str, str, str]:
    """Validate uploaded filename, MIME, and payload bytes -> (safe_filename, mime, ext)."""
    cleaned_name = unicodedata.normalize("NFC", (raw_filename or "").strip())
    safe_leaf = PurePosixPath(cleaned_name.replace("\\", "/")).name.strip()
    if not safe_leaf or "\x00" in safe_leaf or len(safe_leaf) > 512:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Upload filename must be a non-empty valid filename.",
        )

    ext = PurePosixPath(safe_leaf).suffix.lower()
    ext_mime = _EXT_TO_MIME.get(ext)
    if ext_mime is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Unsupported file type; only .pdf, .md, and .txt files are allowed.",
        )

    header_mime: str | None = None
    if raw_content_type:
        base_mime = raw_content_type.split(";", maxsplit=1)[0].strip().lower()
        if base_mime and base_mime != "application/octet-stream":
            header_mime = _MIME_ALIASES.get(base_mime)
            if header_mime is None:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="Unsupported MIME type; only PDF, Markdown, and plain text are allowed.",
                )
            if header_mime != ext_mime:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="Uploaded MIME type conflicts with filename extension.",
                )

    canonical_mime = header_mime or ext_mime
    _reject_archive_payload(content)

    if canonical_mime == "application/pdf":
        if b"%PDF-" not in content[:1024]:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Uploaded PDF is missing a valid %PDF- header signature.",
            )
    else:
        if b"\x00" in content:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Text and Markdown uploads must not contain null bytes.",
            )
        try:
            content.decode("utf-8")
        except UnicodeDecodeError:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Text and Markdown uploads must be valid UTF-8.",
            ) from None

    return safe_leaf, canonical_mime, _CANONICAL_MIME_EXT[canonical_mime]


def _sanitize_placeholder_title(raw_title: str | None, *, fallback_filename: str) -> str:
    candidate = (raw_title or "").strip()
    if not candidate:
        stem = PurePosixPath(fallback_filename).stem.replace("_", " ").replace("-", " ").strip()
        candidate = stem or "Untitled Document"
    normalized = unicodedata.normalize("NFC", candidate)
    cleaned = "".join(" " if ord(ch) < 32 or ord(ch) == 127 else ch for ch in normalized)
    collapsed = " ".join(cleaned.split())
    scrubbed = redact_query_pii(collapsed).strip()
    if not scrubbed:
        return "Untitled Document"
    return scrubbed[:_MAX_TITLE_LEN]


async def _read_upload_bounded(upload: UploadFile, *, max_bytes: int) -> bytes:
    buf = bytearray()
    while True:
        chunk = await upload.read(_UPLOAD_CHUNK_BYTES)
        if not chunk:
            break
        if len(buf) + len(chunk) > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Uploaded file exceeds maximum allowed size ({max_bytes} bytes).",
            )
        buf.extend(chunk)
    if not buf:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Uploaded file must not be empty.",
        )
    return bytes(buf)


async def _mark_upload_failed_best_effort(
    *,
    tenant_id: UUID,
    document_id: UUID,
    failure_code: str,
) -> None:
    try:
        async with tenant_scoped_session(tenant_id=tenant_id) as session:
            doc_row = await session.scalar(
                select(Document)
                .where(
                    Document.tenant_id == tenant_id,
                    Document.id == document_id,
                )
                .with_for_update()
            )
            if doc_row is None or doc_row.status == "deleted":
                return
            meta = dict(doc_row.metadata_json)
            meta["ingestion_stage"] = "failed"
            meta["failure_code"] = failure_code
            doc_row.metadata_json = meta
            if doc_row.active_version_id is None:
                doc_row.status = "failed"
            await session.flush()
    except Exception as exc:
        logger.warning("Failed to record upload failure status (%s).", type(exc).__name__)


async def _require_document_manager(
    *,
    actor: TenantContext,
    authorizer: OpenFgaAuthorizer,
    document_id: UUID,
    client_ip: str | None,
    deny_action: str,
    deny_detail: str,
) -> bool:
    """Enforce caller is OpenFGA owner OR holds tenant admin role; returns is_owner."""
    is_admin = "admin" in actor.roles
    is_owner = document_id != NIL_UUID and await authorizer.check_document_access(
        tenant_id=actor.tenant_id,
        document_id=document_id,
        user_id=actor.user_id,
        relation="owner",
    )
    if not is_owner and not is_admin:
        await _record_page_audit_log(
            tenant_id=actor.tenant_id,
            actor_id=actor.user_id,
            action=deny_action,
            document_id=document_id,
            ip_address=client_ip,
            details={
                "decision": "deny",
                "reason": "owner_or_admin_required",
                "requested_document_id": str(document_id),
            },
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=deny_detail,
        )
    return is_owner


def _validate_share_principal(
    *,
    principal_type: Literal["user", "group"],
    principal_id: str,
) -> str:
    try:
        if principal_type == "user":
            return validate_actor_id(principal_id, field_name="principal_id")
        return validate_group_id(principal_id, field_name="principal_id")
    except AuthzIdentifierError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from None


_PNG_SECURITY_HEADERS: dict[str, str] = {
    "Cache-Control": "private, no-store, no-cache, must-revalidate",
    "Pragma": "no-cache",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'",
}


async def _resolve_audit_document_id(
    session: AsyncSession,
    *,
    tenant_id: UUID,
    document_id: UUID,
) -> UUID | None:
    if document_id == NIL_UUID:
        return None
    return await session.scalar(
        select(Document.id).where(
            Document.tenant_id == tenant_id,
            Document.id == document_id,
        )
    )


async def _record_page_audit_log(
    *,
    tenant_id: UUID,
    actor_id: str,
    action: str,
    document_id: UUID,
    ip_address: str | None,
    details: dict[str, object],
) -> None:
    try:
        async with tenant_scoped_session(tenant_id=tenant_id) as audit_session:
            fk_doc_id = await _resolve_audit_document_id(
                audit_session,
                tenant_id=tenant_id,
                document_id=document_id,
            )
            audit_session.add(
                AuditLog(
                    tenant_id=tenant_id,
                    id=uuid4(),
                    actor_id=actor_id,
                    action=action,
                    document_id=fk_doc_id,
                    ip_address=ip_address,
                    details_json=details,
                )
            )
    except InactiveTenantError:
        raise
    except Exception as exc:
        logger.warning("PDF page audit log write failed (%s).", type(exc).__name__)


@document_router.get(
    "/api/v1/documents/{document_id}/pages/{page_no}",
    responses={200: {"content": {"image/png": {}}}},
)
async def render_authorized_document_page(
    document_id: UUID,
    page_no: Annotated[int, Path(ge=1, le=500)],
    request: Request,
    actor: Annotated[TenantContext, Depends(require_document_read_role)],
    authorizer: Annotated[OpenFgaAuthorizer, Depends(get_openfga_authorizer)],
    dpi: Annotated[int | None, Query(ge=72, le=300)] = None,
    unredacted: Annotated[bool, Query()] = False,
) -> Response:
    """Render an authorized PDF page as PNG with opaque black PII redaction overlays by default."""
    runtime = get_query_runtime(request)
    settings = runtime.settings
    raw_host = request.client.host if request.client is not None else None
    client_ip = raw_host[:64] if isinstance(raw_host, str) and raw_host else None

    effective_dpi = dpi if dpi is not None else settings.pdf_render_default_dpi
    if effective_dpi > settings.pdf_render_max_dpi:
        max_dpi = settings.pdf_render_max_dpi
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Requested dpi exceeds maximum configured limit ({max_dpi}).",
        )

    # Gate 1: Unredacted rendering requires PII_DETOKENIZE_ROLES (audited fail-closed denial)
    if unredacted and not PII_DETOKENIZE_ROLES.intersection(actor.roles):
        await _record_page_audit_log(
            tenant_id=actor.tenant_id,
            actor_id=actor.user_id,
            action="document.page.render_unredacted",
            document_id=document_id,
            ip_address=client_ip,
            details={
                "decision": "deny",
                "page_no": page_no,
                "reason": "insufficient_role",
                "requested_document_id": str(document_id),
            },
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Caller lacks required PII detokenization role to view unredacted PDF pages.",
        )

    # Gate 2: Live OpenFGA check(user, viewer, document) -> uniform 403 + AuditLog on denial
    is_authorized = document_id != NIL_UUID and await authorizer.check_document_access(
        tenant_id=actor.tenant_id,
        document_id=document_id,
        user_id=actor.user_id,
        relation="viewer",
    )
    if not is_authorized:
        await _record_page_audit_log(
            tenant_id=actor.tenant_id,
            actor_id=actor.user_id,
            action=(
                "document.page.render_unredacted" if unredacted else "document.page.authz.deny"
            ),
            document_id=document_id,
            ip_address=client_ip,
            details={
                "decision": "deny",
                "page_no": page_no,
                "reason": "openfga_denied",
                "requested_document_id": str(document_id),
                "unredacted_requested": unredacted,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access to requested document is denied.",
        )

    # Gate 3: PostgreSQL FORCE RLS active version & non-tombstoned verification
    tombstone_exists = exists(
        select(1).where(
            DocumentTombstone.tenant_id == Document.tenant_id,
            DocumentTombstone.document_id == Document.id,
        )
    )
    async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
        stmt = (
            select(Document, DocumentVersion)
            .join(
                DocumentVersion,
                (DocumentVersion.tenant_id == Document.tenant_id)
                & (DocumentVersion.document_id == Document.id)
                & (DocumentVersion.id == Document.active_version_id),
            )
            .where(
                Document.tenant_id == actor.tenant_id,
                Document.id == document_id,
                Document.status == "ready",
                Document.mime_type == "application/pdf",
                ~tombstone_exists,
            )
        )
        row = (await session.execute(stmt)).first()
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Authorized PDF document is not available.",
            )
        doc_row, ver_row = row
        if ver_row.page_count is not None and page_no > ver_row.page_count:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Requested PDF page does not exist.",
            )

        if unredacted:
            session.add(
                AuditLog(
                    tenant_id=actor.tenant_id,
                    id=uuid4(),
                    actor_id=actor.user_id,
                    action="document.page.render_unredacted",
                    document_id=doc_row.id,
                    ip_address=client_ip,
                    details_json={
                        "decision": "allow",
                        "page_no": page_no,
                        "requested_document_id": str(doc_row.id),
                        "version_id": str(ver_row.id),
                        "version_num": ver_row.version_num,
                    },
                )
            )
            await session.flush()

        active_doc_id = doc_row.id
        active_ver_id = ver_row.id

    # Gate 4: Out-of-transaction AEAD decrypt + bounded pypdfium2 rasterization & visual PII mask
    try:
        artifact_store = runtime.get_or_init_artifact_store()
        renderer = runtime.get_or_init_pdf_renderer()
    except Exception as exc:
        logger.error("PDF artifact runtime initialization failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Document page rendering service is temporarily unavailable.",
        ) from None

    try:
        png_bytes = await renderer.render_artifact_page(
            tenant_id=actor.tenant_id,
            artifact_store=artifact_store,
            document_id=active_doc_id,
            version_id=active_ver_id,
            page_no=page_no,
            dpi=effective_dpi,
            unredacted=unredacted,
        )
    except FileNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Source PDF artifact is not available for this version.",
        ) from None
    except DocumentArtifactIntegrityError as exc:
        logger.error("Encrypted PDF artifact integrity check failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Document artifact failed integrity verification.",
        ) from None
    except PdfPageNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Requested PDF page does not exist.",
        ) from None
    except PdfRenderLimitExceededError:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="PDF page exceeds maximum allowed raster dimensions.",
        ) from None
    except PdfRenderSaturatedError as exc:
        raise HTTPException(
            status_code=(
                status.HTTP_429_TOO_MANY_REQUESTS
                if exc.tenant_scoped
                else status.HTTP_503_SERVICE_UNAVAILABLE
            ),
            detail="Document page rendering service is busy; retry shortly.",
            headers={"Retry-After": "1"},
        ) from None
    except PdfRenderError as exc:
        logger.error("PDF page rasterization failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Document page rendering failed.",
        ) from None

    return Response(
        content=png_bytes,
        media_type="image/png",
        headers=_PNG_SECURITY_HEADERS,
    )


@document_router.post(
    "/api/v1/documents",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=DocumentUploadResponse,
)
async def upload_document(
    request: Request,
    actor: Annotated[TenantContext, Depends(require_document_upload_role)],
    authorizer: Annotated[OpenFgaAuthorizer, Depends(get_openfga_authorizer)],
    file: Annotated[UploadFile, File(...)],
    title: Annotated[str | None, Form()] = None,
) -> DocumentUploadResponse:
    """Validate upload, grant uploader OpenFGA ownership, stage encrypted payload, and enqueue."""
    runtime = get_query_runtime(request)
    settings = runtime.settings
    client_ip = _extract_client_ip(request)

    content = await _read_upload_bounded(file, max_bytes=settings.document_upload_max_bytes)
    safe_filename, canonical_mime, canonical_ext = _validate_and_resolve_upload(
        raw_filename=file.filename,
        raw_content_type=file.content_type,
        content=content,
    )
    safe_title = _sanitize_placeholder_title(title, fallback_filename=safe_filename)
    raw_bytes_sha256 = hashlib.sha256(content).hexdigest()
    document_id = uuid4()
    source_uri = f"sentinel://upload/{document_id.hex}/{canonical_ext}"

    # Short RLS tx #1: duplicate check + pending document registration + audit log
    try:
        async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
            tombstone_exists = exists(
                select(1).where(
                    DocumentTombstone.tenant_id == Document.tenant_id,
                    DocumentTombstone.document_id == Document.id,
                )
            )
            dup_doc = await session.scalar(
                select(Document.id)
                .where(
                    Document.tenant_id == actor.tenant_id,
                    Document.status != "deleted",
                    Document.content_sha256 == raw_bytes_sha256,
                    ~tombstone_exists,
                )
                .limit(1)
            )
            if dup_doc is None:
                dup_doc = await session.scalar(
                    select(Document.id)
                    .join(
                        DocumentVersion,
                        (DocumentVersion.tenant_id == Document.tenant_id)
                        & (DocumentVersion.document_id == Document.id),
                    )
                    .where(
                        Document.tenant_id == actor.tenant_id,
                        Document.status != "deleted",
                        DocumentVersion.parse_metadata_json["raw_bytes_sha256"].astext
                        == raw_bytes_sha256,
                        ~tombstone_exists,
                    )
                    .limit(1)
                )
            if dup_doc is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="A document with identical content already exists in this tenant.",
                )

            doc_row = Document(
                tenant_id=actor.tenant_id,
                id=document_id,
                title=safe_title,
                source_uri=source_uri,
                content_sha256=raw_bytes_sha256,
                mime_type=canonical_mime,
                status="pending",
                metadata_json={"ingestion_stage": "queued"},
                created_by=actor.user_id,
            )
            session.add(doc_row)
            await session.flush()
            session.add(
                AuditLog(
                    tenant_id=actor.tenant_id,
                    id=uuid4(),
                    actor_id=actor.user_id,
                    action="document.upload.queued",
                    document_id=document_id,
                    ip_address=client_ip,
                    details_json={
                        "decision": "allow",
                        "mime_type": canonical_mime,
                        "raw_bytes_sha256": raw_bytes_sha256,
                    },
                )
            )
            await session.flush()
            created_at = doc_row.created_at
    except IntegrityError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A document with identical content already exists in this tenant.",
        ) from None

    # Step A: Grant uploader OpenFGA owner + tenant tuples immediately
    try:
        await authorizer.grant_document_user_relation(
            tenant_id=actor.tenant_id,
            document_id=document_id,
            user_id=actor.user_id,
            relation="owner",
            bind_tenant=True,
        )
    except Exception as exc:
        logger.error("Upload OpenFGA ownership grant failed (%s).", type(exc).__name__)
        await _mark_upload_failed_best_effort(
            tenant_id=actor.tenant_id,
            document_id=document_id,
            failure_code="authz_grant_failed",
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authorization service is temporarily unavailable.",
        ) from None

    # Step B: Encrypt raw payload into shared staging store & enqueue non-blocking Hatchet run
    run_id = uuid4()
    req_ref = StagedArtifactRef(
        tenant_id=actor.tenant_id,
        document_id=document_id,
        run_id=run_id,
        raw_bytes_sha256=raw_bytes_sha256,
        kind="request",
    )
    wf_input = IngestionWorkflowInput(
        tenant_id=actor.tenant_id,
        document_id=document_id,
        run_id=run_id,
        raw_bytes_sha256=raw_bytes_sha256,
        request_ref=req_ref,
    )
    staging_store = None
    try:
        staging_store = runtime.get_or_init_staging_store()
        trigger = runtime.get_or_init_ingestion_trigger()
        envelope = encode_upload_request_envelope(
            tenant_id=actor.tenant_id,
            document_id=document_id,
            title=safe_title,
            source_uri=source_uri,
            filename=safe_filename,
            content=content,
            created_by=actor.user_id,
            mime_type=canonical_mime,
        )
        staging_store.stage_bytes(req_ref, envelope)
        hatchet_run_id = await trigger.trigger_ingestion(wf_input)
    except Exception as exc:
        if staging_store is not None:
            staging_store.delete_run_artifacts(
                tenant_id=actor.tenant_id,
                document_id=document_id,
                run_id=run_id,
            )
        logger.error("Upload staging or Hatchet enqueue failed (%s).", type(exc).__name__)
        await _mark_upload_failed_best_effort(
            tenant_id=actor.tenant_id,
            document_id=document_id,
            failure_code="enqueue_failed",
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Document ingestion pipeline is temporarily unavailable.",
        ) from None

    # Best-effort metadata update recording hatchet_run_id
    try:
        async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
            updated_doc = await session.scalar(
                select(Document)
                .where(
                    Document.tenant_id == actor.tenant_id,
                    Document.id == document_id,
                )
                .with_for_update()
            )
            if updated_doc is not None and updated_doc.status != "deleted":
                updated_doc.metadata_json = {
                    **updated_doc.metadata_json,
                    "hatchet_run_id": hatchet_run_id,
                }
                await session.flush()
    except Exception as exc:
        logger.warning("Could not persist hatchet_run_id metadata (%s).", type(exc).__name__)

    return DocumentUploadResponse(
        id=document_id,
        tenant_id=actor.tenant_id,
        title=safe_title,
        mime_type=canonical_mime,
        status="pending",
        ingestion_stage="queued",
        hatchet_run_id=hatchet_run_id,
        created_at=created_at,
    )


@document_router.get(
    "/api/v1/documents/{document_id}",
    response_model=DocumentDetailResponse,
)
async def get_document_detail(
    document_id: UUID,
    request: Request,
    actor: Annotated[TenantContext, Depends(require_document_read_role)],
    authorizer: Annotated[OpenFgaAuthorizer, Depends(get_openfga_authorizer)],
) -> DocumentDetailResponse:
    """Return authorized document status, version info, and caller share/delete capabilities."""
    client_ip = _extract_client_ip(request)
    is_viewer = document_id != NIL_UUID and await authorizer.check_document_access(
        tenant_id=actor.tenant_id,
        document_id=document_id,
        user_id=actor.user_id,
        relation="viewer",
    )
    if not is_viewer:
        await _record_page_audit_log(
            tenant_id=actor.tenant_id,
            actor_id=actor.user_id,
            action="document.read.authz.deny",
            document_id=document_id,
            ip_address=client_ip,
            details={
                "decision": "deny",
                "reason": "openfga_denied",
                "requested_document_id": str(document_id),
            },
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access to requested document is denied.",
        )

    tombstone_exists = exists(
        select(1).where(
            DocumentTombstone.tenant_id == Document.tenant_id,
            DocumentTombstone.document_id == Document.id,
        )
    )
    async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
        row = (
            await session.execute(
                select(Document, DocumentVersion)
                .outerjoin(
                    DocumentVersion,
                    (DocumentVersion.tenant_id == Document.tenant_id)
                    & (DocumentVersion.document_id == Document.id)
                    & (DocumentVersion.id == Document.active_version_id),
                )
                .where(
                    Document.tenant_id == actor.tenant_id,
                    Document.id == document_id,
                    Document.status != "deleted",
                    ~tombstone_exists,
                )
            )
        ).first()
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Document not found.",
            )
        doc_row, ver_row = row

    is_owner = await authorizer.check_document_access(
        tenant_id=actor.tenant_id,
        document_id=document_id,
        user_id=actor.user_id,
        relation="owner",
    )
    can_manage = is_owner or ("admin" in actor.roles)
    stage, failure_code = extract_sanitized_doc_status_fields(doc_row.metadata_json)
    raw_pii_count = (
        ver_row.parse_metadata_json.get("pii_redaction_count")
        if ver_row is not None and isinstance(ver_row.parse_metadata_json, dict)
        else None
    )
    pii_count = int(raw_pii_count) if isinstance(raw_pii_count, int) else None

    return DocumentDetailResponse(
        id=doc_row.id,
        tenant_id=doc_row.tenant_id,
        title=doc_row.title,
        source_uri=doc_row.source_uri,
        mime_type=doc_row.mime_type,
        status=doc_row.status,
        ingestion_stage=stage,
        failure_code=failure_code,
        active_version_num=doc_row.active_version_num,
        page_count=ver_row.page_count if ver_row is not None else None,
        pii_redaction_count=pii_count,
        created_by=doc_row.created_by,
        created_at=doc_row.created_at,
        updated_at=doc_row.updated_at,
        can_share=can_manage,
        can_delete=can_manage,
    )


@document_router.delete(
    "/api/v1/documents/{document_id}",
    response_model=DocumentDeleteResponse,
)
async def delete_authorized_document(
    document_id: UUID,
    request: Request,
    actor: Annotated[TenantContext, Depends(require_document_read_role)],
    authorizer: Annotated[OpenFgaAuthorizer, Depends(get_openfga_authorizer)],
) -> DocumentDeleteResponse:
    """Tombstone a document, erase PII vault rows, and purge artifacts, vectors, and ACLs."""
    client_ip = _extract_client_ip(request)
    is_owner = await _require_document_manager(
        actor=actor,
        authorizer=authorizer,
        document_id=document_id,
        client_ip=client_ip,
        deny_action="document.delete.deny",
        deny_detail="Only document owners or tenant admins can delete this document.",
    )
    if document_id == NIL_UUID:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found.",
        )

    async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
        doc_exists = await session.scalar(
            select(Document.id).where(
                Document.tenant_id == actor.tenant_id,
                Document.id == document_id,
            )
        )
        tombstone_exists = await session.scalar(
            select(DocumentTombstone.id).where(
                DocumentTombstone.tenant_id == actor.tenant_id,
                DocumentTombstone.document_id == document_id,
            )
        )
        if doc_exists is None and tombstone_exists is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Document not found.",
            )

    runtime = get_query_runtime(request)
    try:
        deletion_service = await runtime.get_or_init_deletion_service()
    except Exception as exc:
        logger.error("Deletion service initialization failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Document deletion service is temporarily unavailable.",
        ) from None

    reason: Literal["admin", "user_request"] = (
        "admin" if "admin" in actor.roles and not is_owner else "user_request"
    )
    external_cleanup_complete = True
    try:
        outcome = await deletion_service.delete_document(
            tenant_id=actor.tenant_id,
            document_id=document_id,
            deleted_by=actor.user_id,
            reason=reason,
        )
    except Exception as exc:
        # Check if tombstone already committed; if so, report partial external cleanup cleanly.
        async with tenant_scoped_session(tenant_id=actor.tenant_id) as check_session:
            tombstone = await check_session.scalar(
                select(DocumentTombstone).where(
                    DocumentTombstone.tenant_id == actor.tenant_id,
                    DocumentTombstone.document_id == document_id,
                )
            )
        if tombstone is None:
            raise
        logger.warning(
            "Post-commit external cleanup incomplete during delete (%s).",
            type(exc).__name__,
        )
        external_cleanup_complete = False
        return DocumentDeleteResponse(
            document_id=document_id,
            tenant_id=actor.tenant_id,
            tombstone_id=tombstone.id,
            status="deleted",
            deleted_version=tombstone.deleted_version,
            already_tombstoned=False,
            vault_entries_erased=0,
            external_cleanup_complete=external_cleanup_complete,
            purge_after=tombstone.purge_after,
        )

    return DocumentDeleteResponse(
        document_id=document_id,
        tenant_id=actor.tenant_id,
        tombstone_id=outcome.tombstone_id,
        status="deleted",
        deleted_version=outcome.deleted_version,
        already_tombstoned=outcome.already_tombstoned,
        vault_entries_erased=outcome.vault_entries_erased,
        external_cleanup_complete=external_cleanup_complete,
        purge_after=outcome.purge_after,
    )


async def _ensure_live_document_exists(tenant_id: UUID, document_id: UUID) -> None:
    if document_id == NIL_UUID:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found.",
        )
    tombstone_exists = exists(
        select(1).where(
            DocumentTombstone.tenant_id == Document.tenant_id,
            DocumentTombstone.document_id == Document.id,
        )
    )
    async with tenant_scoped_session(tenant_id=tenant_id) as session:
        doc_id = await session.scalar(
            select(Document.id).where(
                Document.tenant_id == tenant_id,
                Document.id == document_id,
                Document.status != "deleted",
                ~tombstone_exists,
            )
        )
        if doc_id is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Document not found.",
            )


@document_router.get(
    "/api/v1/documents/{document_id}/shares",
    response_model=DocumentShareListResponse,
)
async def list_document_shares(
    document_id: UUID,
    request: Request,
    actor: Annotated[TenantContext, Depends(require_document_read_role)],
    authorizer: Annotated[OpenFgaAuthorizer, Depends(get_openfga_authorizer)],
) -> DocumentShareListResponse:
    """List direct same-tenant OpenFGA shares on a document (owner or admin only)."""
    client_ip = _extract_client_ip(request)
    await _require_document_manager(
        actor=actor,
        authorizer=authorizer,
        document_id=document_id,
        client_ip=client_ip,
        deny_action="document.share.deny",
        deny_detail="Only document owners or tenant admins can manage sharing.",
    )
    await _ensure_live_document_exists(actor.tenant_id, document_id)
    shares = await authorizer.list_document_shares(
        tenant_id=actor.tenant_id,
        document_id=document_id,
    )
    return DocumentShareListResponse(
        document_id=document_id,
        tenant_id=actor.tenant_id,
        shares=[
            DocumentShareEntry(
                principal_type=s.principal_type,
                principal_id=s.principal_id,
                relation=s.relation,
            )
            for s in shares
        ],
    )


@document_router.post(
    "/api/v1/documents/{document_id}/shares",
    response_model=DocumentShareMutationResponse,
)
async def grant_document_share(
    document_id: UUID,
    payload: DocumentShareGrantRequest,
    request: Request,
    actor: Annotated[TenantContext, Depends(require_document_read_role)],
    authorizer: Annotated[OpenFgaAuthorizer, Depends(get_openfga_authorizer)],
) -> DocumentShareMutationResponse:
    """Grant a same-tenant OpenFGA user or group share with pre-committed AuditLog."""
    client_ip = _extract_client_ip(request)
    await _require_document_manager(
        actor=actor,
        authorizer=authorizer,
        document_id=document_id,
        client_ip=client_ip,
        deny_action="document.share.deny",
        deny_detail="Only document owners or tenant admins can manage sharing.",
    )
    if document_id == NIL_UUID:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found.",
        )

    fga_mutated = False
    already_present = False
    tombstone_exists = exists(
        select(1).where(
            DocumentTombstone.tenant_id == Document.tenant_id,
            DocumentTombstone.document_id == Document.id,
        )
    )
    try:
        async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
            doc_id = await session.scalar(
                select(Document.id).where(
                    Document.tenant_id == actor.tenant_id,
                    Document.id == document_id,
                    Document.status != "deleted",
                    ~tombstone_exists,
                )
            )
            if doc_id is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Document not found.",
                )

            existing = await authorizer.list_document_shares(
                tenant_id=actor.tenant_id,
                document_id=document_id,
            )
            already_present = any(
                s.principal_type == payload.principal_type
                and s.principal_id == payload.principal_id
                and s.relation == payload.relation
                for s in existing
            )

            session.add(
                AuditLog(
                    tenant_id=actor.tenant_id,
                    id=uuid4(),
                    actor_id=actor.user_id,
                    action="document.share.grant",
                    document_id=doc_id,
                    ip_address=client_ip,
                    details_json={
                        "decision": "allow",
                        "principal_type": payload.principal_type,
                        "principal_id": payload.principal_id,
                        "relation": payload.relation,
                    },
                )
            )
            await session.flush()

            if payload.principal_type == "user":
                await authorizer.grant_document_user_relation(
                    tenant_id=actor.tenant_id,
                    document_id=document_id,
                    user_id=payload.principal_id,
                    relation=payload.relation,
                    bind_tenant=True,
                )
            else:
                await authorizer.grant_document_group_relation(
                    tenant_id=actor.tenant_id,
                    document_id=document_id,
                    group_id=payload.principal_id,
                    relation=payload.relation,
                )
            fga_mutated = not already_present
    except BaseException:
        if fga_mutated:
            try:
                if payload.principal_type == "user":
                    await authorizer.revoke_document_user_relation(
                        tenant_id=actor.tenant_id,
                        document_id=document_id,
                        user_id=payload.principal_id,
                        relation=payload.relation,
                    )
                else:
                    await authorizer.revoke_document_group_relation(
                        tenant_id=actor.tenant_id,
                        document_id=document_id,
                        group_id=payload.principal_id,
                        relation=payload.relation,
                    )
            except Exception as revert_exc:
                logger.error(
                    "Failed to revert OpenFGA share grant after commit error (%s).",
                    type(revert_exc).__name__,
                )
        raise

    return DocumentShareMutationResponse(
        document_id=document_id,
        tenant_id=actor.tenant_id,
        principal_type=payload.principal_type,
        principal_id=payload.principal_id,
        relation=payload.relation,
        action="granted",
    )


@document_router.delete(
    "/api/v1/documents/{document_id}/shares",
    response_model=DocumentShareMutationResponse,
)
async def revoke_document_share(
    document_id: UUID,
    request: Request,
    actor: Annotated[TenantContext, Depends(require_document_read_role)],
    authorizer: Annotated[OpenFgaAuthorizer, Depends(get_openfga_authorizer)],
    principal_type: Annotated[Literal["user", "group"], Query()],
    principal_id: Annotated[str, Query(min_length=1, max_length=128)],
    relation: Annotated[Literal["viewer", "editor", "owner"], Query()] = "viewer",
) -> DocumentShareMutationResponse:
    """Revoke a same-tenant OpenFGA share with last-owner protection and pre-committed AuditLog."""
    client_ip = _extract_client_ip(request)
    checked_principal = _validate_share_principal(
        principal_type=principal_type,
        principal_id=principal_id,
    )
    await _require_document_manager(
        actor=actor,
        authorizer=authorizer,
        document_id=document_id,
        client_ip=client_ip,
        deny_action="document.share.deny",
        deny_detail="Only document owners or tenant admins can manage sharing.",
    )
    if document_id == NIL_UUID:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found.",
        )

    fga_mutated = False
    was_present = False
    tombstone_exists = exists(
        select(1).where(
            DocumentTombstone.tenant_id == Document.tenant_id,
            DocumentTombstone.document_id == Document.id,
        )
    )
    try:
        async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
            doc_id = await session.scalar(
                select(Document.id).where(
                    Document.tenant_id == actor.tenant_id,
                    Document.id == document_id,
                    Document.status != "deleted",
                    ~tombstone_exists,
                )
            )
            if doc_id is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Document not found.",
                )

            existing = await authorizer.list_document_shares(
                tenant_id=actor.tenant_id,
                document_id=document_id,
            )
            was_present = any(
                s.principal_type == principal_type
                and s.principal_id == checked_principal
                and s.relation == relation
                for s in existing
            )
            if relation == "owner":
                owners = [s for s in existing if s.relation == "owner"]
                if was_present and len(owners) <= 1:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="Cannot revoke the last remaining owner of a document.",
                    )

            session.add(
                AuditLog(
                    tenant_id=actor.tenant_id,
                    id=uuid4(),
                    actor_id=actor.user_id,
                    action="document.share.revoke",
                    document_id=doc_id,
                    ip_address=client_ip,
                    details_json={
                        "decision": "allow",
                        "principal_type": principal_type,
                        "principal_id": checked_principal,
                        "relation": relation,
                    },
                )
            )
            await session.flush()

            if principal_type == "user":
                await authorizer.revoke_document_user_relation(
                    tenant_id=actor.tenant_id,
                    document_id=document_id,
                    user_id=checked_principal,
                    relation=relation,
                )
            else:
                await authorizer.revoke_document_group_relation(
                    tenant_id=actor.tenant_id,
                    document_id=document_id,
                    group_id=checked_principal,
                    relation=relation,
                )
            fga_mutated = was_present
    except BaseException:
        if fga_mutated:
            try:
                if principal_type == "user":
                    await authorizer.grant_document_user_relation(
                        tenant_id=actor.tenant_id,
                        document_id=document_id,
                        user_id=checked_principal,
                        relation=relation,
                        bind_tenant=True,
                    )
                else:
                    await authorizer.grant_document_group_relation(
                        tenant_id=actor.tenant_id,
                        document_id=document_id,
                        group_id=checked_principal,
                        relation=relation,
                    )
            except Exception as revert_exc:
                logger.error(
                    "Failed to revert OpenFGA share revoke after commit error (%s).",
                    type(revert_exc).__name__,
                )
        raise

    return DocumentShareMutationResponse(
        document_id=document_id,
        tenant_id=actor.tenant_id,
        principal_type=principal_type,
        principal_id=checked_principal,
        relation=relation,
        action="revoked",
    )
