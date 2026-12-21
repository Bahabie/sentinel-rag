"""Zero-trust, OpenFGA-authorized PDF page rendering endpoint with visual PII redaction masks."""

from __future__ import annotations

import asyncio
import logging
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response, status
from sqlalchemy import exists, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.api.query_routes import get_openfga_authorizer, get_query_runtime
from backend.app.api.routes import require_document_read_role
from backend.app.authz.service import OpenFgaAuthorizer
from backend.app.crypto.hkdf_aead import PII_DETOKENIZE_ROLES
from backend.app.db.models import AuditLog, Document, DocumentTombstone, DocumentVersion
from backend.app.db.session import InactiveTenantError, tenant_scoped_session
from backend.app.documents.artifact_store import DocumentArtifactIntegrityError
from backend.app.documents.pdf_renderer import (
    PdfPageNotFoundError,
    PdfRenderError,
    PdfRenderLimitExceededError,
    PdfRenderSaturatedError,
)
from backend.app.security.context import NIL_UUID, TenantContext

logger = logging.getLogger(__name__)

document_router = APIRouter()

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
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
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
        decrypted = await asyncio.to_thread(
            artifact_store.load_pdf_artifact,
            tenant_id=actor.tenant_id,
            document_id=active_doc_id,
            version_id=active_ver_id,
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

    effective_redactions = () if unredacted else decrypted.redaction_bboxes
    try:
        png_bytes = await renderer.render_page(
            tenant_id=actor.tenant_id,
            pdf_bytes=decrypted.pdf_bytes,
            page_no=page_no,
            dpi=effective_dpi,
            redaction_bboxes=effective_redactions,
        )
    except PdfPageNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Requested PDF page does not exist.",
        ) from None
    except PdfRenderLimitExceededError:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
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
