"""Phase 1 & 4A zero-trust health, context, and tenant-bound document listing endpoints."""

from collections.abc import Awaitable, Callable
from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import exists, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.api.query_routes import DOCUMENT_READ_ROLES, get_openfga_authorizer
from backend.app.api.readiness import ReadinessResponse, check_readiness
from backend.app.core.config import Settings, get_settings
from backend.app.db.models import Document, DocumentTombstone, DocumentVersion
from backend.app.db.session import get_tenant_db_session
from backend.app.security.context import TenantContext, get_tenant_context

router = APIRouter()

TenantDbSession = Annotated[AsyncSession, Depends(get_tenant_db_session)]


def require_document_read_role() -> TenantContext:
    """Enforce caller holds at least one document-read role before DB checkout."""
    ctx = get_tenant_context()
    if not DOCUMENT_READ_ROLES.intersection(ctx.roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Caller lacks required role to list documents.",
        )
    return ctx


class HealthResponse(BaseModel):
    """Liveness response schema."""

    status: str


class ContextResponse(BaseModel):
    """Active request tenant context derived strictly from verified JWT claims."""

    tenant_id: UUID
    user_id: str
    roles: list[str]


class DocumentRead(BaseModel):
    """Read projection for tenant-scoped document metadata."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    tenant_id: UUID
    title: str
    source_uri: str
    mime_type: str
    status: str
    active_version_num: int | None = None
    page_count: int | None = None
    created_at: datetime


@router.get("/healthz", response_model=HealthResponse)
async def healthz() -> HealthResponse:
    """Unauthenticated container liveness probe."""
    return HealthResponse(status="ok")


@router.get(
    "/readyz",
    response_model=ReadinessResponse,
    responses={503: {"model": ReadinessResponse}},
)
async def readyz(request: Request) -> JSONResponse:
    """Unauthenticated dependency readiness probe returning 200 or 503 with sanitized statuses."""
    runtime = getattr(request.app.state, "query_runtime", None)
    active_settings: Settings = runtime.settings if runtime is not None else get_settings()
    checker: Callable[[Settings], Awaitable[ReadinessResponse]] = getattr(
        request.app.state,
        "readiness_checker",
        check_readiness,
    )
    result = await checker(active_settings)
    status_code = (
        status.HTTP_200_OK if result.status == "ready" else status.HTTP_503_SERVICE_UNAVAILABLE
    )
    return JSONResponse(status_code=status_code, content=result.model_dump())


@router.get("/api/v1/context", response_model=ContextResponse)
async def read_active_context() -> ContextResponse:
    """Return active ContextVar identity bound by ZeroTrustJWTMiddleware."""
    ctx = get_tenant_context()
    return ContextResponse(
        tenant_id=ctx.tenant_id,
        user_id=ctx.user_id,
        roles=list(ctx.roles),
    )


@router.get(
    "/api/v1/documents",
    response_model=list[DocumentRead],
)
async def list_documents(
    request: Request,
    actor: Annotated[TenantContext, Depends(require_document_read_role)],
    session: TenantDbSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    authorized_only: Annotated[bool, Query()] = True,
) -> list[DocumentRead]:
    """List paginated documents under OpenFGA viewer scope by default (admin-only RLS bypass)."""
    if not authorized_only and "admin" not in actor.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin role is required when authorized_only=false.",
        )

    stmt = select(Document, DocumentVersion.page_count).outerjoin(
        DocumentVersion,
        (DocumentVersion.tenant_id == Document.tenant_id)
        & (DocumentVersion.document_id == Document.id)
        & (DocumentVersion.id == Document.active_version_id),
    )

    if authorized_only:
        authorizer = await get_openfga_authorizer(request)
        accessible = await authorizer.list_accessible_documents(
            tenant_id=actor.tenant_id,
            user_id=actor.user_id,
            relation="viewer",
        )
        if not accessible.ok or not accessible.document_ids:
            return []
        tombstone_exists = exists(
            select(1).where(
                DocumentTombstone.tenant_id == Document.tenant_id,
                DocumentTombstone.document_id == Document.id,
            )
        )
        stmt = stmt.where(
            Document.id.in_(accessible.document_ids),
            Document.status == "ready",
            Document.active_version_id.is_not(None),
            ~tombstone_exists,
        )

    stmt = stmt.order_by(Document.created_at.desc(), Document.id.asc()).limit(limit).offset(offset)
    rows = (await session.execute(stmt)).all()
    return [
        DocumentRead(
            id=doc.id,
            tenant_id=doc.tenant_id,
            title=doc.title,
            source_uri=doc.source_uri,
            mime_type=doc.mime_type,
            status=doc.status,
            active_version_num=doc.active_version_num,
            page_count=page_count,
            created_at=doc.created_at,
        )
        for doc, page_count in rows
    ]
