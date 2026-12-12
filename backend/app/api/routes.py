"""Phase 1 zero-trust health and tenant-bound verification endpoints."""

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.db.models import Document
from backend.app.db.session import get_tenant_db_session
from backend.app.security.context import TenantContext, get_tenant_context

router = APIRouter()

DOCUMENT_READ_ROLES: frozenset[str] = frozenset(
    {"reader", "analyst", "editor", "reviewer", "admin"}
)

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
    status: str
    created_at: datetime


@router.get("/healthz", response_model=HealthResponse)
async def healthz() -> HealthResponse:
    """Unauthenticated container liveness probe."""
    return HealthResponse(status="ok")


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
    dependencies=[Depends(require_document_read_role)],
)
async def list_documents(
    session: TenantDbSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[DocumentRead]:
    """List paginated documents visible under active PostgreSQL RLS transaction scope."""
    stmt = (
        select(Document)
        .order_by(Document.created_at.desc(), Document.id.asc())
        .limit(limit)
        .offset(offset)
    )
    result = await session.scalars(stmt)
    return [DocumentRead.model_validate(doc) for doc in result.all()]
