"""Phase 1 & 4A zero-trust health, context, and tenant-bound document listing endpoints."""

import logging
from collections.abc import Awaitable, Callable
from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy import exists, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.api.query_routes import DOCUMENT_READ_ROLES, get_openfga_authorizer
from backend.app.api.readiness import ReadinessResponse, check_readiness
from backend.app.api.schemas import AuthConfigResponse, OidcPublicConfig
from backend.app.core.config import Settings, get_settings
from backend.app.db.models import Document, DocumentTombstone, DocumentVersion
from backend.app.db.session import get_tenant_db_session
from backend.app.observability.metrics import render_metrics_payload
from backend.app.security.context import TenantContext, get_tenant_context
from backend.app.security.oidc import OidcTokenVerifier, OidcUnavailableError

logger = logging.getLogger(__name__)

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
    ingestion_stage: str | None = None
    failure_code: str | None = None
    active_version_num: int | None = None
    page_count: int | None = None
    created_by: str | None = None
    created_at: datetime
    updated_at: datetime | None = None


_ALLOWED_INGESTION_STAGES: frozenset[str] = frozenset(
    {"queued", "parsing", "scrubbing", "indexing", "ready", "failed"}
)
_ALLOWED_FAILURE_CODES: frozenset[str] = frozenset(
    {
        "parse_error",
        "duplicate_content",
        "pii_error",
        "tombstoned",
        "authz_grant_failed",
        "enqueue_failed",
        "ingestion_failed",
    }
)


def extract_sanitized_doc_status_fields(
    metadata_json: object,
) -> tuple[str | None, str | None]:
    """Extract strictly allowlisted ingestion_stage and failure_code from metadata_json."""
    if not isinstance(metadata_json, dict):
        return None, None
    raw_stage = metadata_json.get("ingestion_stage")
    stage = (
        raw_stage if isinstance(raw_stage, str) and raw_stage in _ALLOWED_INGESTION_STAGES else None
    )
    raw_code = metadata_json.get("failure_code")
    code = raw_code if isinstance(raw_code, str) and raw_code in _ALLOWED_FAILURE_CODES else None
    return stage, code


@router.get("/healthz", response_model=HealthResponse)
async def healthz() -> HealthResponse:
    """Unauthenticated container liveness probe."""
    return HealthResponse(status="ok")


@router.get("/metrics")
async def prometheus_metrics(request: Request) -> Response:
    """Expose Prometheus metrics gated by METRICS_AUTH_TOKEN or admin JWT in deployed envs."""
    runtime = getattr(request.app.state, "query_runtime", None)
    active_settings: Settings = runtime.settings if runtime is not None else get_settings()
    if not active_settings.metrics_enabled:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Metrics endpoint is disabled.",
        )

    token_authed = bool(getattr(request.state, "metrics_token_authenticated", False))
    open_local = active_settings.metrics_auth_token is None and active_settings.environment in {
        "local",
        "test",
    }
    if not token_authed and not open_local:
        ctx = get_tenant_context()
        if "admin" not in ctx.roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Caller lacks required role to read metrics.",
            )

    payload, content_type = render_metrics_payload()
    return Response(
        content=payload,
        media_type=content_type,
        headers={"Cache-Control": "no-store"},
    )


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


@router.get("/api/v1/auth/config", response_model=AuthConfigResponse)
async def read_auth_config(request: Request) -> AuthConfigResponse:
    """Return public authentication mode and OIDC PKCE endpoints (zero secrets)."""
    runtime = getattr(request.app.state, "query_runtime", None)
    active_settings: Settings = runtime.settings if runtime is not None else get_settings()
    demo_enabled = (
        active_settings.environment == "local"
        and active_settings.enable_local_demo_routes
        and active_settings.auth_mode == "static"
    )
    if active_settings.auth_mode != "oidc":
        return AuthConfigResponse(
            auth_mode="static",
            demo_mode_enabled=demo_enabled,
            oidc=None,
        )

    verifier: OidcTokenVerifier | None = getattr(request.app.state, "oidc_verifier", None)
    if verifier is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OIDC authentication provider is not initialized.",
        )
    try:
        metadata = await verifier.get_discovery_metadata()
    except OidcUnavailableError as exc:
        logger.warning("OIDC discovery failed for /api/v1/auth/config (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OIDC discovery endpoint is temporarily unavailable.",
        ) from None

    return AuthConfigResponse(
        auth_mode="oidc",
        demo_mode_enabled=False,
        oidc=OidcPublicConfig(
            issuer=metadata.issuer,
            authorization_endpoint=metadata.authorization_endpoint,
            token_endpoint=metadata.token_endpoint,
            end_session_endpoint=metadata.end_session_endpoint,
            client_id=active_settings.oidc_client_id,
            scopes=active_settings.oidc_scopes,
        ),
    )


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
    include_in_progress: Annotated[bool, Query()] = False,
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
        if include_in_progress:
            stmt = stmt.where(
                Document.id.in_(accessible.document_ids),
                Document.status.in_(("pending", "processing", "ready", "failed")),
                ~tombstone_exists,
            )
        else:
            stmt = stmt.where(
                Document.id.in_(accessible.document_ids),
                Document.status == "ready",
                Document.active_version_id.is_not(None),
                ~tombstone_exists,
            )

    stmt = stmt.order_by(Document.created_at.desc(), Document.id.asc()).limit(limit).offset(offset)
    rows = (await session.execute(stmt)).all()
    results: list[DocumentRead] = []
    for doc, page_count in rows:
        stage, failure_code = extract_sanitized_doc_status_fields(doc.metadata_json)
        results.append(
            DocumentRead(
                id=doc.id,
                tenant_id=doc.tenant_id,
                title=doc.title,
                source_uri=doc.source_uri,
                mime_type=doc.mime_type,
                status=doc.status,
                ingestion_stage=stage,
                failure_code=failure_code,
                active_version_num=doc.active_version_num,
                page_count=page_count,
                created_by=doc.created_by,
                created_at=doc.created_at,
                updated_at=doc.updated_at,
            )
        )
    return results
