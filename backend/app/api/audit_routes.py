"""Admin-only read API for tenant-scoped FORCE RLS security audit logs."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import ColumnElement, func, or_, select

from backend.app.api.schemas import AuditLogListResponse, AuditLogRead
from backend.app.api.tenant_routes import require_tenant_admin_role
from backend.app.db.models import AuditLog
from backend.app.db.session import tenant_scoped_session
from backend.app.security.context import NIL_UUID, TenantContext

AuditLogCategory = Literal["authz", "pii", "documents", "tenant", "sessions"]

_ACTION_EXACT_RE = re.compile(r"^[a-z0-9._-]{1,128}$")
_ACTION_PREFIX_RE = re.compile(r"^[a-z0-9._-]{1,64}$")

audit_router = APIRouter()


def _category_predicate(category: AuditLogCategory) -> ColumnElement[bool]:
    if category == "authz":
        return or_(
            AuditLog.action.endswith(".authz.deny", autoescape=True),
            AuditLog.action.startswith("document.share.", autoescape=True),
            AuditLog.action.startswith("demo.acl.", autoescape=True),
        )
    if category == "pii":
        return or_(
            AuditLog.action.startswith("pii.", autoescape=True),
            AuditLog.action == "document.page.render_unredacted",
        )
    if category == "documents":
        return or_(
            AuditLog.action.startswith("document.upload.", autoescape=True),
            AuditLog.action == "document.deleted",
            AuditLog.action.startswith("document.ingestion.", autoescape=True),
            AuditLog.action.startswith("connector.", autoescape=True),
        )
    if category == "tenant":
        return AuditLog.action.startswith("tenant.", autoescape=True)
    return or_(
        AuditLog.action.startswith("session.", autoescape=True),
        AuditLog.action.startswith("conversation.", autoescape=True),
        AuditLog.action.startswith("turn.", autoescape=True),
    )


def _validate_pattern(value: str, *, pattern: re.Pattern[str], field_name: str) -> str:
    cleaned = value.strip()
    if not pattern.fullmatch(cleaned):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid {field_name} filter value.",
        )
    return cleaned


def _validate_actor_id(value: str) -> str:
    cleaned = value.strip()
    if not cleaned or "\x00" in cleaned or len(cleaned) > 255:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid actor_id filter value.",
        )
    return cleaned


def _require_aware_utc(value: datetime, *, field_name: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{field_name} must include an explicit timezone offset.",
        )
    return value.astimezone(UTC)


@audit_router.get("/api/v1/audit-logs", response_model=AuditLogListResponse)
async def list_audit_logs(
    actor: Annotated[TenantContext, Depends(require_tenant_admin_role)],
    category: Annotated[AuditLogCategory | None, Query()] = None,
    action: Annotated[str | None, Query(max_length=128)] = None,
    action_prefix: Annotated[str | None, Query(max_length=64)] = None,
    actor_id: Annotated[str | None, Query(max_length=255)] = None,
    document_id: Annotated[UUID | None, Query()] = None,
    since: Annotated[datetime | None, Query()] = None,
    until: Annotated[datetime | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=10_000)] = 0,
) -> AuditLogListResponse:
    """List immutable tenant-scoped AuditLog rows for tenant admins only."""
    filters: list[ColumnElement[bool]] = [AuditLog.tenant_id == actor.tenant_id]

    if category is not None:
        filters.append(_category_predicate(category))

    if action is not None:
        cleaned_action = _validate_pattern(action, pattern=_ACTION_EXACT_RE, field_name="action")
        filters.append(AuditLog.action == cleaned_action)

    if action_prefix is not None:
        cleaned_prefix = _validate_pattern(
            action_prefix,
            pattern=_ACTION_PREFIX_RE,
            field_name="action_prefix",
        )
        filters.append(AuditLog.action.startswith(cleaned_prefix, autoescape=True))

    if actor_id is not None:
        filters.append(AuditLog.actor_id == _validate_actor_id(actor_id))

    if document_id is not None:
        if document_id == NIL_UUID:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Nil document_id is forbidden.",
            )
        filters.append(AuditLog.document_id == document_id)

    since_utc = _require_aware_utc(since, field_name="since") if since is not None else None
    until_utc = _require_aware_utc(until, field_name="until") if until is not None else None
    if since_utc is not None and until_utc is not None and since_utc > until_utc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="since must be less than or equal to until.",
        )
    if since_utc is not None:
        filters.append(AuditLog.created_at >= since_utc)
    if until_utc is not None:
        filters.append(AuditLog.created_at <= until_utc)

    async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
        total = int(
            await session.scalar(select(func.count()).select_from(AuditLog).where(*filters)) or 0
        )
        rows = (
            await session.scalars(
                select(AuditLog)
                .where(*filters)
                .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
                .limit(limit)
                .offset(offset)
            )
        ).all()

    items = [
        AuditLogRead(
            id=row.id,
            tenant_id=row.tenant_id,
            actor_id=row.actor_id,
            action=row.action,
            document_id=row.document_id,
            ip_address=row.ip_address,
            details_json=dict(row.details_json),
            created_at=row.created_at,
        )
        for row in rows
    ]
    return AuditLogListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )
