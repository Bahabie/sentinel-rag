"""Zero-trust tenant overview, member directory, and group management API endpoints."""

from __future__ import annotations

import hashlib
import logging
import struct
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import delete, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.api.query_routes import get_openfga_authorizer
from backend.app.api.routes import require_document_read_role
from backend.app.api.schemas import (
    TenantGroupCreateRequest,
    TenantGroupDeleteResponse,
    TenantGroupMemberMutationResponse,
    TenantGroupRead,
    TenantMemberCreateRequest,
    TenantMemberDeleteResponse,
    TenantMemberRead,
    TenantMemberUpdateRequest,
    TenantSummaryResponse,
)
from backend.app.authz.service import OpenFgaAuthorizer
from backend.app.db.models import (
    AuditLog,
    Document,
    Tenant,
    TenantGroup,
    TenantGroupMember,
    TenantMember,
)
from backend.app.db.session import tenant_scoped_session
from backend.app.security.context import NIL_UUID, TenantContext, get_tenant_context

logger = logging.getLogger(__name__)

tenant_router = APIRouter()


def require_tenant_admin_role() -> TenantContext:
    """Enforce caller holds the tenant admin role before mutating directory state."""
    ctx = get_tenant_context()
    if "admin" not in ctx.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin role is required to manage tenant members and groups.",
        )
    return ctx


def _extract_client_ip(request: Request) -> str | None:
    raw_host = request.client.host if request.client is not None else None
    return raw_host[:64] if isinstance(raw_host, str) and raw_host else None


async def _acquire_tenant_admin_lock(session: AsyncSession, tenant_id: UUID) -> None:
    """Serialize last-active-admin checks per tenant using transaction-scoped advisory lock."""
    digest = hashlib.sha256(f"tenant-admin:{tenant_id}".encode()).digest()
    lock_key = struct.unpack(">q", digest[:8])[0]
    await session.execute(
        text("SELECT pg_advisory_xact_lock(:lock_key)"),
        {"lock_key": lock_key},
    )


def _to_member_read(row: TenantMember) -> TenantMemberRead:
    status_val: Literal["invited", "active", "suspended"] = (
        "invited"
        if row.status == "invited"
        else ("suspended" if row.status == "suspended" else "active")
    )
    return TenantMemberRead(
        id=row.id,
        tenant_id=row.tenant_id,
        user_id=row.user_id,
        display_name=row.display_name,
        email=row.email,
        roles=list(row.roles),
        status=status_val,
        invited_by=row.invited_by,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


async def _count_other_active_admins(
    session: AsyncSession,
    *,
    tenant_id: UUID,
    exclude_member_id: UUID,
) -> int:
    rows = (
        await session.scalars(
            select(TenantMember).where(
                TenantMember.tenant_id == tenant_id,
                TenantMember.id != exclude_member_id,
                TenantMember.status == "active",
            )
        )
    ).all()
    return sum(1 for m in rows if "admin" in m.roles)


@tenant_router.get("/api/v1/tenant", response_model=TenantSummaryResponse)
async def read_tenant_summary(
    actor: Annotated[TenantContext, Depends(require_document_read_role)],
) -> TenantSummaryResponse:
    """Return active tenant metadata and scoped resource counts."""
    async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
        tenant = await session.scalar(
            select(Tenant).where(Tenant.tenant_id == actor.tenant_id, Tenant.id == actor.tenant_id)
        )
        if tenant is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Tenant not found.",
            )
        member_count = int(
            await session.scalar(
                select(func.count())
                .select_from(TenantMember)
                .where(TenantMember.tenant_id == actor.tenant_id)
            )
            or 0
        )
        active_member_count = int(
            await session.scalar(
                select(func.count())
                .select_from(TenantMember)
                .where(
                    TenantMember.tenant_id == actor.tenant_id,
                    TenantMember.status == "active",
                )
            )
            or 0
        )
        group_count = int(
            await session.scalar(
                select(func.count())
                .select_from(TenantGroup)
                .where(TenantGroup.tenant_id == actor.tenant_id)
            )
            or 0
        )
        document_count = int(
            await session.scalar(
                select(func.count())
                .select_from(Document)
                .where(
                    Document.tenant_id == actor.tenant_id,
                    Document.status != "deleted",
                )
            )
            or 0
        )
        return TenantSummaryResponse(
            id=tenant.id,
            slug=tenant.slug,
            name=tenant.name,
            is_active=bool(tenant.is_active),
            created_at=tenant.created_at,
            updated_at=tenant.updated_at,
            member_count=member_count,
            active_member_count=active_member_count,
            group_count=group_count,
            document_count=document_count,
            caller_is_admin=("admin" in actor.roles),
        )


@tenant_router.get("/api/v1/tenant/members", response_model=list[TenantMemberRead])
async def list_tenant_members(
    actor: Annotated[TenantContext, Depends(require_document_read_role)],
    member_status: Annotated[
        Literal["invited", "active", "suspended"] | None,
        Query(alias="status"),
    ] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[TenantMemberRead]:
    """List tenant directory members (readable by all read-role members for document sharing)."""
    stmt = select(TenantMember).where(TenantMember.tenant_id == actor.tenant_id)
    if member_status is not None:
        stmt = stmt.where(TenantMember.status == member_status)
    stmt = stmt.order_by(TenantMember.created_at.asc(), TenantMember.user_id.asc())
    stmt = stmt.limit(limit).offset(offset)
    async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
        rows = (await session.scalars(stmt)).all()
    return [_to_member_read(row) for row in rows]


@tenant_router.post(
    "/api/v1/tenant/members",
    response_model=TenantMemberRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_tenant_member(
    payload: TenantMemberCreateRequest,
    request: Request,
    actor: Annotated[TenantContext, Depends(require_tenant_admin_role)],
    authorizer: Annotated[OpenFgaAuthorizer, Depends(get_openfga_authorizer)],
) -> TenantMemberRead:
    """Add or invite a tenant member and sync OpenFGA tenant tuples (admin-only)."""
    client_ip = _extract_client_ip(request)
    member_id = uuid4()
    granted_member = False
    granted_admin = False
    wants_admin = "admin" in payload.roles
    try:
        async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
            existing = await session.scalar(
                select(TenantMember.id).where(
                    TenantMember.tenant_id == actor.tenant_id,
                    TenantMember.user_id == payload.user_id,
                )
            )
            if existing is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="A member with this user_id already exists in the active tenant.",
                )

            member = TenantMember(
                tenant_id=actor.tenant_id,
                id=member_id,
                user_id=payload.user_id,
                display_name=payload.display_name,
                email=payload.email,
                roles=list(payload.roles),
                status=payload.status,
                invited_by=actor.user_id,
            )
            session.add(member)
            session.add(
                AuditLog(
                    tenant_id=actor.tenant_id,
                    id=uuid4(),
                    actor_id=actor.user_id,
                    action="tenant.member.create",
                    ip_address=client_ip,
                    details_json={
                        "member_id": str(member_id),
                        "target_user_id": payload.user_id,
                        "roles": list(payload.roles),
                        "status": payload.status,
                    },
                )
            )
            try:
                await session.flush()
            except IntegrityError:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="A member with this user_id already exists in the active tenant.",
                ) from None

            await authorizer.grant_tenant_user_relation(
                tenant_id=actor.tenant_id,
                user_id=payload.user_id,
                relation="member",
            )
            granted_member = True
            if wants_admin:
                await authorizer.grant_tenant_user_relation(
                    tenant_id=actor.tenant_id,
                    user_id=payload.user_id,
                    relation="admin",
                )
                granted_admin = True
            result = _to_member_read(member)
    except BaseException:
        if granted_admin:
            try:
                await authorizer.revoke_tenant_user_relation(
                    tenant_id=actor.tenant_id,
                    user_id=payload.user_id,
                    relation="admin",
                )
            except Exception as rev_exc:
                logger.error("Failed to revert tenant admin tuple (%s).", type(rev_exc).__name__)
        if granted_member:
            try:
                await authorizer.revoke_tenant_user_relation(
                    tenant_id=actor.tenant_id,
                    user_id=payload.user_id,
                    relation="member",
                )
            except Exception as rev_exc:
                logger.error("Failed to revert tenant member tuple (%s).", type(rev_exc).__name__)
        raise
    return result


@tenant_router.patch(
    "/api/v1/tenant/members/{member_id}",
    response_model=TenantMemberRead,
)
async def update_tenant_member(
    member_id: UUID,
    payload: TenantMemberUpdateRequest,
    request: Request,
    actor: Annotated[TenantContext, Depends(require_tenant_admin_role)],
    authorizer: Annotated[OpenFgaAuthorizer, Depends(get_openfga_authorizer)],
) -> TenantMemberRead:
    """Update member display name, roles, or status with last-active-admin guard."""
    if member_id == NIL_UUID:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Member not found.")
    client_ip = _extract_client_ip(request)
    target_user_id: str | None = None
    admin_tuple_action: Literal["grant", "revoke", "none"] = "none"
    member_tuple_action: Literal["grant", "revoke", "none"] = "none"
    try:
        async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
            await _acquire_tenant_admin_lock(session, actor.tenant_id)
            member = await session.scalar(
                select(TenantMember).where(
                    TenantMember.tenant_id == actor.tenant_id,
                    TenantMember.id == member_id,
                )
            )
            if member is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Member not found.",
                )
            target_user_id = member.user_id
            old_roles = list(member.roles)
            old_status = member.status
            new_roles = list(payload.roles) if payload.roles is not None else old_roles
            new_status = payload.status if payload.status is not None else old_status

            was_active_admin = old_status == "active" and "admin" in old_roles
            will_be_active_admin = new_status == "active" and "admin" in new_roles
            if was_active_admin and not will_be_active_admin:
                other_admins = await _count_other_active_admins(
                    session,
                    tenant_id=actor.tenant_id,
                    exclude_member_id=member.id,
                )
                if other_admins == 0:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="Cannot demote or suspend the last active tenant admin.",
                    )

            if payload.display_name is not None:
                member.display_name = payload.display_name
            member.roles = new_roles
            member.status = new_status

            session.add(
                AuditLog(
                    tenant_id=actor.tenant_id,
                    id=uuid4(),
                    actor_id=actor.user_id,
                    action="tenant.member.update",
                    ip_address=client_ip,
                    details_json={
                        "member_id": str(member.id),
                        "target_user_id": member.user_id,
                        "old_roles": old_roles,
                        "new_roles": new_roles,
                        "old_status": old_status,
                        "new_status": new_status,
                    },
                )
            )
            await session.flush()

            if new_status == "suspended" and old_status != "suspended":
                await authorizer.revoke_tenant_user_relation(
                    tenant_id=actor.tenant_id,
                    user_id=member.user_id,
                    relation="admin",
                )
                admin_tuple_action = "revoke" if was_active_admin else "none"
                await authorizer.revoke_tenant_user_relation(
                    tenant_id=actor.tenant_id,
                    user_id=member.user_id,
                    relation="member",
                )
                member_tuple_action = "revoke"
            else:
                if old_status == "suspended" and new_status != "suspended":
                    await authorizer.grant_tenant_user_relation(
                        tenant_id=actor.tenant_id,
                        user_id=member.user_id,
                        relation="member",
                    )
                    member_tuple_action = "grant"
                if will_be_active_admin and not was_active_admin:
                    await authorizer.grant_tenant_user_relation(
                        tenant_id=actor.tenant_id,
                        user_id=member.user_id,
                        relation="admin",
                    )
                    admin_tuple_action = "grant"
                elif was_active_admin and not will_be_active_admin:
                    await authorizer.revoke_tenant_user_relation(
                        tenant_id=actor.tenant_id,
                        user_id=member.user_id,
                        relation="admin",
                    )
                    admin_tuple_action = "revoke"

            result = _to_member_read(member)
    except BaseException:
        if target_user_id is not None:
            if admin_tuple_action == "grant":
                try:
                    await authorizer.revoke_tenant_user_relation(
                        tenant_id=actor.tenant_id,
                        user_id=target_user_id,
                        relation="admin",
                    )
                except Exception as exc:
                    logger.error("Failed to revert admin grant (%s).", type(exc).__name__)
            elif admin_tuple_action == "revoke":
                try:
                    await authorizer.grant_tenant_user_relation(
                        tenant_id=actor.tenant_id,
                        user_id=target_user_id,
                        relation="admin",
                    )
                except Exception as exc:
                    logger.error("Failed to revert admin revoke (%s).", type(exc).__name__)
            if member_tuple_action == "grant":
                try:
                    await authorizer.revoke_tenant_user_relation(
                        tenant_id=actor.tenant_id,
                        user_id=target_user_id,
                        relation="member",
                    )
                except Exception as exc:
                    logger.error("Failed to revert member grant (%s).", type(exc).__name__)
            elif member_tuple_action == "revoke":
                try:
                    await authorizer.grant_tenant_user_relation(
                        tenant_id=actor.tenant_id,
                        user_id=target_user_id,
                        relation="member",
                    )
                except Exception as exc:
                    logger.error("Failed to revert member revoke (%s).", type(exc).__name__)
        raise
    return result


@tenant_router.delete(
    "/api/v1/tenant/members/{member_id}",
    response_model=TenantMemberDeleteResponse,
)
async def delete_tenant_member(
    member_id: UUID,
    request: Request,
    actor: Annotated[TenantContext, Depends(require_tenant_admin_role)],
    authorizer: Annotated[OpenFgaAuthorizer, Depends(get_openfga_authorizer)],
) -> TenantMemberDeleteResponse:
    """Remove a tenant member, their group memberships, and OpenFGA tenant/group tuples."""
    if member_id == NIL_UUID:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Member not found.")
    client_ip = _extract_client_ip(request)
    deleted_user_id = ""
    group_slugs: list[str] = []

    async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
        await _acquire_tenant_admin_lock(session, actor.tenant_id)
        member = await session.scalar(
            select(TenantMember).where(
                TenantMember.tenant_id == actor.tenant_id,
                TenantMember.id == member_id,
            )
        )
        if member is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Member not found.",
            )
        if member.status == "active" and "admin" in member.roles:
            other_admins = await _count_other_active_admins(
                session,
                tenant_id=actor.tenant_id,
                exclude_member_id=member.id,
            )
            if other_admins == 0:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Cannot remove the last active tenant admin.",
                )

        deleted_user_id = member.user_id
        group_slugs = list(
            (
                await session.scalars(
                    select(TenantGroup.group_id)
                    .join(
                        TenantGroupMember,
                        (TenantGroupMember.tenant_id == TenantGroup.tenant_id)
                        & (TenantGroupMember.group_ref_id == TenantGroup.id),
                    )
                    .where(
                        TenantGroupMember.tenant_id == actor.tenant_id,
                        TenantGroupMember.member_id == member.id,
                    )
                )
            ).all()
        )
        await session.execute(
            delete(TenantGroupMember).where(
                TenantGroupMember.tenant_id == actor.tenant_id,
                TenantGroupMember.member_id == member.id,
            )
        )
        await session.delete(member)
        session.add(
            AuditLog(
                tenant_id=actor.tenant_id,
                id=uuid4(),
                actor_id=actor.user_id,
                action="tenant.member.delete",
                ip_address=client_ip,
                details_json={
                    "member_id": str(member_id),
                    "target_user_id": deleted_user_id,
                    "removed_groups": group_slugs,
                },
            )
        )

    try:
        await authorizer.revoke_user_tenant_and_group_tuples(
            tenant_id=actor.tenant_id,
            user_id=deleted_user_id,
            group_ids=group_slugs,
        )
    except Exception as exc:
        logger.warning(
            "Post-commit OpenFGA member tuple revoke incomplete (%s).",
            type(exc).__name__,
        )

    return TenantMemberDeleteResponse(member_id=member_id, user_id=deleted_user_id)


@tenant_router.get("/api/v1/tenant/groups", response_model=list[TenantGroupRead])
async def list_tenant_groups(
    actor: Annotated[TenantContext, Depends(require_document_read_role)],
) -> list[TenantGroupRead]:
    """List tenant groups and their direct member IDs."""
    async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
        groups = (
            await session.scalars(
                select(TenantGroup)
                .where(TenantGroup.tenant_id == actor.tenant_id)
                .order_by(TenantGroup.created_at.asc(), TenantGroup.group_id.asc())
            )
        ).all()
        if not groups:
            return []
        memberships = (
            await session.execute(
                select(
                    TenantGroupMember.group_ref_id,
                    TenantMember.id,
                    TenantMember.user_id,
                )
                .join(
                    TenantMember,
                    (TenantMember.tenant_id == TenantGroupMember.tenant_id)
                    & (TenantMember.id == TenantGroupMember.member_id),
                )
                .where(TenantGroupMember.tenant_id == actor.tenant_id)
                .order_by(TenantMember.user_id.asc())
            )
        ).all()

    by_group: dict[UUID, tuple[list[UUID], list[str]]] = {}
    for group_ref_id, member_id, user_id in memberships:
        m_ids, u_ids = by_group.setdefault(group_ref_id, ([], []))
        m_ids.append(member_id)
        u_ids.append(user_id)

    return [
        TenantGroupRead(
            id=g.id,
            tenant_id=g.tenant_id,
            group_id=g.group_id,
            name=g.name,
            created_by=g.created_by,
            created_at=g.created_at,
            updated_at=g.updated_at,
            member_ids=by_group.get(g.id, ([], []))[0],
            member_user_ids=by_group.get(g.id, ([], []))[1],
        )
        for g in groups
    ]


@tenant_router.post(
    "/api/v1/tenant/groups",
    response_model=TenantGroupRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_tenant_group(
    payload: TenantGroupCreateRequest,
    request: Request,
    actor: Annotated[TenantContext, Depends(require_tenant_admin_role)],
) -> TenantGroupRead:
    """Create a tenant-scoped group synced with OpenFGA group:<tid>/<group_id>."""
    client_ip = _extract_client_ip(request)
    row_id = uuid4()
    async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
        existing = await session.scalar(
            select(TenantGroup.id).where(
                TenantGroup.tenant_id == actor.tenant_id,
                TenantGroup.group_id == payload.group_id,
            )
        )
        if existing is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A group with this group_id already exists in the active tenant.",
            )
        group = TenantGroup(
            tenant_id=actor.tenant_id,
            id=row_id,
            group_id=payload.group_id,
            name=payload.name,
            created_by=actor.user_id,
        )
        session.add(group)
        session.add(
            AuditLog(
                tenant_id=actor.tenant_id,
                id=uuid4(),
                actor_id=actor.user_id,
                action="tenant.group.create",
                ip_address=client_ip,
                details_json={"group_row_id": str(row_id), "group_id": payload.group_id},
            )
        )
        try:
            await session.flush()
        except IntegrityError:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A group with this group_id already exists in the active tenant.",
            ) from None
        return TenantGroupRead(
            id=group.id,
            tenant_id=group.tenant_id,
            group_id=group.group_id,
            name=group.name,
            created_by=group.created_by,
            created_at=group.created_at,
            updated_at=group.updated_at,
            member_ids=[],
            member_user_ids=[],
        )


@tenant_router.delete(
    "/api/v1/tenant/groups/{group_id}",
    response_model=TenantGroupDeleteResponse,
)
async def delete_tenant_group(
    group_id: UUID,
    request: Request,
    actor: Annotated[TenantContext, Depends(require_tenant_admin_role)],
    authorizer: Annotated[OpenFgaAuthorizer, Depends(get_openfga_authorizer)],
) -> TenantGroupDeleteResponse:
    """Delete a tenant group, its edges, and purge all referencing OpenFGA tuples."""
    if group_id == NIL_UUID:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Group not found.")
    client_ip = _extract_client_ip(request)
    group_slug = ""

    async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
        group = await session.scalar(
            select(TenantGroup).where(
                TenantGroup.tenant_id == actor.tenant_id,
                TenantGroup.id == group_id,
            )
        )
        if group is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Group not found.")
        group_slug = group.group_id
        await session.execute(
            delete(TenantGroupMember).where(
                TenantGroupMember.tenant_id == actor.tenant_id,
                TenantGroupMember.group_ref_id == group.id,
            )
        )
        await session.delete(group)
        session.add(
            AuditLog(
                tenant_id=actor.tenant_id,
                id=uuid4(),
                actor_id=actor.user_id,
                action="tenant.group.delete",
                ip_address=client_ip,
                details_json={"group_row_id": str(group_id), "group_id": group_slug},
            )
        )

    external_cleanup_complete = True
    try:
        await authorizer.delete_group_tuples(
            tenant_id=actor.tenant_id,
            group_id=group_slug,
        )
    except Exception as exc:
        logger.warning(
            "Post-commit OpenFGA group tuple purge incomplete (%s).",
            type(exc).__name__,
        )
        external_cleanup_complete = False

    return TenantGroupDeleteResponse(
        group_row_id=group_id,
        group_id=group_slug,
        external_cleanup_complete=external_cleanup_complete,
    )


@tenant_router.post(
    "/api/v1/tenant/groups/{group_id}/members/{member_id}",
    response_model=TenantGroupMemberMutationResponse,
    status_code=status.HTTP_201_CREATED,
)
async def add_tenant_group_member(
    group_id: UUID,
    member_id: UUID,
    request: Request,
    actor: Annotated[TenantContext, Depends(require_tenant_admin_role)],
    authorizer: Annotated[OpenFgaAuthorizer, Depends(get_openfga_authorizer)],
) -> TenantGroupMemberMutationResponse:
    """Add an existing tenant member to a group and sync OpenFGA group#member tuple."""
    if group_id == NIL_UUID or member_id == NIL_UUID:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Group or member not found.",
        )
    client_ip = _extract_client_ip(request)
    fga_mutated = False
    group_slug = ""
    member_user_id = ""
    try:
        async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
            group = await session.scalar(
                select(TenantGroup).where(
                    TenantGroup.tenant_id == actor.tenant_id,
                    TenantGroup.id == group_id,
                )
            )
            if group is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Group not found.",
                )
            member = await session.scalar(
                select(TenantMember).where(
                    TenantMember.tenant_id == actor.tenant_id,
                    TenantMember.id == member_id,
                )
            )
            if member is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Member not found.",
                )
            group_slug = group.group_id
            member_user_id = member.user_id

            existing = await session.scalar(
                select(TenantGroupMember.id).where(
                    TenantGroupMember.tenant_id == actor.tenant_id,
                    TenantGroupMember.group_ref_id == group.id,
                    TenantGroupMember.member_id == member.id,
                )
            )
            if existing is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Member already belongs to this group.",
                )

            session.add(
                TenantGroupMember(
                    tenant_id=actor.tenant_id,
                    id=uuid4(),
                    group_ref_id=group.id,
                    member_id=member.id,
                    added_by=actor.user_id,
                )
            )
            session.add(
                AuditLog(
                    tenant_id=actor.tenant_id,
                    id=uuid4(),
                    actor_id=actor.user_id,
                    action="tenant.group.member.add",
                    ip_address=client_ip,
                    details_json={
                        "group_row_id": str(group.id),
                        "group_id": group_slug,
                        "member_id": str(member.id),
                        "target_user_id": member_user_id,
                    },
                )
            )
            try:
                await session.flush()
            except IntegrityError:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Member already belongs to this group.",
                ) from None

            await authorizer.grant_group_member(
                tenant_id=actor.tenant_id,
                group_id=group_slug,
                member_user_id=member_user_id,
            )
            fga_mutated = True
    except BaseException:
        if fga_mutated and group_slug and member_user_id:
            try:
                await authorizer.revoke_group_member(
                    tenant_id=actor.tenant_id,
                    group_id=group_slug,
                    member_user_id=member_user_id,
                )
            except Exception as rev_exc:
                logger.error("Failed to revert group member tuple (%s).", type(rev_exc).__name__)
        raise

    return TenantGroupMemberMutationResponse(
        group_id=group_id,
        group_slug=group_slug,
        member_id=member_id,
        user_id=member_user_id,
        action="added",
    )


@tenant_router.delete(
    "/api/v1/tenant/groups/{group_id}/members/{member_id}",
    response_model=TenantGroupMemberMutationResponse,
)
async def remove_tenant_group_member(
    group_id: UUID,
    member_id: UUID,
    request: Request,
    actor: Annotated[TenantContext, Depends(require_tenant_admin_role)],
    authorizer: Annotated[OpenFgaAuthorizer, Depends(get_openfga_authorizer)],
) -> TenantGroupMemberMutationResponse:
    """Remove a tenant member from a group and revoke OpenFGA group#member tuple."""
    if group_id == NIL_UUID or member_id == NIL_UUID:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Group or member not found.",
        )
    client_ip = _extract_client_ip(request)
    fga_mutated = False
    group_slug = ""
    member_user_id = ""
    try:
        async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
            group = await session.scalar(
                select(TenantGroup).where(
                    TenantGroup.tenant_id == actor.tenant_id,
                    TenantGroup.id == group_id,
                )
            )
            member = await session.scalar(
                select(TenantMember).where(
                    TenantMember.tenant_id == actor.tenant_id,
                    TenantMember.id == member_id,
                )
            )
            if group is None or member is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Group or member not found.",
                )
            edge = await session.scalar(
                select(TenantGroupMember).where(
                    TenantGroupMember.tenant_id == actor.tenant_id,
                    TenantGroupMember.group_ref_id == group.id,
                    TenantGroupMember.member_id == member.id,
                )
            )
            if edge is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Membership edge not found.",
                )
            group_slug = group.group_id
            member_user_id = member.user_id
            await session.delete(edge)
            session.add(
                AuditLog(
                    tenant_id=actor.tenant_id,
                    id=uuid4(),
                    actor_id=actor.user_id,
                    action="tenant.group.member.remove",
                    ip_address=client_ip,
                    details_json={
                        "group_row_id": str(group.id),
                        "group_id": group_slug,
                        "member_id": str(member.id),
                        "target_user_id": member_user_id,
                    },
                )
            )
            await session.flush()

            await authorizer.revoke_group_member(
                tenant_id=actor.tenant_id,
                group_id=group_slug,
                member_user_id=member_user_id,
            )
            fga_mutated = True
    except BaseException:
        if fga_mutated and group_slug and member_user_id:
            try:
                await authorizer.grant_group_member(
                    tenant_id=actor.tenant_id,
                    group_id=group_slug,
                    member_user_id=member_user_id,
                )
            except Exception as rev_exc:
                logger.error("Failed to revert group member revoke (%s).", type(rev_exc).__name__)
        raise

    return TenantGroupMemberMutationResponse(
        group_id=group_id,
        group_slug=group_slug,
        member_id=member_id,
        user_id=member_user_id,
        action="removed",
    )
