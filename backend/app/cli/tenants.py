"""Operator CLI for provisioning, suspending, activating, and inspecting tenants.

Executes exclusively via MIGRATION_DATABASE_URL under an explicit transaction-local
``SELECT set_config('app.tenant_id', :tid, true)`` binding, keeping public.tenants
strictly read-only for the runtime ``app_user`` role.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from backend.app.authz.bootstrap import ensure_openfga_store_and_model
from backend.app.authz.identifiers import AuthzIdentifierError, validate_actor_id
from backend.app.authz.openfga import OpenFgaClient
from backend.app.authz.service import OpenFgaAuthorizer
from backend.app.core.config import Settings, get_settings
from backend.app.db.models import AuditLog, Document, Tenant, TenantGroup, TenantMember
from backend.app.security.context import NIL_UUID

TENANT_SLUG_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,126}[a-z0-9]$")


def validate_tenant_slug(slug: str) -> str:
    """Validate lowercase tenant slug."""
    cleaned = slug.strip()
    if TENANT_SLUG_PATTERN.fullmatch(cleaned) is None:
        msg = f"Invalid tenant slug {slug!r}; must match ^[a-z0-9][a-z0-9_-]{{0,126}}[a-z0-9]$."
        raise ValueError(msg)
    return cleaned


def _parse_non_nil_uuid(raw_id: str, *, field_name: str = "tenant_id") -> UUID:
    try:
        parsed = UUID(raw_id.strip())
    except ValueError as exc:
        msg = f"{field_name} must be a valid UUID string."
        raise ValueError(msg) from exc
    if parsed == NIL_UUID:
        msg = f"Nil UUID is forbidden for {field_name}."
        raise ValueError(msg)
    return parsed


@asynccontextmanager
async def _control_plane_session(
    settings: Settings,
    tenant_id: UUID,
) -> AsyncIterator[AsyncSession]:
    """Open an explicit migration-owner transaction bound to app.tenant_id."""
    if tenant_id == NIL_UUID:
        raise ValueError("Nil UUID is forbidden for app.tenant_id.")
    engine = create_async_engine(settings.migration_database_url, poolclass=NullPool)
    factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    try:
        async with factory() as session, session.begin():
            await session.execute(
                text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
                {"tenant_id": str(tenant_id)},
            )
            yield session
    finally:
        await engine.dispose()


async def create_tenant(
    settings: Settings,
    *,
    slug: str,
    name: str,
    tenant_id: UUID | None = None,
    admin_user: str | None = None,
    admin_name: str | None = None,
    admin_email: str | None = None,
    skip_openfga: bool = False,
) -> dict[str, Any]:
    """Idempotently provision a tenant row, optional initial admin member, and OpenFGA tuples."""
    checked_slug = validate_tenant_slug(slug)
    checked_name = name.strip()
    if not checked_name or len(checked_name) > 255:
        raise ValueError("Tenant name must be between 1 and 255 characters.")
    resolved_tid = tenant_id if tenant_id is not None else uuid4()
    if resolved_tid == NIL_UUID:
        raise ValueError("Nil UUID is forbidden for tenant_id.")

    checked_admin: str | None = None
    if admin_user is not None:
        checked_admin = validate_actor_id(admin_user, field_name="admin_user")

    async with _control_plane_session(settings, resolved_tid) as session:
        existing = await session.scalar(
            select(Tenant).where(Tenant.tenant_id == resolved_tid, Tenant.id == resolved_tid)
        )
        created_new = existing is None
        if existing is None:
            session.add(
                Tenant(
                    tenant_id=resolved_tid,
                    id=resolved_tid,
                    slug=checked_slug,
                    name=checked_name,
                    is_active=True,
                )
            )
            await session.flush()
        else:
            existing.slug = checked_slug
            existing.name = checked_name
            existing.is_active = True

        if checked_admin is not None:
            existing_member = await session.scalar(
                select(TenantMember).where(
                    TenantMember.tenant_id == resolved_tid,
                    TenantMember.user_id == checked_admin,
                )
            )
            resolved_admin_name = (admin_name or checked_admin).strip()[:255]
            cleaned_email = (
                admin_email.strip()[:255] if admin_email and admin_email.strip() else None
            )
            if existing_member is None:
                session.add(
                    TenantMember(
                        tenant_id=resolved_tid,
                        id=uuid4(),
                        user_id=checked_admin,
                        display_name=resolved_admin_name,
                        email=cleaned_email,
                        roles=["admin", "analyst"],
                        status="active",
                        invited_by="operator-cli",
                    )
                )
            else:
                updated_roles = list(dict.fromkeys([*existing_member.roles, "admin"]))
                existing_member.roles = updated_roles
                existing_member.status = "active"
                if admin_name:
                    existing_member.display_name = resolved_admin_name
                if cleaned_email is not None:
                    existing_member.email = cleaned_email

        session.add(
            AuditLog(
                tenant_id=resolved_tid,
                id=uuid4(),
                actor_id="operator-cli",
                action="tenant.provision",
                details_json={
                    "slug": checked_slug,
                    "created_new": created_new,
                    "admin_user": checked_admin,
                },
            )
        )

    openfga_synced = False
    if checked_admin is not None and not skip_openfga and settings.openfga_api_token is not None:
        fga_settings = settings.to_openfga_settings()
        async with OpenFgaClient.from_settings(fga_settings) as client:
            binding = await ensure_openfga_store_and_model(client, settings=fga_settings)
            authorizer = OpenFgaAuthorizer(client=client, binding=binding)
            await authorizer.grant_tenant_user_relation(
                tenant_id=resolved_tid,
                user_id=checked_admin,
                relation="admin",
            )
            await authorizer.grant_tenant_user_relation(
                tenant_id=resolved_tid,
                user_id=checked_admin,
                relation="member",
            )
            openfga_synced = True

    return {
        "tenant_id": str(resolved_tid),
        "slug": checked_slug,
        "name": checked_name,
        "is_active": True,
        "created_new": created_new,
        "admin_user": checked_admin,
        "openfga_synced": openfga_synced,
    }


async def set_tenant_active_state(
    settings: Settings,
    *,
    tenant_id: UUID,
    is_active: bool,
    reason: str | None = None,
) -> dict[str, Any]:
    """Suspend or re-activate a tenant and append an immutable audit trail entry."""
    if tenant_id == NIL_UUID:
        raise ValueError("Nil UUID is forbidden for tenant_id.")
    action = "tenant.activate" if is_active else "tenant.suspend"
    async with _control_plane_session(settings, tenant_id) as session:
        tenant = await session.scalar(
            select(Tenant).where(Tenant.tenant_id == tenant_id, Tenant.id == tenant_id)
        )
        if tenant is None:
            msg = f"Tenant {tenant_id} does not exist."
            raise LookupError(msg)
        previous_state = bool(tenant.is_active)
        tenant.is_active = is_active
        session.add(
            AuditLog(
                tenant_id=tenant_id,
                id=uuid4(),
                actor_id="operator-cli",
                action=action,
                details_json={
                    "previous_is_active": previous_state,
                    "is_active": is_active,
                    "reason": (reason.strip()[:255] if reason and reason.strip() else None),
                },
            )
        )
        return {
            "tenant_id": str(tenant.id),
            "slug": tenant.slug,
            "name": tenant.name,
            "previous_is_active": previous_state,
            "is_active": is_active,
        }


async def inspect_tenant(settings: Settings, *, tenant_id: UUID) -> dict[str, Any]:
    """Inspect tenant metadata and scoped object counts."""
    if tenant_id == NIL_UUID:
        raise ValueError("Nil UUID is forbidden for tenant_id.")
    async with _control_plane_session(settings, tenant_id) as session:
        tenant = await session.scalar(
            select(Tenant).where(Tenant.tenant_id == tenant_id, Tenant.id == tenant_id)
        )
        if tenant is None:
            msg = f"Tenant {tenant_id} does not exist."
            raise LookupError(msg)
        member_count = int(
            await session.scalar(
                select(func.count())
                .select_from(TenantMember)
                .where(TenantMember.tenant_id == tenant_id)
            )
            or 0
        )
        group_count = int(
            await session.scalar(
                select(func.count())
                .select_from(TenantGroup)
                .where(TenantGroup.tenant_id == tenant_id)
            )
            or 0
        )
        document_count = int(
            await session.scalar(
                select(func.count())
                .select_from(Document)
                .where(
                    Document.tenant_id == tenant_id,
                    Document.status != "deleted",
                )
            )
            or 0
        )
        return {
            "tenant_id": str(tenant.id),
            "slug": tenant.slug,
            "name": tenant.name,
            "is_active": bool(tenant.is_active),
            "member_count": member_count,
            "group_count": group_count,
            "document_count": document_count,
            "created_at": tenant.created_at.isoformat(),
            "updated_at": tenant.updated_at.isoformat(),
        }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m backend.app.cli.tenants",
        description="Operator control-plane CLI for Sentinel RAG tenant lifecycle management.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    create_cmd = sub.add_parser("create", help="Idempotently provision a tenant.")
    create_cmd.add_argument("--slug", required=True, help="Lowercase tenant slug.")
    create_cmd.add_argument("--name", required=True, help="Human-readable tenant name.")
    create_cmd.add_argument("--tenant-id", help="Optional explicit non-nil tenant UUID.")
    create_cmd.add_argument("--admin-user", help="Optional initial admin user_id/sub claim.")
    create_cmd.add_argument("--admin-name", help="Optional display name for initial admin.")
    create_cmd.add_argument("--admin-email", help="Optional email for initial admin.")
    create_cmd.add_argument(
        "--skip-openfga",
        action="store_true",
        help="Skip writing OpenFGA tenant admin/member tuples.",
    )

    suspend_cmd = sub.add_parser("suspend", help="Suspend a tenant (returns 403 immediately).")
    suspend_cmd.add_argument("--tenant-id", required=True, help="Target tenant UUID.")
    suspend_cmd.add_argument("--reason", help="Optional audit reason.")

    activate_cmd = sub.add_parser("activate", help="Re-activate a suspended tenant.")
    activate_cmd.add_argument("--tenant-id", required=True, help="Target tenant UUID.")
    activate_cmd.add_argument("--reason", help="Optional audit reason.")

    inspect_cmd = sub.add_parser("inspect", help="Inspect tenant status and scoped counts.")
    inspect_cmd.add_argument("--tenant-id", required=True, help="Target tenant UUID.")

    return parser


async def _dispatch(args: argparse.Namespace) -> dict[str, Any]:
    settings = get_settings()
    if args.command == "create":
        tid = (
            _parse_non_nil_uuid(args.tenant_id, field_name="tenant_id") if args.tenant_id else None
        )
        return await create_tenant(
            settings,
            slug=args.slug,
            name=args.name,
            tenant_id=tid,
            admin_user=args.admin_user,
            admin_name=args.admin_name,
            admin_email=args.admin_email,
            skip_openfga=bool(args.skip_openfga),
        )
    if args.command == "suspend":
        return await set_tenant_active_state(
            settings,
            tenant_id=_parse_non_nil_uuid(args.tenant_id),
            is_active=False,
            reason=args.reason,
        )
    if args.command == "activate":
        return await set_tenant_active_state(
            settings,
            tenant_id=_parse_non_nil_uuid(args.tenant_id),
            is_active=True,
            reason=args.reason,
        )
    if args.command == "inspect":
        return await inspect_tenant(
            settings,
            tenant_id=_parse_non_nil_uuid(args.tenant_id),
        )
    msg = f"Unsupported command: {args.command!r}."
    raise ValueError(msg)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        result = asyncio.run(_dispatch(args))
    except (ValueError, AuthzIdentifierError, LookupError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1
    except Exception as exc:
        print(json.dumps({"error": f"Command failed ({type(exc).__name__})."}), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
