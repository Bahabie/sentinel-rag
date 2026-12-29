"""Offline unit/API tests and live PgBouncer RLS tests for tenant, member, and group APIs."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID, uuid4

import jwt
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from backend.app.cli.tenants import (
    create_tenant,
    inspect_tenant,
    set_tenant_active_state,
    validate_tenant_slug,
)
from backend.app.core.config import Settings, get_settings
from backend.app.db.models import AuditLog, Tenant, TenantGroup, TenantGroupMember, TenantMember
from backend.app.db.session import (
    InactiveTenantError,
    dispose_runtime_engine,
    tenant_scoped_session,
)
from backend.app.main import create_app


def _make_settings() -> Settings:
    return Settings(
        environment="local",
        database_url="postgresql+asyncpg://app_user:secretpw@127.0.0.1:6432/sentinel",
        migration_database_url="postgresql+asyncpg://migration_owner:secretpw@127.0.0.1:5432/sentinel",
        jwt_secret_key="test-only-hs256-signing-key-with-sufficient-entropy-0123456789",
        enable_local_demo_routes=False,
    )


def _mint_token(
    settings: Settings,
    *,
    tenant_id: UUID,
    user_id: str,
    roles: tuple[str, ...],
) -> str:
    now = datetime.now(tz=UTC)
    return jwt.encode(
        {
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=15)).timestamp()),
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "tenant_id": str(tenant_id),
            "user_id": user_id,
            "roles": list(roles),
        },
        settings.require_jwt_secret_key(),
        algorithm=settings.jwt_algorithm,
    )


def _make_authorizer_mock() -> MagicMock:
    authz = MagicMock()
    authz.grant_tenant_user_relation = AsyncMock()
    authz.revoke_tenant_user_relation = AsyncMock()
    authz.grant_group_member = AsyncMock()
    authz.revoke_group_member = AsyncMock()
    authz.delete_group_tuples = AsyncMock(return_value=1)
    authz.revoke_user_tenant_and_group_tuples = AsyncMock()
    return authz


def test_validate_tenant_slug_rejects_invalid_values() -> None:
    assert validate_tenant_slug("acme-corp_01") == "acme-corp_01"
    for bad in ("A", "UPPER", "-lead", "trail-", "has space", "bad/slash"):
        with pytest.raises(ValueError):
            validate_tenant_slug(bad)


async def test_non_admin_forbidden_on_tenant_mutations() -> None:
    settings = _make_settings()
    tid = uuid4()
    token = _mint_token(settings, tenant_id=tid, user_id="analyst@acme.example", roles=("analyst",))
    app = create_app(settings, authorizer=_make_authorizer_mock())
    headers = {"Authorization": f"Bearer {token}"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r1 = await client.post(
            "/api/v1/tenant/members",
            headers=headers,
            json={
                "user_id": "new@acme.example",
                "display_name": "New User",
                "roles": ["analyst"],
            },
        )
        assert r1.status_code == 403

        r2 = await client.patch(
            f"/api/v1/tenant/members/{uuid4()}",
            headers=headers,
            json={"status": "suspended"},
        )
        assert r2.status_code == 403

        r3 = await client.delete(f"/api/v1/tenant/members/{uuid4()}", headers=headers)
        assert r3.status_code == 403

        r4 = await client.post(
            "/api/v1/tenant/groups",
            headers=headers,
            json={"group_id": "eng-team", "name": "Engineering"},
        )
        assert r4.status_code == 403

        r5 = await client.delete(f"/api/v1/tenant/groups/{uuid4()}", headers=headers)
        assert r5.status_code == 403


async def test_member_create_validation_and_openfga_revert_on_commit_error() -> None:
    settings = _make_settings()
    tid = uuid4()
    token = _mint_token(settings, tenant_id=tid, user_id="admin@acme.example", roles=("admin",))
    authorizer = _make_authorizer_mock()
    app = create_app(settings, authorizer=authorizer)
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Invalid principal / role rejected at schema boundary (422)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        bad_user = await client.post(
            "/api/v1/tenant/members",
            headers=headers,
            json={
                "user_id": "user:*",
                "display_name": "Wildcard",
                "roles": ["analyst"],
            },
        )
        assert bad_user.status_code == 422

        bad_role = await client.post(
            "/api/v1/tenant/members",
            headers=headers,
            json={
                "user_id": "ok@acme.example",
                "display_name": "OK",
                "roles": ["super_god_mode"],
            },
        )
        assert bad_role.status_code == 422

    # 2. If session commit fails after OpenFGA write, OpenFGA tuples are reverted
    added_objs: list[Any] = []

    async def _fake_flush() -> None:
        now = datetime.now(tz=UTC)
        for obj in added_objs:
            if isinstance(obj, TenantMember):
                obj.created_at = now
                obj.updated_at = now

    fake_session = MagicMock()
    fake_session.scalar = AsyncMock(return_value=None)
    fake_session.add = MagicMock(side_effect=added_objs.append)
    fake_session.flush = AsyncMock(side_effect=_fake_flush)

    @asynccontextmanager
    async def _failing_commit_session(**_kwargs: Any) -> AsyncIterator[Any]:
        yield fake_session
        raise RuntimeError("simulated commit failure")

    with patch("backend.app.api.tenant_routes.tenant_scoped_session", _failing_commit_session):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            with pytest.raises(RuntimeError, match="simulated commit failure"):
                await client.post(
                    "/api/v1/tenant/members",
                    headers=headers,
                    json={
                        "user_id": "newadmin@acme.example",
                        "display_name": "New Admin",
                        "roles": ["admin", "analyst"],
                    },
                )

    authorizer.grant_tenant_user_relation.assert_awaited()
    authorizer.revoke_tenant_user_relation.assert_any_await(
        tenant_id=tid,
        user_id="newadmin@acme.example",
        relation="admin",
    )
    authorizer.revoke_tenant_user_relation.assert_any_await(
        tenant_id=tid,
        user_id="newadmin@acme.example",
        relation="member",
    )


async def test_last_active_admin_guard_returns_409() -> None:
    settings = _make_settings()
    tid = uuid4()
    admin_member_id = uuid4()
    token = _mint_token(settings, tenant_id=tid, user_id="admin@acme.example", roles=("admin",))
    authorizer = _make_authorizer_mock()
    app = create_app(settings, authorizer=authorizer)
    headers = {"Authorization": f"Bearer {token}"}

    admin_row = TenantMember(
        tenant_id=tid,
        id=admin_member_id,
        user_id="admin@acme.example",
        display_name="Sole Admin",
        email="admin@acme.example",
        roles=["admin", "analyst"],
        status="active",
        invited_by="operator-cli",
        created_at=datetime.now(tz=UTC),
        updated_at=datetime.now(tz=UTC),
    )

    fake_scalars = MagicMock()
    fake_scalars.all.return_value = []

    fake_session = MagicMock()
    fake_session.execute = AsyncMock()
    fake_session.scalar = AsyncMock(return_value=admin_row)
    fake_session.scalars = AsyncMock(return_value=fake_scalars)

    @asynccontextmanager
    async def _fake_session(**_kwargs: Any) -> AsyncIterator[Any]:
        yield fake_session

    with patch("backend.app.api.tenant_routes.tenant_scoped_session", _fake_session):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            patch_resp = await client.patch(
                f"/api/v1/tenant/members/{admin_member_id}",
                headers=headers,
                json={"status": "suspended"},
            )
            assert patch_resp.status_code == 409

            demote_resp = await client.patch(
                f"/api/v1/tenant/members/{admin_member_id}",
                headers=headers,
                json={"roles": ["analyst"]},
            )
            assert demote_resp.status_code == 409

            delete_resp = await client.delete(
                f"/api/v1/tenant/members/{admin_member_id}",
                headers=headers,
            )
            assert delete_resp.status_code == 409


@asynccontextmanager
async def _migration_tenant_session(tenant_id: UUID) -> AsyncIterator[AsyncSession]:
    settings = get_settings()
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


async def test_live_tenant_members_groups_rls_and_cli_lifecycle() -> None:
    """Verify FORCE RLS isolation, 0-row unset GUC, 0-ms suspension, and operator CLI."""
    await dispose_runtime_engine()
    settings = get_settings()
    tid_a = uuid4()
    tid_b = uuid4()

    try:
        # 1. Provision tenants via operator CLI (migration_owner, skip OpenFGA for DB-only check)
        res_a = await create_tenant(
            settings,
            slug=f"cli-alpha-{tid_a.hex[:8]}",
            name="Alpha Corp",
            tenant_id=tid_a,
            admin_user="alice@alpha.example",
            admin_name="Alice Alpha",
            admin_email="alice@alpha.example",
            skip_openfga=True,
        )
        res_b = await create_tenant(
            settings,
            slug=f"cli-beta-{tid_b.hex[:8]}",
            name="Beta Corp",
            tenant_id=tid_b,
            admin_user="bob@beta.example",
            skip_openfga=True,
        )
        assert res_a["created_new"] is True
        assert res_b["created_new"] is True

        # 2. Seed a suspended member and group + edge under Tenant A via app_user
        suspended_member_id = uuid4()
        group_a_id = uuid4()
        async with tenant_scoped_session(tid_a) as session_a:
            session_a.add(
                TenantMember(
                    tenant_id=tid_a,
                    id=suspended_member_id,
                    user_id="mallory@alpha.example",
                    display_name="Mallory",
                    roles=["analyst"],
                    status="suspended",
                    invited_by="alice@alpha.example",
                )
            )
            session_a.add(
                TenantGroup(
                    tenant_id=tid_a,
                    id=group_a_id,
                    group_id="alpha-eng",
                    name="Alpha Engineering",
                    created_by="alice@alpha.example",
                )
            )
            await session_a.flush()
            session_a.add(
                TenantGroupMember(
                    tenant_id=tid_a,
                    id=uuid4(),
                    group_ref_id=group_a_id,
                    member_id=suspended_member_id,
                    added_by="alice@alpha.example",
                )
            )

        # 3. Tenant B cannot see Tenant A's members, groups, or membership edges
        async with tenant_scoped_session(tid_b) as session_b:
            b_members = (await session_b.scalars(select(TenantMember))).all()
            b_groups = (await session_b.scalars(select(TenantGroup))).all()
            b_edges = (await session_b.scalars(select(TenantGroupMember))).all()
            assert [m.user_id for m in b_members] == ["bob@beta.example"]
            assert b_groups == []
            assert b_edges == []

        # 4. Unset app.tenant_id returns 0 rows on all 3 new tables
        engine = create_async_engine(
            settings.database_url,
            poolclass=NullPool,
            connect_args={"statement_cache_size": 0, "prepared_statement_cache_size": 0},
        )
        try:
            async with engine.connect() as conn:
                for model in (TenantMember, TenantGroup, TenantGroupMember):
                    rows = (await conn.execute(select(model.id))).all()
                    assert rows == []
        finally:
            await engine.dispose()

        # 5. Suspended member fails closed immediately with InactiveTenantError (403)
        with pytest.raises(InactiveTenantError):
            async with tenant_scoped_session(tid_a, actor_user_id="mallory@alpha.example"):
                pass

        # 6. CLI inspect + suspend + activate lifecycle
        inspected = await inspect_tenant(settings, tenant_id=tid_a)
        assert inspected["member_count"] == 2
        assert inspected["group_count"] == 1

        await set_tenant_active_state(settings, tenant_id=tid_a, is_active=False, reason="audit")
        with pytest.raises(InactiveTenantError):
            async with tenant_scoped_session(tid_a, actor_user_id="alice@alpha.example"):
                pass

        await set_tenant_active_state(settings, tenant_id=tid_a, is_active=True, reason="restored")
        async with tenant_scoped_session(tid_a, actor_user_id="alice@alpha.example") as session_ok:
            assert (await session_ok.scalar(select(Tenant.is_active))) is True
    finally:
        for tid in (tid_a, tid_b):
            async with _migration_tenant_session(tid) as cleanup:
                await cleanup.execute(
                    delete(TenantGroupMember).where(TenantGroupMember.tenant_id == tid)
                )
                await cleanup.execute(delete(TenantGroup).where(TenantGroup.tenant_id == tid))
                await cleanup.execute(delete(TenantMember).where(TenantMember.tenant_id == tid))
                await cleanup.execute(delete(AuditLog).where(AuditLog.tenant_id == tid))
                await cleanup.execute(delete(Tenant).where(Tenant.tenant_id == tid))
        await dispose_runtime_engine()
