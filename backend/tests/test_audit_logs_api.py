"""Offline unit/API tests and live PgBouncer FORCE RLS tests for GET /api/v1/audit-logs."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch
from uuid import UUID, uuid4

import jwt
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from backend.app.core.config import Settings, get_settings
from backend.app.db.models import AuditLog, Document, Tenant
from backend.app.db.session import dispose_runtime_engine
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


class _RecordingScalars:
    def __init__(self, rows: list[AuditLog]) -> None:
        self._rows = rows

    def all(self) -> list[AuditLog]:
        return self._rows


class _RecordingSession:
    def __init__(self, *, total: int, rows: list[AuditLog]) -> None:
        self.total = total
        self.rows = rows
        self.statements: list[Any] = []

    async def scalar(self, stmt: Any) -> int:
        self.statements.append(stmt)
        return self.total

    async def scalars(self, stmt: Any) -> _RecordingScalars:
        self.statements.append(stmt)
        return _RecordingScalars(self.rows)


async def test_audit_logs_requires_auth_and_admin_role() -> None:
    settings = _make_settings()
    app = create_app(settings)
    tid = uuid4()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        unauth = await client.get("/api/v1/audit-logs")
        assert unauth.status_code == 401

        for role in ("analyst", "editor", "pii_officer"):
            token = _mint_token(
                settings,
                tenant_id=tid,
                user_id=f"{role}@acme.example",
                roles=(role,),
            )
            resp = await client.get(
                "/api/v1/audit-logs",
                headers={"Authorization": f"Bearer {token}"},
            )
            assert resp.status_code == 403


async def test_audit_logs_validation_errors() -> None:
    settings = _make_settings()
    app = create_app(settings)
    tid = uuid4()
    token = _mint_token(settings, tenant_id=tid, user_id="admin@acme.example", roles=("admin",))
    headers = {"Authorization": f"Bearer {token}"}

    bad_params: list[dict[str, str]] = [
        {"document_id": "00000000-0000-0000-0000-000000000000"},
        {"since": "2026-12-30T10:00:00"},
        {"until": "2026-12-30T10:00:00"},
        {"since": "2026-12-30T12:00:00Z", "until": "2026-12-30T11:00:00Z"},
        {"action": "bad;sql"},
        {"action": "UPPER.CASE"},
        {"action_prefix": "pii%"},
        {"actor_id": "   "},
        {"category": "invalid"},
        {"limit": "0"},
        {"limit": "201"},
        {"offset": "-1"},
        {"offset": "10001"},
    ]

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        for params in bad_params:
            resp = await client.get("/api/v1/audit-logs", headers=headers, params=params)
            assert resp.status_code == 422, f"Expected 422 for {params}, got {resp.status_code}"


async def test_audit_logs_applies_filters_autoescape_and_pagination() -> None:
    settings = _make_settings()
    app = create_app(settings)
    tid = uuid4()
    doc_id = uuid4()
    row_id = uuid4()
    created_at = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)
    row = AuditLog(
        tenant_id=tid,
        id=row_id,
        actor_id="alice@acme.example",
        action="pii.vault.detokenize",
        document_id=doc_id,
        ip_address="127.0.0.1",
        details_json={"decision": "allow", "token_count": 2},
        created_at=created_at,
    )
    fake_session = _RecordingSession(total=5, rows=[row])

    @asynccontextmanager
    async def _fake_scoped_session(tenant_id: UUID) -> AsyncIterator[_RecordingSession]:
        assert tenant_id == tid
        yield fake_session

    token = _mint_token(settings, tenant_id=tid, user_id="admin@acme.example", roles=("admin",))
    headers = {"Authorization": f"Bearer {token}"}

    with patch("backend.app.api.audit_routes.tenant_scoped_session", _fake_scoped_session):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            resp = await client.get(
                "/api/v1/audit-logs",
                headers=headers,
                params={
                    "category": "pii",
                    "action": "pii.vault.detokenize",
                    "action_prefix": "pii_v",
                    "actor_id": "alice@acme.example",
                    "document_id": str(doc_id),
                    "since": "2026-12-30T11:00:00Z",
                    "until": "2026-12-30T13:00:00Z",
                    "limit": "2",
                    "offset": "2",
                },
            )

    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 5
    assert body["limit"] == 2
    assert body["offset"] == 2
    assert body["has_more"] is True
    assert len(body["items"]) == 1
    assert body["items"][0]["id"] == str(row_id)
    assert body["items"][0]["tenant_id"] == str(tid)
    assert body["items"][0]["action"] == "pii.vault.detokenize"
    assert body["items"][0]["details_json"] == {"decision": "allow", "token_count": 2}

    assert len(fake_session.statements) == 2
    compiled = str(
        fake_session.statements[1].compile(
            dialect=postgresql.dialect(),
            compile_kwargs={"literal_binds": False},
        )
    )
    assert "audit_logs.tenant_id =" in compiled
    assert "ORDER BY audit_logs.created_at DESC, audit_logs.id DESC" in compiled
    assert "ESCAPE" in compiled
    assert "document.page.render_unredacted" in compiled or "LIKE" in compiled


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


async def test_live_audit_logs_rls_and_filters() -> None:
    """Verify live PgBouncer FORCE RLS isolation, category/time filters, and pagination."""
    await dispose_runtime_engine()
    base_settings = get_settings()
    settings = base_settings.model_copy(update={"enable_local_demo_routes": False})
    tid_a = uuid4()
    tid_b = uuid4()
    doc_a = uuid4()
    base_ts = datetime(2026, 12, 30, 10, 0, tzinfo=UTC)

    try:
        async with _migration_tenant_session(tid_a) as sess_a:
            sess_a.add(
                Tenant(
                    tenant_id=tid_a,
                    id=tid_a,
                    slug=f"audit-a-{tid_a.hex[:8]}",
                    name="Audit Tenant A",
                    is_active=True,
                )
            )
            await sess_a.flush()
            sess_a.add(
                Document(
                    tenant_id=tid_a,
                    id=doc_a,
                    title="Audit Test Doc",
                    source_uri="upload://audit-test.pdf",
                    content_sha256="a" * 64,
                    mime_type="application/pdf",
                    status="pending",
                    created_by="alice@alpha.example",
                )
            )
            await sess_a.flush()
            sess_a.add_all(
                [
                    AuditLog(
                        tenant_id=tid_a,
                        id=uuid4(),
                        actor_id="alice@alpha.example",
                        action="retrieval.authz.deny",
                        document_id=doc_a,
                        details_json={"decision": "deny"},
                        created_at=base_ts + timedelta(minutes=1),
                    ),
                    AuditLog(
                        tenant_id=tid_a,
                        id=uuid4(),
                        actor_id="alice@alpha.example",
                        action="document.page.render_unredacted",
                        document_id=doc_a,
                        details_json={"page_no": 1},
                        created_at=base_ts + timedelta(minutes=2),
                    ),
                    AuditLog(
                        tenant_id=tid_a,
                        id=uuid4(),
                        actor_id="alice@alpha.example",
                        action="document.upload.queued",
                        document_id=doc_a,
                        details_json={"filename": "spec.pdf"},
                        created_at=base_ts + timedelta(minutes=3),
                    ),
                    AuditLog(
                        tenant_id=tid_a,
                        id=uuid4(),
                        actor_id="admin@alpha.example",
                        action="tenant.member.create",
                        details_json={"roles": ["analyst"]},
                        created_at=base_ts + timedelta(minutes=4),
                    ),
                    AuditLog(
                        tenant_id=tid_a,
                        id=uuid4(),
                        actor_id="bob@alpha.example",
                        action="session.memory.deny",
                        details_json={"reason": "owner_mismatch"},
                        created_at=base_ts + timedelta(minutes=5),
                    ),
                ]
            )

        async with _migration_tenant_session(tid_b) as sess_b:
            sess_b.add(
                Tenant(
                    tenant_id=tid_b,
                    id=tid_b,
                    slug=f"audit-b-{tid_b.hex[:8]}",
                    name="Audit Tenant B",
                    is_active=True,
                )
            )
            await sess_b.flush()
            sess_b.add(
                AuditLog(
                    tenant_id=tid_b,
                    id=uuid4(),
                    actor_id="eve@beta.example",
                    action="tenant.provision",
                    details_json={"source": "test"},
                    created_at=base_ts + timedelta(minutes=6),
                )
            )

        app = create_app(settings)
        admin_a = _mint_token(
            settings,
            tenant_id=tid_a,
            user_id="admin@alpha.example",
            roles=("admin",),
        )
        analyst_a = _mint_token(
            settings,
            tenant_id=tid_a,
            user_id="alice@alpha.example",
            roles=("analyst",),
        )
        admin_b = _mint_token(
            settings,
            tenant_id=tid_b,
            user_id="admin@beta.example",
            roles=("admin",),
        )

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # Non-admin denied
            denied = await client.get(
                "/api/v1/audit-logs",
                headers={"Authorization": f"Bearer {analyst_a}"},
            )
            assert denied.status_code == 403

            # Tenant A sees strictly its 5 rows, ordered DESC
            all_a = await client.get(
                "/api/v1/audit-logs",
                headers={"Authorization": f"Bearer {admin_a}"},
                params={"limit": "2", "offset": "0"},
            )
            assert all_a.status_code == 200
            payload_a = all_a.json()
            assert payload_a["total"] == 5
            assert payload_a["has_more"] is True
            assert [item["action"] for item in payload_a["items"]] == [
                "session.memory.deny",
                "tenant.member.create",
            ]
            assert all(item["tenant_id"] == str(tid_a) for item in payload_a["items"])

            # Category filters
            expected_categories = {
                "authz": ["retrieval.authz.deny"],
                "pii": ["document.page.render_unredacted"],
                "documents": ["document.upload.queued"],
                "tenant": ["tenant.member.create"],
                "sessions": ["session.memory.deny"],
            }
            for cat, expected_actions in expected_categories.items():
                r_cat = await client.get(
                    "/api/v1/audit-logs",
                    headers={"Authorization": f"Bearer {admin_a}"},
                    params={"category": cat},
                )
                assert r_cat.status_code == 200
                assert [i["action"] for i in r_cat.json()["items"]] == expected_actions

            # Combined actor + document + time window + action_prefix
            r_filtered = await client.get(
                "/api/v1/audit-logs",
                headers={"Authorization": f"Bearer {admin_a}"},
                params={
                    "actor_id": "alice@alpha.example",
                    "document_id": str(doc_a),
                    "action_prefix": "document.",
                    "since": (base_ts + timedelta(minutes=2)).isoformat(),
                    "until": (base_ts + timedelta(minutes=3)).isoformat(),
                },
            )
            assert r_filtered.status_code == 200
            assert [i["action"] for i in r_filtered.json()["items"]] == [
                "document.upload.queued",
                "document.page.render_unredacted",
            ]

            # Tenant B sees zero Tenant A entries (FORCE RLS)
            all_b = await client.get(
                "/api/v1/audit-logs",
                headers={"Authorization": f"Bearer {admin_b}"},
            )
            assert all_b.status_code == 200
            payload_b = all_b.json()
            assert payload_b["total"] == 1
            assert payload_b["has_more"] is False
            assert payload_b["items"][0]["action"] == "tenant.provision"
            assert payload_b["items"][0]["tenant_id"] == str(tid_b)
    finally:
        for tid in (tid_a, tid_b):
            async with _migration_tenant_session(tid) as cleanup:
                await cleanup.execute(delete(AuditLog).where(AuditLog.tenant_id == tid))
                await cleanup.execute(delete(Document).where(Document.tenant_id == tid))
                await cleanup.execute(delete(Tenant).where(Tenant.tenant_id == tid))
        await dispose_runtime_engine()
