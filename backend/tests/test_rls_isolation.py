"""Zero-trust JWT middleware and PgBouncer PostgreSQL 17 RLS isolation tests.

Integration tests execute directly against PgBouncer (transaction pooling mode) as the
least-privilege app_user role to verify fail-closed tenant isolation, append-only audit logs,
read-only tenant directory enforcement, active-tenant gating, and mid-request transaction
guards across concurrent pooled connections.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import jwt
import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr, ValidationError
from sqlalchemy import delete, insert, select, text, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import DBAPIError, IntegrityError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from backend.app.core.config import Settings, get_settings
from backend.app.db.models import AuditLog, Document, Tenant
from backend.app.db.session import (
    InactiveTenantError,
    TenantIsolationError,
    dispose_runtime_engine,
    get_session_factory,
    tenant_scoped_session,
)
from backend.app.main import create_app
from backend.app.security.context import NIL_UUID, TenantContextError, get_tenant_context


def _mint_jwt(
    settings: Settings,
    *,
    tenant_id: str | int | None,
    user_id: str | None = "user-falcon-01",
    sub: str | None = None,
    roles: Any = ("reader", "analyst"),
    expires_delta: timedelta = timedelta(minutes=15),
    secret_override: str | None = None,
    algorithm_override: str | None = None,
) -> str:
    """Create a signed test JWT for middleware verification tests."""
    now = datetime.now(tz=UTC)
    payload: dict[str, Any] = {
        "iat": int(now.timestamp()),
        "exp": int((now + expires_delta).timestamp()),
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "roles": list(roles) if isinstance(roles, tuple) else roles,
    }
    if user_id is not None:
        payload["user_id"] = user_id
    if sub is not None:
        payload["sub"] = sub
    if tenant_id is not None:
        payload["tenant_id"] = tenant_id
    return jwt.encode(
        payload,
        secret_override or settings.require_jwt_secret_key(),
        algorithm=algorithm_override or settings.jwt_algorithm,
    )


@asynccontextmanager
async def _migration_tenant_session(tenant_id: UUID) -> AsyncIterator[AsyncSession]:
    """Open an explicit transaction as migration_owner bound to app.tenant_id for test setup."""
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


@pytest.fixture
async def seeded_tenants() -> AsyncIterator[dict[str, UUID]]:
    """Provision Tenant A (FALCON) & Tenant B (ORION) via migration_owner and seed via PgBouncer."""
    await dispose_runtime_engine()
    tenant_a_id = uuid4()
    tenant_b_id = uuid4()
    doc_a_id = uuid4()
    doc_b_id = uuid4()
    audit_a_id = uuid4()
    audit_b_id = uuid4()

    # Tenant directory records are provisioned exclusively by migration/admin role
    async with _migration_tenant_session(tenant_a_id) as admin_a:
        admin_a.add(
            Tenant(
                tenant_id=tenant_a_id,
                id=tenant_a_id,
                slug=f"project-falcon-{tenant_a_id.hex[:8]}",
                name="Project Falcon",
                is_active=True,
            )
        )

    async with _migration_tenant_session(tenant_b_id) as admin_b:
        admin_b.add(
            Tenant(
                tenant_id=tenant_b_id,
                id=tenant_b_id,
                slug=f"project-orion-{tenant_b_id.hex[:8]}",
                name="Project Orion",
                is_active=True,
            )
        )

    # Runtime documents and append-only audit logs are written via PgBouncer as app_user
    async with tenant_scoped_session(tenant_a_id) as session_a:
        session_a.add(
            Document(
                tenant_id=tenant_a_id,
                id=doc_a_id,
                title="PROJECT-FALCON Architecture Spec",
                source_uri="s3://falcon/spec.pdf",
                content_sha256="1" * 64,
                mime_type="application/pdf",
                status="ready",
                created_by="alice@falcon.example",
            )
        )
        await session_a.flush()
        session_a.add(
            AuditLog(
                tenant_id=tenant_a_id,
                id=audit_a_id,
                actor_id="alice@falcon.example",
                action="document.created",
                document_id=doc_a_id,
            )
        )

    async with tenant_scoped_session(tenant_b_id) as session_b:
        session_b.add(
            Document(
                tenant_id=tenant_b_id,
                id=doc_b_id,
                title="PROJECT-ORION Threat Model",
                source_uri="s3://orion/threat-model.pdf",
                content_sha256="2" * 64,
                mime_type="application/pdf",
                status="ready",
                created_by="bob@orion.example",
            )
        )
        await session_b.flush()
        session_b.add(
            AuditLog(
                tenant_id=tenant_b_id,
                id=audit_b_id,
                actor_id="bob@orion.example",
                action="document.created",
                document_id=doc_b_id,
            )
        )

    ids = {
        "tenant_a": tenant_a_id,
        "tenant_b": tenant_b_id,
        "doc_a": doc_a_id,
        "doc_b": doc_b_id,
        "audit_a": audit_a_id,
        "audit_b": audit_b_id,
    }
    try:
        yield ids
    finally:
        for tid in (tenant_a_id, tenant_b_id):
            async with _migration_tenant_session(tid) as cleanup_session:
                await cleanup_session.execute(delete(AuditLog).where(AuditLog.tenant_id == tid))
                await cleanup_session.execute(
                    update(Document).where(Document.tenant_id == tid).values(parent_id=None)
                )
                await cleanup_session.execute(delete(Document).where(Document.tenant_id == tid))
                await cleanup_session.execute(delete(Tenant).where(Tenant.tenant_id == tid))
        await dispose_runtime_engine()


async def test_jwt_middleware_rejects_unauthenticated_and_malformed_tokens() -> None:
    """Middleware must fail closed (401) on missing, expired, alg=none, or invalid claims."""
    settings = get_settings()
    app = create_app()
    valid_tid = str(uuid4())

    expired_token = _mint_jwt(
        settings,
        tenant_id=valid_tid,
        expires_delta=timedelta(minutes=-5),
    )
    wrong_sig_token = _mint_jwt(
        settings,
        tenant_id=valid_tid,
        secret_override="wrong-secret-key-that-is-at-least-32-bytes-long!!",
    )
    nil_uuid_token = _mint_jwt(settings, tenant_id=str(NIL_UUID))
    non_uuid_token = _mint_jwt(settings, tenant_id="not-a-uuid")
    bad_roles_token = _mint_jwt(settings, tenant_id=valid_tid, roles="admin")
    alg_none_token = jwt.encode(
        {
            "iat": int(datetime.now(tz=UTC).timestamp()),
            "exp": int((datetime.now(tz=UTC) + timedelta(minutes=10)).timestamp()),
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "tenant_id": valid_tid,
            "user_id": "attacker",
            "roles": ["admin"],
        },
        key="",
        algorithm="none",
    )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        health_resp = await client.get("/healthz")
        assert health_resp.status_code == 200
        assert health_resp.json() == {"status": "ok"}

        no_header_resp = await client.get("/api/v1/context")
        assert no_header_resp.status_code == 401
        assert no_header_resp.headers.get("www-authenticate") == "Bearer"

        for bad_token in (
            expired_token,
            wrong_sig_token,
            nil_uuid_token,
            non_uuid_token,
            bad_roles_token,
            alg_none_token,
        ):
            resp = await client.get(
                "/api/v1/context",
                headers={"Authorization": f"Bearer {bad_token}"},
            )
            assert resp.status_code == 401

    with pytest.raises(TenantContextError):
        get_tenant_context()


async def test_jwt_middleware_binds_strictly_from_jwt_and_resets_contextvar() -> None:
    """Middleware must ignore forged query/header tenant_ids and reset ContextVar on exit."""
    settings = get_settings()
    app = create_app()
    jwt_tenant = uuid4()
    forged_tenant = uuid4()
    token = _mint_jwt(
        settings,
        tenant_id=str(jwt_tenant),
        user_id="svc-user-42",
        roles=("editor", "reviewer"),
    )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        resp = await client.get(
            f"/api/v1/context?tenant_id={forged_tenant}",
            headers={
                "Authorization": f"Bearer {token}",
                "X-Tenant-ID": str(forged_tenant),
            },
        )
        assert resp.status_code == 200
        assert resp.json() == {
            "tenant_id": str(jwt_tenant),
            "user_id": "svc-user-42",
            "roles": ["editor", "reviewer"],
        }

    with pytest.raises(TenantContextError):
        get_tenant_context()


async def test_unset_tenant_context_fails_closed_via_pgbouncer(
    seeded_tenants: dict[str, UUID],
) -> None:
    """Queries through PgBouncer as app_user without app.tenant_id set must return zero rows."""
    assert seeded_tenants["tenant_a"] != seeded_tenants["tenant_b"]
    factory = get_session_factory()

    async with factory() as session, session.begin():
        role_row = (
            await session.execute(
                text(
                    "SELECT current_user AS usr, rolsuper, rolbypassrls "
                    "FROM pg_roles WHERE rolname = current_user"
                )
            )
        ).one()
        assert role_row.usr == "app_user"
        assert role_row.rolsuper is False
        assert role_row.rolbypassrls is False

        assert (await session.scalars(select(Tenant))).all() == []
        assert (await session.scalars(select(Document))).all() == []
        assert (await session.scalars(select(AuditLog))).all() == []

        await session.execute(text("SELECT set_config('app.tenant_id', '', true)"))
        assert (await session.scalars(select(Document))).all() == []

    # Attempting INSERT into documents without app.tenant_id set must fail closed via RLS WITH CHECK
    async with factory() as session:
        with pytest.raises(DBAPIError):
            async with session.begin():
                session.add(
                    Document(
                        tenant_id=seeded_tenants["tenant_a"],
                        id=uuid4(),
                        title="Unscoped Insert Attempt",
                        source_uri="s3://falcon/unscoped.pdf",
                        content_sha256="a" * 64,
                        mime_type="application/pdf",
                        status="pending",
                        created_by="mallory@falcon.example",
                    )
                )
                await session.flush()


async def test_cross_tenant_crud_isolation_and_intra_tenant_dedup(
    seeded_tenants: dict[str, UUID],
) -> None:
    """Tenant A and Tenant B cannot read, update, delete, or forge each other's rows."""
    tenant_a = seeded_tenants["tenant_a"]
    tenant_b = seeded_tenants["tenant_b"]
    doc_a = seeded_tenants["doc_a"]
    doc_b = seeded_tenants["doc_b"]
    audit_b = seeded_tenants["audit_b"]
    shared_sha256 = "f" * 64

    async with tenant_scoped_session(tenant_a) as session_a:
        visible_tenants = (await session_a.scalars(select(Tenant.id))).all()
        assert visible_tenants == [tenant_a]

        visible_docs = (await session_a.scalars(select(Document.id))).all()
        assert visible_docs == [doc_a]

        cross_doc = await session_a.scalar(select(Document).where(Document.id == doc_b))
        assert cross_doc is None

        cross_audit = await session_a.scalar(select(AuditLog).where(AuditLog.id == audit_b))
        assert cross_audit is None

        upd_result = await session_a.execute(
            update(Document).where(Document.id == doc_b).values(title="TAMPERED")
        )
        assert isinstance(upd_result, CursorResult)
        assert upd_result.rowcount == 0

        del_doc_result = await session_a.execute(delete(Document).where(Document.id == doc_b))
        assert isinstance(del_doc_result, CursorResult)
        assert del_doc_result.rowcount == 0

        # Intra-tenant SHA-256 uniqueness: Tenant A inserts shared_sha256
        session_a.add(
            Document(
                tenant_id=tenant_a,
                id=uuid4(),
                title="Shared Digest In Tenant A",
                source_uri="s3://falcon/shared.pdf",
                content_sha256=shared_sha256,
                mime_type="application/pdf",
                status="ready",
                created_by="alice@falcon.example",
            )
        )

    # Tenant B's row must remain completely unmodified, and Tenant B can store identical SHA-256
    async with tenant_scoped_session(tenant_b) as session_b:
        intact_doc_b = await session_b.scalar(select(Document).where(Document.id == doc_b))
        assert intact_doc_b is not None
        assert intact_doc_b.title == "PROJECT-ORION Threat Model"

        intact_audit_b = await session_b.scalar(select(AuditLog).where(AuditLog.id == audit_b))
        assert intact_audit_b is not None

        session_b.add(
            Document(
                tenant_id=tenant_b,
                id=uuid4(),
                title="Shared Digest In Tenant B",
                source_uri="s3://orion/shared.pdf",
                content_sha256=shared_sha256,
                mime_type="application/pdf",
                status="ready",
                created_by="bob@orion.example",
            )
        )

    # Duplicate SHA-256 within the SAME tenant must be rejected
    with pytest.raises(IntegrityError):
        async with tenant_scoped_session(tenant_a) as session_a_dup:
            session_a_dup.add(
                Document(
                    tenant_id=tenant_a,
                    id=uuid4(),
                    title="Duplicate Within Tenant A",
                    source_uri="s3://falcon/dup.pdf",
                    content_sha256=shared_sha256,
                    mime_type="application/pdf",
                    status="pending",
                    created_by="alice@falcon.example",
                )
            )
            await session_a_dup.flush()

    # Forging Tenant B's tenant_id inside Tenant A's RLS transaction must fail closed
    with pytest.raises(DBAPIError):
        async with tenant_scoped_session(tenant_a) as session_a_forge:
            session_a_forge.add(
                Document(
                    tenant_id=tenant_b,
                    id=uuid4(),
                    title="Cross-Tenant Forged Row",
                    source_uri="s3://orion/forged.pdf",
                    content_sha256="9" * 64,
                    mime_type="application/pdf",
                    status="pending",
                    created_by="mallory@falcon.example",
                )
            )
            await session_a_forge.flush()


async def test_composite_foreign_keys_reject_cross_tenant_references(
    seeded_tenants: dict[str, UUID],
) -> None:
    """Composite (tenant_id, ref_id) FKs and self-parent checks must enforce lineage integrity."""
    tenant_a = seeded_tenants["tenant_a"]
    doc_a = seeded_tenants["doc_a"]
    doc_b = seeded_tenants["doc_b"]

    # AuditLog in Tenant A referencing Tenant B's document_id -> rejected by composite FK
    with pytest.raises(IntegrityError):
        async with tenant_scoped_session(tenant_a) as session_a:
            session_a.add(
                AuditLog(
                    tenant_id=tenant_a,
                    id=uuid4(),
                    actor_id="alice@falcon.example",
                    action="document.cross_tenant_ref_attempt",
                    document_id=doc_b,
                )
            )
            await session_a.flush()

    # Child Document in Tenant A referencing Tenant B's parent_id -> rejected by composite FK
    with pytest.raises(IntegrityError):
        async with tenant_scoped_session(tenant_a) as session_a:
            session_a.add(
                Document(
                    tenant_id=tenant_a,
                    id=uuid4(),
                    parent_id=doc_b,
                    title="Cross-Tenant Parent Attempt",
                    source_uri="s3://falcon/child-bad.pdf",
                    content_sha256="c" * 64,
                    mime_type="application/pdf",
                    status="pending",
                    created_by="alice@falcon.example",
                )
            )
            await session_a.flush()

    # Document referencing itself as parent_id -> rejected by ck_documents_no_self_parent
    self_doc_id = uuid4()
    with pytest.raises(IntegrityError):
        async with tenant_scoped_session(tenant_a) as session_a:
            session_a.add(
                Document(
                    tenant_id=tenant_a,
                    id=self_doc_id,
                    parent_id=self_doc_id,
                    title="Self-Cycle Document",
                    source_uri="s3://falcon/self-cycle.pdf",
                    content_sha256="e" * 64,
                    mime_type="application/pdf",
                    status="pending",
                    created_by="alice@falcon.example",
                )
            )
            await session_a.flush()

    # Valid intra-tenant composite FK references succeed
    async with tenant_scoped_session(tenant_a) as session_a:
        child_doc_id = uuid4()
        session_a.add(
            Document(
                tenant_id=tenant_a,
                id=child_doc_id,
                parent_id=doc_a,
                title="Valid Intra-Tenant Child Doc",
                source_uri="s3://falcon/child-ok.pdf",
                content_sha256="d" * 64,
                mime_type="application/pdf",
                status="ready",
                created_by="alice@falcon.example",
            )
        )
        await session_a.flush()
        session_a.add(
            AuditLog(
                tenant_id=tenant_a,
                id=uuid4(),
                actor_id="alice@falcon.example",
                action="document.child_linked",
                document_id=child_doc_id,
            )
        )


async def test_concurrent_pgbouncer_pooled_connections_isolate_tenants(
    seeded_tenants: dict[str, UUID],
) -> None:
    """Concurrent interleaved tasks across PgBouncer's transaction pool must never leak state."""
    tenant_a = seeded_tenants["tenant_a"]
    tenant_b = seeded_tenants["tenant_b"]
    factory = get_session_factory()

    pids_tenant_a: set[int] = set()
    pids_tenant_b: set[int] = set()

    async def _worker_tenant(tid: UUID, expected_prefix: str, pid_sink: set[int], idx: int) -> None:
        async with tenant_scoped_session(tid) as session:
            pid = int((await session.execute(text("SELECT pg_backend_pid()"))).scalar_one())
            pid_sink.add(pid)
            await asyncio.sleep(0.01)

            docs = (await session.scalars(select(Document))).all()
            assert len(docs) >= 1
            assert all(d.tenant_id == tid for d in docs)
            assert any(d.title.startswith(expected_prefix) for d in docs)

            session.add(
                AuditLog(
                    tenant_id=tid,
                    id=uuid4(),
                    actor_id=f"concurrent-worker-{idx}",
                    action="document.read",
                    document_id=docs[0].id,
                )
            )

    async def _worker_unset() -> None:
        async with factory() as session, session.begin():
            active_setting = (
                await session.execute(text("SELECT current_setting('app.tenant_id', true)"))
            ).scalar_one_or_none()
            assert active_setting in (None, "")
            docs = (await session.scalars(select(Document))).all()
            assert docs == []

    tasks = []
    for i in range(16):
        tasks.append(_worker_tenant(tenant_a, "PROJECT-FALCON", pids_tenant_a, i))
        tasks.append(_worker_tenant(tenant_b, "PROJECT-ORION", pids_tenant_b, i))
        if i % 2 == 0:
            tasks.append(_worker_unset())

    await asyncio.gather(*tasks)

    # Confirm PgBouncer multiplexed 40 transactions onto its bounded backend connection pool
    total_unique_backends = len(pids_tenant_a | pids_tenant_b)
    assert 1 <= total_unique_backends <= 10


async def test_fastapi_documents_route_enforces_end_to_end_jwt_rls(
    seeded_tenants: dict[str, UUID],
) -> None:
    """HTTP requests through FastAPI + JWT middleware + PgBouncer return only caller's rows."""
    settings = get_settings()
    app = create_app()
    tenant_a = seeded_tenants["tenant_a"]
    tenant_b = seeded_tenants["tenant_b"]

    token_a = _mint_jwt(
        settings,
        tenant_id=str(tenant_a),
        user_id="alice",
        roles=("admin", "analyst"),
    )
    token_b = _mint_jwt(
        settings,
        tenant_id=str(tenant_b),
        user_id="bob",
        roles=("admin", "analyst"),
    )
    non_admin_token_a = _mint_jwt(
        settings,
        tenant_id=str(tenant_a),
        user_id="alice-analyst",
        roles=("reader", "analyst"),
    )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        deny_bypass = await client.get(
            "/api/v1/documents?authorized_only=false",
            headers={"Authorization": f"Bearer {non_admin_token_a}"},
        )
        assert deny_bypass.status_code == 403

        resp_a = await client.get(
            f"/api/v1/documents?authorized_only=false&tenant_id={tenant_b}",
            headers={"Authorization": f"Bearer {token_a}"},
        )
        assert resp_a.status_code == 200
        docs_a = resp_a.json()
        assert len(docs_a) == 1
        assert docs_a[0]["tenant_id"] == str(tenant_a)
        assert docs_a[0]["title"] == "PROJECT-FALCON Architecture Spec"

        resp_b = await client.get(
            f"/api/v1/documents?authorized_only=false&tenant_id={tenant_a}",
            headers={"Authorization": f"Bearer {token_b}"},
        )
        assert resp_b.status_code == 200
        docs_b = resp_b.json()
        assert len(docs_b) == 1
        assert docs_b[0]["tenant_id"] == str(tenant_b)
        assert docs_b[0]["title"] == "PROJECT-ORION Threat Model"


async def test_audit_logs_append_only_rejects_update_and_delete_as_app_user(
    seeded_tenants: dict[str, UUID],
) -> None:
    """Runtime app_user can SELECT and INSERT audit_logs, but UPDATE and DELETE fail closed."""
    tenant_a = seeded_tenants["tenant_a"]
    audit_a = seeded_tenants["audit_a"]
    new_audit_id = uuid4()

    async with tenant_scoped_session(tenant_a) as session_a:
        session_a.add(
            AuditLog(
                tenant_id=tenant_a,
                id=new_audit_id,
                actor_id="alice@falcon.example",
                action="security.audit_verified",
            )
        )
        await session_a.flush()

        with pytest.raises(ProgrammingError, match="permission denied for table audit_logs"):
            async with session_a.begin_nested():
                await session_a.execute(
                    update(AuditLog)
                    .where(AuditLog.id == audit_a)
                    .values(action="tampered.audit_event")
                )

        with pytest.raises(ProgrammingError, match="permission denied for table audit_logs"):
            async with session_a.begin_nested():
                await session_a.execute(delete(AuditLog).where(AuditLog.id == audit_a))

    async with tenant_scoped_session(tenant_a) as verify_session:
        original = await verify_session.scalar(select(AuditLog).where(AuditLog.id == audit_a))
        appended = await verify_session.scalar(select(AuditLog).where(AuditLog.id == new_audit_id))
        assert original is not None and original.action == "document.created"
        assert appended is not None and appended.action == "security.audit_verified"


async def test_tenants_directory_read_only_rejects_insert_update_delete_as_app_user(
    seeded_tenants: dict[str, UUID],
) -> None:
    """Runtime app_user can SELECT its own Tenant row, but INSERT/UPDATE/DELETE fail closed."""
    tenant_a = seeded_tenants["tenant_a"]

    async with tenant_scoped_session(tenant_a) as session_a:
        tenant_row = await session_a.scalar(select(Tenant).where(Tenant.id == tenant_a))
        assert tenant_row is not None
        original_slug = tenant_row.slug

        with pytest.raises(ProgrammingError, match="permission denied for table tenants"):
            async with session_a.begin_nested():
                await session_a.execute(
                    update(Tenant).where(Tenant.id == tenant_a).values(slug="hijacked-slug")
                )

        with pytest.raises(ProgrammingError, match="permission denied for table tenants"):
            async with session_a.begin_nested():
                await session_a.execute(delete(Tenant).where(Tenant.id == tenant_a))

        with pytest.raises(ProgrammingError, match="permission denied for table tenants"):
            async with session_a.begin_nested():
                await session_a.execute(
                    insert(Tenant).values(
                        tenant_id=tenant_a,
                        id=tenant_a,
                        slug="duplicate-self-insert",
                        name="Forbidden Self Insert",
                    )
                )

    async with tenant_scoped_session(tenant_a) as verify_session:
        intact = await verify_session.scalar(select(Tenant).where(Tenant.id == tenant_a))
        assert intact is not None and intact.slug == original_slug

    # Even via migration_owner, documents/audit_logs FK to tenants blocks unprovisioned tenant_ids
    unprovisioned_tid = uuid4()
    with pytest.raises(IntegrityError):
        async with _migration_tenant_session(unprovisioned_tid) as admin_unprov:
            admin_unprov.add(
                Document(
                    tenant_id=unprovisioned_tid,
                    id=uuid4(),
                    title="Orphan Tenant Document",
                    source_uri="s3://orphan/doc.pdf",
                    content_sha256="7" * 64,
                    mime_type="application/pdf",
                    status="pending",
                    created_by="admin",
                )
            )
            await admin_unprov.flush()


async def test_suspended_and_unprovisioned_tenants_fail_closed(
    seeded_tenants: dict[str, UUID],
) -> None:
    """Suspended (is_active=false) or unprovisioned tenants fail closed in DB and HTTP layers."""
    assert seeded_tenants["tenant_a"] != NIL_UUID
    settings = get_settings()
    app = create_app()
    suspended_tid = uuid4()
    unprovisioned_tid = uuid4()

    async with _migration_tenant_session(suspended_tid) as admin_sess:
        admin_sess.add(
            Tenant(
                tenant_id=suspended_tid,
                id=suspended_tid,
                slug=f"suspended-{suspended_tid.hex[:8]}",
                name="Suspended Corp",
                is_active=False,
            )
        )

    try:
        with pytest.raises(InactiveTenantError):
            async with tenant_scoped_session(suspended_tid):
                pass

        with pytest.raises(InactiveTenantError):
            async with tenant_scoped_session(unprovisioned_tid):
                pass

        suspended_token = _mint_jwt(settings, tenant_id=str(suspended_tid), user_id="suspended-usr")
        unprov_token = _mint_jwt(settings, tenant_id=str(unprovisioned_tid), user_id="ghost-usr")

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp_susp = await client.get(
                "/api/v1/documents",
                headers={"Authorization": f"Bearer {suspended_token}"},
            )
            assert resp_susp.status_code == 403

            resp_unprov = await client.get(
                "/api/v1/documents",
                headers={"Authorization": f"Bearer {unprov_token}"},
            )
            assert resp_unprov.status_code == 403
    finally:
        async with _migration_tenant_session(suspended_tid) as cleanup_sess:
            await cleanup_sess.execute(delete(Tenant).where(Tenant.tenant_id == suspended_tid))


async def test_mid_request_commit_or_rollback_raises_tenant_isolation_error(
    seeded_tenants: dict[str, UUID],
) -> None:
    """Mid-request commit()/rollback() followed by a query must raise TenantIsolationError."""
    tenant_a = seeded_tenants["tenant_a"]

    # Nested savepoints remain inside the active RLS transaction and are permitted
    async with tenant_scoped_session(tenant_a) as session_nested:
        async with session_nested.begin_nested():
            docs = (await session_nested.scalars(select(Document))).all()
            assert len(docs) == 1

    # Top-level commit() drops transaction-local app.tenant_id; follow-up query must fail closed
    with pytest.raises(TenantIsolationError, match="session.begin_nested"):
        async with tenant_scoped_session(tenant_a) as session_commit:
            await session_commit.commit()
            await session_commit.scalars(select(Document))

    # Top-level rollback() likewise ends the RLS transaction; follow-up query must fail closed
    with pytest.raises(TenantIsolationError, match="session.begin_nested"):
        async with tenant_scoped_session(tenant_a) as session_rollback:
            await session_rollback.rollback()
            await session_rollback.scalars(select(Document))


async def test_jwt_rejects_empty_roles_conflicting_sub_and_zanzibar_wildcards() -> None:
    """Middleware and Settings enforce strict principal/role syntax, sub consistency, and keys."""
    settings = get_settings()
    app = create_app()
    valid_tid = str(uuid4())

    empty_roles_token = _mint_jwt(settings, tenant_id=valid_tid, roles=[])
    wildcard_role_token = _mint_jwt(settings, tenant_id=valid_tid, roles=["reader*"])
    conflicting_sub_token = _mint_jwt(
        settings,
        tenant_id=valid_tid,
        user_id="alice",
        sub="bob",
    )
    matching_sub_token = _mint_jwt(
        settings,
        tenant_id=valid_tid,
        user_id="alice@falcon.example",
        sub="alice@falcon.example",
    )

    invalid_principals = (
        "*",
        "user:*",
        "group:eng#member",
        "alice:admin",
        "alice/../../admin",
        "alice smith",
        "a" * 129,
    )
    bad_principal_tokens = [
        _mint_jwt(settings, tenant_id=valid_tid, user_id=bad_uid) for bad_uid in invalid_principals
    ]

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        for rejected_token in (
            empty_roles_token,
            wildcard_role_token,
            conflicting_sub_token,
            *bad_principal_tokens,
        ):
            resp = await client.get(
                "/api/v1/context",
                headers={"Authorization": f"Bearer {rejected_token}"},
            )
            assert resp.status_code == 401

        ok_resp = await client.get(
            "/api/v1/context",
            headers={"Authorization": f"Bearer {matching_sub_token}"},
        )
        assert ok_resp.status_code == 200
        assert ok_resp.json()["user_id"] == "alice@falcon.example"

    # Settings validation: RFC 7518 key lengths & production placeholder secret rejection
    with pytest.raises(ValidationError):
        Settings(
            environment="local",
            database_url=settings.database_url,
            migration_database_url=settings.migration_database_url,
            jwt_algorithm="HS384",
            jwt_secret_key="01234567" * 4,  # 32 bytes < 48 bytes required for HS384
        )

    with pytest.raises(ValidationError):
        Settings(
            environment="local",
            database_url=settings.database_url,
            migration_database_url=settings.migration_database_url,
            jwt_algorithm="HS512",
            jwt_secret_key="01234567" * 6,  # 48 bytes < 64 bytes required for HS512
        )

    with pytest.raises(ValidationError):
        Settings(
            environment="production",
            database_url=settings.database_url,
            migration_database_url=settings.migration_database_url,
            jwt_secret_key="local-dev-only-hs256-signing-key-minimum-32-bytes-long",
        )


async def test_documents_route_enforces_rbac_pagination_and_prod_disables_openapi(
    seeded_tenants: dict[str, UUID],
) -> None:
    """GET /api/v1/documents enforces read roles and pagination; production disables OpenAPI."""
    settings = get_settings()
    tenant_a = seeded_tenants["tenant_a"]

    # Seed two additional documents in Tenant A to verify deterministic bounded pagination
    async with tenant_scoped_session(tenant_a) as session_a:
        for idx in range(2):
            session_a.add(
                Document(
                    tenant_id=tenant_a,
                    id=uuid4(),
                    title=f"PROJECT-FALCON Addendum {idx}",
                    source_uri=f"s3://falcon/addendum-{idx}.pdf",
                    content_sha256=f"{idx + 3}" * 64,
                    mime_type="application/pdf",
                    status="ready",
                    created_by="alice@falcon.example",
                )
            )

    unauthorized_role_token = _mint_jwt(
        settings,
        tenant_id=str(tenant_a),
        user_id="billing-bot",
        roles=("billing_viewer",),
    )
    reader_token = _mint_jwt(
        settings,
        tenant_id=str(tenant_a),
        user_id="alice",
        roles=("reader",),
    )
    admin_token = _mint_jwt(
        settings,
        tenant_id=str(tenant_a),
        user_id="alice-admin",
        roles=("admin", "reader"),
    )

    app = create_app()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        forbidden_resp = await client.get(
            "/api/v1/documents",
            headers={"Authorization": f"Bearer {unauthorized_role_token}"},
        )
        assert forbidden_resp.status_code == 403

        non_admin_bypass_resp = await client.get(
            "/api/v1/documents?authorized_only=false",
            headers={"Authorization": f"Bearer {reader_token}"},
        )
        assert non_admin_bypass_resp.status_code == 403

        for invalid_query in ("limit=0", "limit=101", "offset=-1"):
            bad_page_resp = await client.get(
                f"/api/v1/documents?{invalid_query}",
                headers={"Authorization": f"Bearer {reader_token}"},
            )
            assert bad_page_resp.status_code == 422

        page_1 = await client.get(
            "/api/v1/documents?limit=2&offset=0&authorized_only=false",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        page_2 = await client.get(
            "/api/v1/documents?limit=2&offset=2&authorized_only=false",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert page_1.status_code == 200
        assert page_2.status_code == 200
        p1_ids = [d["id"] for d in page_1.json()]
        p2_ids = [d["id"] for d in page_2.json()]
        assert len(p1_ids) == 2
        assert len(p2_ids) == 1
        assert set(p1_ids).isdisjoint(set(p2_ids))

    # Production settings must disable /docs, /redoc, and /openapi.json
    prod_secret = "prod-only-ephemeral-test-signing-key-with-high-entropy-64-bytes!!"
    prod_settings = Settings(
        environment="production",
        enable_local_demo_routes=False,
        database_url=settings.database_url,
        migration_database_url=settings.migration_database_url,
        jwt_secret_key=prod_secret,
        jwt_algorithm="HS256",
        jwt_issuer=settings.jwt_issuer,
        jwt_audience=settings.jwt_audience,
        qdrant_url="https://qdrant.prod.sentinel.internal:6333",
        qdrant_api_key=SecretStr("prod-qdrant-api-key-with-strong-byte-entropy-48b!!"),
        embedding_local_files_only=True,
        openfga_api_url="https://openfga.prod.sentinel.internal:8080",
        openfga_api_token=SecretStr("prod-openfga-api-token-with-strong-entropy-48b!!"),
        openfga_store_id="01JFA000000000000000000001",
        openfga_model_id="01JFA000000000000000000002",
        redis_url=SecretStr(
            "rediss://:prod-redis-password-with-strong-entropy-48b!!@redis.prod.sentinel.internal:6379/0"
        ),
        cors_allowed_origins=("https://app.sentinel.internal",),
        pii_vault_encryption_key=None,
    )
    prod_token = _mint_jwt(
        prod_settings,
        tenant_id=str(tenant_a),
        user_id="alice",
        secret_override=prod_secret,
    )
    prod_app = create_app(prod_settings)
    prod_transport = ASGITransport(app=prod_app)
    async with AsyncClient(transport=prod_transport, base_url="http://testserver") as prod_client:
        for doc_path in ("/docs", "/redoc", "/openapi.json"):
            doc_resp = await prod_client.get(
                doc_path,
                headers={"Authorization": f"Bearer {prod_token}"},
            )
            assert doc_resp.status_code == 404
