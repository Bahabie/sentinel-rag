"""PgBouncer-safe async SQLAlchemy session dependency enforcing PostgreSQL RLS."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import UUID

from sqlalchemy import event, text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import Session, SessionTransaction
from sqlalchemy.pool import NullPool

from backend.app.core.config import Settings, get_settings
from backend.app.security.context import NIL_UUID, _tenant_context_var, get_tenant_context


class TenantIsolationError(RuntimeError):
    """Raised when database role or transaction-local tenant binding violates zero trust."""


class InactiveTenantError(TenantIsolationError):
    """Raised when the bound tenant_id does not exist in tenants or has is_active = false."""


_runtime_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def create_runtime_engine(settings: Settings) -> AsyncEngine:
    """Create NullPool asyncpg engine compatible with PgBouncer transaction pooling."""
    return create_async_engine(
        settings.database_url,
        poolclass=NullPool,
        connect_args={
            "statement_cache_size": 0,
            "prepared_statement_cache_size": 0,
        },
    )


def get_runtime_engine() -> AsyncEngine:
    """Return initialized runtime AsyncEngine bound to PgBouncer."""
    global _runtime_engine
    if _runtime_engine is None:
        _runtime_engine = create_runtime_engine(get_settings())
    return _runtime_engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Return runtime async_sessionmaker."""
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(
            bind=get_runtime_engine(),
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return _session_factory


async def dispose_runtime_engine() -> None:
    """Dispose runtime engine and reset cached session factory."""
    global _runtime_engine, _session_factory
    if _runtime_engine is not None:
        await _runtime_engine.dispose()
    _runtime_engine = None
    _session_factory = None


async def bind_and_verify_tenant_session(
    session: AsyncSession,
    tenant_id: UUID,
    expected_db_user: str,
    *,
    actor_user_id: str | None = None,
    require_member_record: bool = False,
) -> None:
    """Set transaction-local app.tenant_id and verify active tenant, GUC, and least-privilege role.

    Executes set_config and current_setting + active-tenant check in two separate round-trips
    inside an explicit transaction so missing BEGIN blocks or suspended tenants fail closed.
    """
    if tenant_id == NIL_UUID:
        raise TenantIsolationError("Nil UUID cannot be bound to app.tenant_id.")
    if not session.in_transaction():
        raise TenantIsolationError(
            "Tenant context must be bound inside an explicit database transaction."
        )

    tenant_id_str = str(tenant_id)
    await session.execute(
        text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
        {"tenant_id": tenant_id_str},
    )

    verification = await session.execute(
        text(
            "SELECT "
            "current_setting('app.tenant_id', true) AS active_tenant, "
            "current_user AS db_role, "
            "rolsuper AS is_superuser, "
            "rolbypassrls AS can_bypass_rls, "
            "EXISTS ("
            "    SELECT 1 FROM public.tenants t "
            "    WHERE t.tenant_id = :tenant_uuid "
            "      AND t.id = :tenant_uuid "
            "      AND t.is_active = true"
            ") AS tenant_is_active, "
            "("
            "    SELECT m.status FROM public.tenant_members m "
            "    WHERE m.tenant_id = :tenant_uuid "
            "      AND m.user_id = :actor_user_id"
            ") AS member_status "
            "FROM pg_roles "
            "WHERE rolname = current_user"
        ),
        {"tenant_uuid": tenant_id, "actor_user_id": actor_user_id or ""},
    )
    row = verification.one()

    if bool(row.is_superuser) or bool(row.can_bypass_rls):
        raise TenantIsolationError(
            f"Runtime DB role {row.db_role!r} holds forbidden SUPERUSER or BYPASSRLS privilege."
        )
    if str(row.db_role) != expected_db_user:
        raise TenantIsolationError(
            f"Unexpected runtime DB role {row.db_role!r}; expected {expected_db_user!r}."
        )
    if str(row.active_tenant) != tenant_id_str:
        raise TenantIsolationError(
            "Active PostgreSQL app.tenant_id did not persist across transaction statements."
        )
    if not bool(row.tenant_is_active):
        raise InactiveTenantError(
            f"Tenant {tenant_id_str} is not provisioned or is currently suspended."
        )
    if actor_user_id is not None:
        if row.member_status == "suspended":
            raise InactiveTenantError("Member access is suspended for this tenant.")
        if row.member_status is None and require_member_record:
            raise InactiveTenantError("Caller is not an active member of this tenant.")


@asynccontextmanager
async def tenant_scoped_session(
    tenant_id: UUID,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
    expected_db_user: str | None = None,
    *,
    actor_user_id: str | None = None,
    require_member_record: bool | None = None,
) -> AsyncIterator[AsyncSession]:
    """Open an explicit transaction, bind and verify app.tenant_id, and yield AsyncSession."""
    settings = get_settings()
    factory = session_factory or get_session_factory()
    target_user = (
        expected_db_user if expected_db_user is not None else settings.expected_app_db_user
    )
    resolved_actor_id = actor_user_id
    if resolved_actor_id is None:
        active_ctx = _tenant_context_var.get()
        if active_ctx is not None and active_ctx.tenant_id == tenant_id:
            resolved_actor_id = active_ctx.user_id
    effective_require_member = (
        require_member_record
        if require_member_record is not None
        else settings.tenant_require_member_record
    )

    async with factory() as session:
        root_transaction_started = False

        def _forbid_subsequent_top_level_begin(
            _sync_session: Session,
            transaction: SessionTransaction,
            _connection: Connection,
        ) -> None:
            nonlocal root_transaction_started
            if transaction.nested:
                return
            if root_transaction_started:
                raise TenantIsolationError(
                    "Subsequent top-level transaction started after mid-request "
                    "commit()/rollback() inside tenant_scoped_session, dropping "
                    "transaction-local app.tenant_id under PgBouncer; use "
                    "session.begin_nested() savepoints instead."
                )
            root_transaction_started = True

        event.listen(session.sync_session, "after_begin", _forbid_subsequent_top_level_begin)
        try:
            # Explicit begin/commit/rollback (not `async with session.begin()`) so a caller's
            # mid-request commit()/rollback() followed by further queries reaches the
            # after_begin guard and fails closed with TenantIsolationError, instead of being
            # masked by SQLAlchemy's generic closed-context-manager InvalidRequestError.
            await session.begin()
            await bind_and_verify_tenant_session(
                session=session,
                tenant_id=tenant_id,
                expected_db_user=target_user,
                actor_user_id=resolved_actor_id,
                require_member_record=effective_require_member,
            )
            try:
                yield session
            except BaseException:
                await session.rollback()
                raise
            if session.in_transaction():
                await session.commit()
        finally:
            event.remove(session.sync_session, "after_begin", _forbid_subsequent_top_level_begin)


async def get_tenant_db_session() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency yielding an RLS-bound transaction session for the JWT tenant."""
    ctx = get_tenant_context()
    async with tenant_scoped_session(tenant_id=ctx.tenant_id) as session:
        yield session
