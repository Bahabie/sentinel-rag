"""Alembic async migration runner using dedicated migration_owner credentials."""

import asyncio
from logging.config import fileConfig

from alembic import context
from sqlalchemy import pool, text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import create_async_engine

from backend.app.core.config import get_settings, quote_pg_identifier
from backend.app.db.models import Base

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """Run migrations in offline SQL generation mode."""
    settings = get_settings()
    context.configure(
        url=settings.migration_database_url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    """Execute migration steps inside active synchronous connection wrapper."""
    app_role_ident = quote_pg_identifier(get_settings().expected_app_db_user)
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()
        connection.execute(
            text(
                f"""
                DO $$
                BEGIN
                    IF to_regclass('public.alembic_version') IS NOT NULL THEN
                        REVOKE ALL ON TABLE public.alembic_version FROM PUBLIC;
                        REVOKE ALL ON TABLE public.alembic_version FROM {app_role_ident};
                    END IF;
                END
                $$;
                """
            )
        )


async def run_async_migrations() -> None:
    """Connect directly to PostgreSQL as migration_owner and apply DDL."""
    settings = get_settings()
    connectable = create_async_engine(
        settings.migration_database_url,
        poolclass=pool.NullPool,
    )
    async with connectable.begin() as connection:
        role_result = await connection.execute(
            text(
                "SELECT current_user AS active_role, rolsuper, rolbypassrls "
                "FROM pg_roles WHERE rolname = current_user"
            )
        )
        role_row = role_result.one()
        active_role = str(role_row.active_role)
        if (
            active_role == settings.expected_app_db_user
            or bool(role_row.rolsuper)
            or bool(role_row.rolbypassrls)
        ):
            msg = (
                f"Refusing to run Alembic migrations as role {active_role!r} "
                f"(rolsuper={bool(role_row.rolsuper)}, "
                f"rolbypassrls={bool(role_row.rolbypassrls)}); "
                "use the dedicated least-privilege migration_owner role."
            )
            raise RuntimeError(msg)
        await connection.run_sync(do_run_migrations)
    await connectable.dispose()


def run_migrations_online() -> None:
    """Run migrations in online async mode."""
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
