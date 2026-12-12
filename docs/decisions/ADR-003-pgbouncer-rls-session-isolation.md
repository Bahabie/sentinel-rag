# ADR-003: PgBouncer Transaction Pooling with Two-Step Verified Transaction-Local RLS Binding

- **Status**: Accepted
- **Date**: 2026-12-12
- **Last verified**: 2026-12-12
- **Decision-makers**: Sentinel RAG Distributed Systems & Security Engineering
- **Drift triggers**:
  - Any workload requires PostgreSQL session-pinned features (`LISTEN/NOTIFY`, advisory session locks, or temporary tables across transactions), requiring a dedicated direct non-pooled internal channel separate from `app_user`.
  - Two-statement `set_config` + `current_setting` verification overhead exceeds 1.5 ms p95 under >2,000 RPS (triggers evaluating pipelined transaction-block verification while preserving explicit `BEGIN` enforcement).
  - Migration to a cloud-managed proxy (e.g., AWS RDS Proxy or AlloyDB Auth Proxy) alters prepared-statement or GUC pinning semantics.

## Y-Statement Summary

In the context of high-concurrency async FastAPI and worker services connecting to an RLS-protected PostgreSQL 17 database, facing connection exhaustion from direct connections and cross-tenant session-variable bleed under connection pooling, we decided for **PgBouncer in `transaction` pooling mode authenticating exclusively as `app_user` (`NOSUPERUSER NOBYPASSRLS`) paired with explicit `BEGIN ... COMMIT` transactions executing parameterized `SELECT set_config('app.tenant_id', $1, true)` followed by a separate `current_setting` verification round-trip and `NullPool` + disabled asyncpg statement caching**, to achieve **high connection multiplexing with zero cross-tenant GUC leakage or prepared-statement collisions**, accepting **two lightweight metadata statements per transaction checkout and no client-side prepared statement cache**.

## Context and Problem Statement

Combining connection pooling with PostgreSQL Row-Level Security introduces two subtle failure modes that have caused real-world multi-tenant data breaches:
1. **Stale session GUCs (`SET app.tenant_id = ...`)**: Under PgBouncer `transaction` pooling, physical PostgreSQL backend connections are reassigned between clients at every transaction boundary without running `DISCARD ALL`. Any session-scoped `SET` (`is_local = false`) persists onto the next tenant's transaction if that tenant fails to overwrite it.
2. **Autocommit `SET LOCAL` silent no-op**: Executing `SET LOCAL` or `set_config(..., true)` outside an explicit `BEGIN ... COMMIT` block runs in its own implicit single-statement transaction, immediately commits, and resets `app.tenant_id` to `''` before the actual query executes on a potentially different pooled backend connection.
3. **Prepared statement collisions in `asyncpg`**: `asyncpg` caches server-side prepared statements (`__asyncpg_stmt_N__`) per connection by default, causing `DuplicatePreparedStatementError` or `InvalidSQLStatementNameError` when PgBouncer swaps physical backends between transactions.

## Decision Drivers

- **Zero cross-tenant GUC persistence**: Tenant context must automatically vanish the instant a transaction commits or rolls back, even on unhandled exceptions or worker crashes.
- **Deterministic detection of missing `BEGIN` blocks**: Accidental autocommit usage must fail closed immediately rather than silently returning empty sets or stale state.
- **Strict DDL/DML role boundary at the pooler**: PgBouncer itself must refuse authentication for `postgres` or `migration_owner`.
- **Async concurrency stability**: Zero `asyncpg` prepared-statement errors under high concurrency.

## Considered Options

### Option 1: PgBouncer `transaction` Mode + Explicit Transaction `set_config(..., true)` + Two-Step Verification *(Chosen)*
- **Pros**:
  - Multiplexes hundreds of async FastAPI/worker coroutines onto a compact PostgreSQL backend pool (`DEFAULT_POOL_SIZE=10`).
  - `SELECT set_config('app.tenant_id', $1, true)` binds `app.tenant_id` using bound protocol parameters (zero SQL injection surface) with `is_local = true`, guaranteeing PostgreSQL clears the GUC automatically on `COMMIT` or `ROLLBACK`.
  - Executing `SELECT current_setting('app.tenant_id', true), current_user, rolsuper, rolbypassrls` as a **second, separate statement** inside `async with session.begin():` proves both that `BEGIN` is open across statements in PgBouncer and that the active role is `app_user` (`NOSUPERUSER NOBYPASSRLS`).
  - Configuring SQLAlchemy with `poolclass=NullPool` and `connect_args={"statement_cache_size": 0, "prepared_statement_cache_size": 0}` delegates pooling cleanly to PgBouncer and prevents prepared-statement collisions.
- **Cons**:
  - Disables client-side `asyncpg` prepared-statement caching (~0.1–0.3 ms parse overhead per SQL statement, negligible relative to vector/LLM latency).
  - Requires explicit transactions for all tenant-scoped reads as well as writes.

### Option 2: PgBouncer `session` Pooling Mode with Session-Level `SET` / `RESET`
- **Pros**: Supports session-level prepared statements and `SET` variables across autocommit queries.
- **Cons**: Rejected because `session` mode pins one PostgreSQL backend process per connected client (defeating async connection multiplexing) and any missed `RESET` on error paths leaks active tenant identity to the next pool consumer.

### Option 3: SQLAlchemy QueuePool Direct to PostgreSQL Without PgBouncer
- **Pros**: One fewer infrastructure container; supports `asyncpg` prepared-statement cache.
- **Cons**: Rejected because horizontal scaling across multiple FastAPI replicas and Hatchet worker pods rapidly exhausts PostgreSQL `max_connections` (`N_pods * pool_size`), forcingPgBouncer retrofits later when session-dependent assumptions have already crept into application code.

## Decision Outcome

1. **Pooler Configuration**: Deploy `edoburu/pgbouncer:v1.24.1-p1` on `:6432` with `POOL_MODE=transaction`, `AUTH_TYPE=scram-sha-256`, and `DB_USER=app_user` so only `app_user` can authenticate through the pooler. Alembic migrations connect directly to PostgreSQL (`:5432`) as `migration_owner`.
2. **Session Dependency Contract (`backend/app/db/session.py`)**:
   - Use `NullPool` and `statement_cache_size=0` / `prepared_statement_cache_size=0`.
   - Open the session and call `await session.begin()` explicitly (not `async with session.begin():`), with an `after_begin` guard that raises `TenantIsolationError` if a new top-level transaction starts after a mid-request `commit()`/`rollback()`; savepoints via `session.begin_nested()` remain allowed.
   - Statement 1: `SELECT set_config('app.tenant_id', :tenant_id, true)` (parameterized; reject nil UUID).
   - Statement 2: Query `current_setting('app.tenant_id', true)`, `pg_roles` privileges, and `tenants.is_active`; abort transaction immediately if `active_tenant != str(tenant_id)`, `db_role != expected_app_db_user`, `rolsuper`, `rolbypassrls`, or the tenant is missing/suspended (`InactiveTenantError`).
3. **Continuous Verification**: `backend/tests/test_rls_isolation.py` runs 40 concurrent interleaved Tenant A, Tenant B, and unset-context transactions over PgBouncer's 10-connection pool on every CI run.

## Consequences

- **Security**: Guarantees transaction-scoped lifetime for `app.tenant_id`, blocks superuser/owner connections at the pooler boundary, and fails closed if any code path drops `BEGIN`.
- **Cost**: Allows small PostgreSQL instance sizes (`max_connections=100`) to serve dozens of horizontally scaled API and worker replicas without memory bloat from idle Postgres backends.
- **Operations**: Developers must obtain database sessions exclusively through `get_tenant_db_session()` / `tenant_scoped_session()`, enforced by code review and `security-audit`.
