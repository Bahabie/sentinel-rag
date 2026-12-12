# Sentinel RAG

Zero-trust, multi-tenant Retrieval-Augmented Generation (RAG) platform engineered around defense-in-depth tenant isolation across PostgreSQL 17 Row-Level Security (RLS), PgBouncer transaction pooling, Qdrant tiered multitenancy, OpenFGA ReBAC, and RedisVL semantic caching.

## Current Status

| Phase | Scope | Status |
| :--- | :--- | :--- |
| **Phase 0** | Monorepo scaffold, scoped rules, verification skills, safety hooks | Completed |
| **Phase 1** | Zero-Trust Multi-Tenant Core (Pinned Docker stack, PgBouncer + Postgres 17 `FORCE RLS`, JWT ASGI middleware, RLS catalog audit, ADRs 001–003) | **Completed** |
| **Phase 2** | Ingestion & Visual Grounding (Hatchet DAGs, Docling `prov.bbox`, Presidio PII vault, Parent-Child + Contextual chunking, atomic version swap) | Planned |
| **Phase 3** | Hybrid Retrieval, Qdrant Tiered Multitenancy, OpenFGA `BatchCheck`, Reranking, RedisVL Cache & 6 Isolation Canaries | Planned |

## Phase 1 Architecture Highlights

- **Zero-Trust JWT Boundary (`backend/app/security/`)**: Pure-ASGI `ZeroTrustJWTMiddleware` extracts `tenant_id` (non-nil UUID), `user_id`, and `roles` strictly from signed JWT claims into an immutable request-scoped `ContextVar` and resets it in `finally:`. Request query parameters, headers (`X-Tenant-ID`), and bodies are never trusted for tenant identity.
- **Role-Separated PostgreSQL 17 `FORCE RLS` (`deploy/postgres/init/`, `backend/alembic/`)**:
  - `migration_owner` owns schema DDL directly on `:5432`.
  - `app_user` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`) is the sole role permitted through PgBouncer (`:6432`, `POOL_MODE=transaction`, `scram-sha-256`).
  - Core tables (`tenants`, `documents`, `audit_logs`) enforce composite `(tenant_id, id)` primary keys, composite `(tenant_id, ...)` unique and foreign keys, leading-`tenant_id` indexes, `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, and fail-closed `nullif(current_setting('app.tenant_id', true), '')::uuid` policies.
- **Verified Transaction-Local Binding (`backend/app/db/session.py`)**: Uses SQLAlchemy `NullPool` with `asyncpg` statement caching disabled (`statement_cache_size=0`), binds `SELECT set_config('app.tenant_id', :tenant_id, true)` inside an explicit `BEGIN ... COMMIT` transaction, and verifies `current_setting('app.tenant_id', true)` and `app_user` privileges in a separate statement round-trip before yielding the session.

## Repository Layout (Verified Phase 1)

```text
.
├── .agents/
│   ├── hooks.json                          # PreToolUse / PostToolUse safety & ruff hooks
│   ├── rules/                              # Scoped engineering & security rules
│   └── skills/rls-audit/check_rls.py       # Standalone pg_catalog RLS & role verifier
├── backend/
│   ├── alembic/                            # Async migration runner & 0001_initial_rls_core
│   ├── app/
│   │   ├── api/routes.py                   # /healthz, /api/v1/context, /api/v1/documents
│   │   ├── core/config.py                  # Validated environment settings
│   │   ├── db/{models.py,session.py}       # Composite-key ORM models & PgBouncer RLS session
│   │   ├── security/{auth.py,context.py}   # Pure-ASGI JWT middleware & immutable ContextVar
│   │   └── main.py                         # FastAPI application factory
│   └── tests/test_rls_isolation.py         # JWT & 40-worker concurrent PgBouncer RLS suite
├── deploy/postgres/init/                   # Least-privilege role & DB bootstrap script
├── docs/decisions/                         # MADR v4 ADRs (ADR-001 through ADR-003)
├── docker-compose.yml                      # Pinned Postgres 17, PgBouncer, Qdrant, Redis, OpenFGA
└── pyproject.toml                          # Python 3.12 uv workspace configuration
```

## Local Quickstart

### 1. Environment & Container Stack
```bash
cp .env.example .env

# On macOS with Colima (Apple Virtualization):
colima start --cpu 4 --memory 4 --vm-type vz --vz-rosetta

# Bring up all pinned infrastructure containers and wait for healthchecks:
docker compose up -d --wait
docker compose ps
```

### 2. Python Workspace & Database Migrations
```bash
uv sync
uv run alembic -c backend/alembic.ini upgrade head
```

### 3. Run Phase 1 Verification Gates
```bash
# 1. PostgreSQL catalog & least-privilege role audit (must exit 0)
uv run python .agents/skills/rls-audit/check_rls.py

# 2. JWT middleware & concurrent PgBouncer RLS isolation suite
uv run pytest backend/tests/test_rls_isolation.py -v

# 3. Lint, format, and strict static type checks
uv run ruff check . && uv run ruff format --check . && uv run mypy backend/app
```

## Architecture Decision Records

- [ADR-001: Shared-Schema PostgreSQL 17 FORCE RLS and Qdrant Tiered Multitenancy](docs/decisions/ADR-001-postgres-rls-qdrant-tiered.md)
- [ADR-002: Two-Layer Hybrid Authorization with OpenFGA ReBAC Before Reranking](docs/decisions/ADR-002-openfga-hybrid-rebac.md)
- [ADR-003: PgBouncer Transaction Pooling with Two-Step Verified Transaction-Local RLS Binding](docs/decisions/ADR-003-pgbouncer-rls-session-isolation.md)
