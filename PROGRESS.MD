# PROGRESS.MD

## Completed Milestones

### Phase 0 — Monorepo Scaffold & Safety Guardrails (Completed)
- Git repository, monorepo directory scaffold, Antigravity scoped rules (`.agents/rules/`), reusable skills (`.agents/skills/`), and deterministic `PreToolUse` / `PostToolUse` hooks configured.

### Phase 1 — Zero-Trust Multi-Tenant Core (Completed — 2026-12-12)
- **Local Infrastructure (`docker-compose.yml`, `.env.example`, `deploy/postgres/init/01-init-roles-and-dbs.sh`)**:
  - Pinned multi-arch container stack with zero `:latest` tags: `postgres:17.4-alpine3.21`, `edoburu/pgbouncer:v1.24.1-p1` (`POOL_MODE=transaction`, `AUTH_TYPE=scram-sha-256`), `qdrant/qdrant:v1.20.3`, `redis/redis-stack-server:7.4.0-v8`, and `openfga/openfga:v1.8.9` (with dedicated `openfga-migrate` one-shot job).
  - Least-privilege PostgreSQL role separation: `migration_owner` (DDL owner on `:5432`), `app_user` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`, DML-only runtime role routed exclusively through PgBouncer `:6432`), and isolated `openfga_user` / `openfga` database.
- **Backend Workspace & Zero-Trust Tenant Middleware (`pyproject.toml`, `backend/`)**:
  - Python 3.12 `uv` monorepo workspace (`sentinel-backend` + root workspace dev tools).
  - Pure-ASGI `ZeroTrustJWTMiddleware` (`backend/app/security/auth.py`) extracting `tenant_id` (non-nil UUID), `user_id`, and `roles` strictly from verified JWT claims into immutable request-scoped `ContextVar` state (`backend/app/security/context.py`) with guaranteed `finally:` token reset.
  - PgBouncer-safe async SQLAlchemy 2.0 session dependency (`backend/app/db/session.py`) using `NullPool` + disabled `asyncpg` statement cache, opening explicit transactions, binding parameterized `SELECT set_config('app.tenant_id', :tenant_id, true)`, and verifying active `current_setting('app.tenant_id', true)` and `app_user` non-privileged role flags in a separate statement round-trip.
- **Initial RLS Schema & Migrations (`backend/app/db/models.py`, `backend/alembic/`)**:
  - Core tables `tenants`, `documents`, and `audit_logs` enforcing `tenant_id UUID NOT NULL`, composite `(tenant_id, id)` primary keys, composite `(tenant_id, ...)` unique/foreign keys, leading-`tenant_id` multi-column indexes, `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, and fail-closed `app_user` `USING`/`WITH CHECK` policies.
- **Deterministic Verification & Architecture Decision Records**:
  - Standalone PostgreSQL catalog audit script `.agents/skills/rls-audit/check_rls.py`.
  - Concurrent PgBouncer RLS integration & JWT middleware test suite `backend/tests/test_rls_isolation.py`.
  - MADR v4 ADRs in `docs/decisions/`: `ADR-001-postgres-rls-qdrant-tiered.md`, `ADR-002-openfga-hybrid-rebac.md`, and `ADR-003-pgbouncer-rls-session-isolation.md`.

### Phase 1.1 — Post-Audit Security Hardening (Completed — 2026-12-12)
Remediated all findings from the Phase 1 `security-audit` (3 High, 4 Medium, 1 Low, 4 observations):
- **Infrastructure (High)**: All host ports bound to `127.0.0.1`; every credential uses fail-closed `${VAR:?...}` (no silent default passwords); Qdrant `QDRANT__SERVICE__API_KEY` and OpenFGA `OPENFGA_AUTHN_METHOD=preshared` enabled (new `QDRANT_API_KEY` / `OPENFGA_API_TOKEN` env vars); Redis healthcheck uses `REDISCLI_AUTH` instead of `-a`.
- **Postgres roles**: Removed global `ALTER DEFAULT PRIVILEGES ... TO app_user` (unmigrated tables now fail closed); `app_user` has `statement_timeout = 15s` and `idle_in_transaction_session_timeout = 15s`.
- **Schema & policies (High)**: `tenants` is `SELECT`-only for `app_user`; `audit_logs` is append-only (`SELECT`+`INSERT`, split `FOR SELECT` / `FOR INSERT` policies); `documents` and `audit_logs` FK to `tenants(tenant_id)` via `uq_tenants_tenant_id`; `ck_documents_no_self_parent`; fail-closed owner policies (`TO CURRENT_USER`) let `migration_owner` provision tenants only within a bound `app.tenant_id`.
- **Migration guards (Medium)**: `alembic/env.py` refuses `rolsuper`, `rolbypassrls`, or runtime-role connections; runtime role name is validated + quoted via `quote_pg_identifier()` (no hardcoded `app_user`).
- **Session (Medium)**: `tenant_scoped_session` verifies the tenant exists with `is_active = true` (`InactiveTenantError` → HTTP 403); an `after_begin` guard raises `TenantIsolationError` if a new top-level transaction starts after a mid-request `commit()`/`rollback()` (savepoints via `begin_nested()` remain allowed).
- **JWT & API (Medium/Low)**: `user_id` / `roles` regex validation (Zanzibar `*`, `#`, `:` in principals rejected), non-empty roles, conflicting `sub`/`user_id` rejected; `strict_aud` + `enforce_minimum_key_length`; RFC 7518 HMAC key lengths; placeholder secrets forbidden outside `local`/`test`; `ENVIRONMENT` setting; `GET /api/v1/documents` role-gated with `limit` 1..100 / `offset >= 0`; OpenAPI/docs disabled in production.
- **RLS audit gate (High)**: `check_rls.py` audits all non-system relations against an allowlist, flags single-column `UNIQUE` indexes, requires exact canonical predicates (no `OR` widening, no `PUBLIC` policies), enforces per-table grants (read-only `tenants`, append-only `audit_logs`, zero grants on `alembic_version`), checks role timeouts, requires explicit `MIGRATION_DATABASE_URL`, and uses `statement_cache_size=0`.
- **Regression tests**: 6 new tests (13 total) covering append-only audit logs, read-only tenants, suspended/unprovisioned tenants, mid-request commit/rollback guard, principal/role/sub validation and HMAC key length settings, and documents RBAC/pagination/production OpenAPI.

## Verification Results (2026-12-12, post-audit hardening — fresh volumes via `docker compose down -v`)
- `docker compose up -d --wait`: All 5 runtime services `healthy`, every port published on `127.0.0.1` only; `sentinel-openfga-migrate` exited `0`.
- Auth enforcement: Qdrant `/collections` → `401` without/with wrong key, `200` with key; OpenFGA `/stores` → `401` without/with wrong token, `200` with token.
- `uv run alembic -c backend/alembic.ini upgrade head`: Applied `0001_initial_rls_core` cleanly as `migration_owner`.
- `uv run python .agents/skills/rls-audit/check_rls.py`: Passed (`exit 0`) across 3 tenant-scoped tables with relation allowlist, grants, unique-index, and canonical-predicate checks.
- `uv run pytest backend/tests/test_rls_isolation.py -v`: `13 passed` (7 original + 6 security regression) against PgBouncer (`:6432`) as `app_user`.
- `uv run ruff check . && uv run ruff format --check . && uv run mypy backend/app`: Zero lint, format, or strict type errors (`mypy backend/tests` also clean).
- Note: DB-touching gates must run outside the agent sandbox (sandbox blocks local TCP to Postgres/PgBouncer and the Colima Docker context).

## Active Blockers
- None. Phase 1 + 1.1 hardening staged for commit (not yet committed).

## Next Concrete Step — Phase 2 (Ingestion & Visual Grounding)
- **Phase 2 In-Scope Deliverables**:
  - Register `worker/` as a workspace member in root `pyproject.toml`.
  - Hatchet DAG ingestion workflow with per-tenant fair queueing.
  - IBM Docling document parser extracting normalized PDF page bounding-box coordinates (`prov.bbox`) for visual citation grounding.
  - Microsoft Presidio PII scrubbing pipeline paired with an encrypted pseudonymization vault before persistence/embedding.
  - Intra-tenant SHA-256 document and chunk content deduplication.
  - Parent-Child hierarchical chunking + Contextual Retrieval chunk enrichment.
  - Atomic `active_version` document pointer swap on re-ingestion.
  - `DOCUMENT_DELETED` tombstone emission and bulk-delete circuit breaker.
- **Explicit Phase Boundary (Deferred to Phase 3)**:
  - Qdrant Tiered Multi-Tenancy (`m=0`, `payload_m=16`, `is_tenant: true`), OpenFGA `BatchCheck` pre-rerank filtering, Cross-Encoder Reranker, RedisVL `@acl_scope_hash`-scoped semantic cache, and the 6 mandatory cross-tenant isolation canaries (`evals/canaries/`) belong strictly to **Phase 3**, not Phase 2.

## Local Runtime Quick Reference

### Container Runtime & Service Ports
- Start Colima (Apple Silicon Virtualization):
  ```bash
  colima start --cpu 4 --memory 4 --vm-type vz --vz-rosetta
  docker compose up -d --wait
  ```
- Local service ports:
  - `127.0.0.1:5432` — PostgreSQL 17.4 (`migration_owner` DDL / catalog audit only)
  - `127.0.0.1:6432` — PgBouncer v1.24.1 (`transaction` mode, `app_user` runtime traffic only)
  - `127.0.0.1:6333` — Qdrant v1.20.3 HTTP API (`6334` gRPC)
  - `127.0.0.1:6379` — Redis Stack 7.4.0-v8
  - `127.0.0.1:8080` — OpenFGA v1.8.9 HTTP API (`8081` gRPC)

### Phase 1 Validation Commands
```bash
uv run alembic -c backend/alembic.ini upgrade head
uv run python .agents/skills/rls-audit/check_rls.py
uv run pytest backend/tests/test_rls_isolation.py -v
uv run ruff check . && uv run ruff format --check . && uv run mypy backend/app
```
