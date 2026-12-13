# AGENTS.md

## Must-follow constraints
- **Zero-trust tenant binding**: Extract `tenant_id` (UUID) only from verified JWT claims or server-side sessions at the API gateway. Never read `tenant_id` from request bodies, query strings, or LLM tool arguments.
- **PostgreSQL RLS enforcement**: Connect runtime services only as the least-privilege `app_user` role (`NOSUPERUSER NOBYPASSRLS`), separate from the Alembic migration owner. Every tenant-scoped table must define `tenant_id UUID NOT NULL`, composite `(tenant_id, id)` primary/foreign keys, `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, and fail-closed `USING`/`WITH CHECK` policies via `nullif(current_setting('app.tenant_id', true), '')::uuid`.
- **PgBouncer safety**: Set tenant context exclusively inside an explicit transaction using parameterized `SELECT set_config('app.tenant_id', $1, true)`. Never use session-level `SET` or autocommit `SET LOCAL`.
- **Authorization order**: Run OpenFGA `BatchCheck` on retrieved `parent_doc_id` values before passing any chunk to the reranker or LLM context. Missing or malformed ACLs fail closed.
- **Vector & cache isolation**: Use a single Qdrant collection per embedding model with `m=0`, `payload_m=16`, and `is_tenant: true` keyword index created before upserting points. Scope every RedisVL semantic cache lookup by `@tenant_id`, `@acl_scope_hash`, `@model_version`, and `@prompt_version`.
- **Pinned security baselines**: Require `qdrant >= 1.20.0`, `pgvector >= 0.8.7` (if enabled), and pinned Docker image tags. Never use `:latest`.
- **Secrets & PII**: Never hardcode credentials or log raw PII/prompt contents in production traces. Scrub PII locally through Microsoft Presidio **before chunking** (`worker/app/pii/`), pass only IDs/hashes/`StagedArtifactRef`s through Hatchet (`EncryptedStagingStore`), and execute vault erasure exclusively through `public.erase_pii_vault_entries`.

## Validation before finishing
Run only the checks relevant to modified areas before reporting completion:
- Alembic migrations (when DB schema changes): `uv run alembic -c backend/alembic.ini upgrade head`
- Python lint & format: `uv run ruff check . && uv run ruff format --check .`
- Python types: `uv run mypy backend/app worker/app`
- Unit & RLS integration tests: `uv run pytest backend/tests worker/tests`
- RLS catalog audit (when DB schema changes): `uv run python .agents/skills/rls-audit/check_rls.py`
- Cross-tenant canary suite (when retrieval, auth, or caching changes): `uv run pytest evals/canaries/`
- Frontend build (when `web/` changes): `pnpm --dir web typecheck && pnpm --dir web build`

## Repo-specific conventions
- **Commits**: Use Conventional Commits (`feat:`, `fix:`, `sec:`, `perf:`, `docs:`, `chore:`).
- **State tracking**: Update `PROGRESS.MD` at the end of each milestone with completed items, active blockers, and the next concrete step so fresh context windows can resume cleanly.
- **Audit logs**: Write performance and dead-code findings to `OPTIMIZATIONS.md` without modifying application code unless explicitly asked.
- **Architecture decisions**: Record major tradeoffs as MADR v4 files in `docs/decisions/ADR-NNN-title.md` including a one-sentence Y-statement, `Last verified` date, and `Drift triggers`.
- **Package managers**: Use `uv` for Python workspaces (`backend/`, `worker/`) and `pnpm` for `web/`.

## Important locations
- `.agents/rules/` — Scoped rules (`postgres-rls.md`, `eval-and-testing.md`, `release-gate.md`)
- `.agents/skills/` — Reusable procedures (`rls-audit`, `cross-tenant-canary`, `rag-ablation`, `adr-author`, `security-audit`, `optimization-audit`)
- `backend/app/db/` & `backend/alembic/` — RLS session helpers, 7 composite-key tenant models, Alembic migrations (`0001`–`0003`)
- `worker/app/` — Layout parsing (`parsers/`), offline Presidio PII vault (`pii/`), Parent-Child chunking (`chunking/`), intra-tenant SHA-256 dedup (`dedup/`), atomic lifecycle & Delete Circuit Breaker (`ingestion/`), and Hatchet v1 DAG + encrypted staging (`workflows/`)
- `deploy/postgres/` — `init/` cluster bootstrap + `bootstrap/10-hatchet-db.sh` idempotent isolated DB/role provisioning (`migration_owner`, `app_user`, `openfga`, `hatchet`)
- `evals/canaries/` — Mandatory 6-test cross-tenant isolation suite (`PROJECT-FALCON` vs `PROJECT-ORION`)
- `scripts/antigravity/` — Deterministic `PreToolUse` safety hooks

## Change safety rules
- Proceed freely with local, reversible actions (reading files, editing code, running tests/linters).
- Ask for explicit confirmation before destructive or hard-to-reverse actions: dropping tables, deleting branches or non-temporary files, `rm -rf`, `git push --force`, `git reset --hard`, or modifying shared deployment infrastructure.
- Never bypass safety checks (e.g., `--no-verify`) and never delete, weaken, or hardcode around failing tests to achieve a green build.
- Remove any temporary scratchpad scripts created during debugging before concluding a task.

## Known gotchas
- PostgreSQL table owners bypass RLS silently unless `FORCE ROW LEVEL SECURITY` is enabled on the table.
- Foreign keys and `UNIQUE` constraints bypass RLS; non-composite keys leak record existence across tenants.
- `SET LOCAL` outside an explicit `BEGIN ... COMMIT` block silently fails under PgBouncer transaction pooling and leaves stale tenant state on pooled connections.
- `asyncpg` behind PgBouncer `transaction` pooling requires SQLAlchemy `NullPool` and `statement_cache_size=0` (`prepared_statement_cache_size=0`) to avoid cross-backend prepared-statement collisions.
- Qdrant `is_tenant: true` payload indexes must be created before vector ingestion; adding them later breaks co-located tenant storage.
- Never deduplicate vectors across different tenants; SHA-256 content deduplication is strictly intra-tenant.
- Ingestion writes and `DOCUMENT_DELETED` tombstones share `acquire_document_lock` (`pg_advisory_xact_lock`); test teardowns must clear `documents.active_version_*` before deleting `document_versions` (`ON DELETE RESTRICT`).
- `/docker-entrypoint-initdb.d/` scripts run only when a Postgres volume is first initialized; use idempotent `deploy/postgres/bootstrap/` jobs for isolated service databases on existing volumes.

## Agent operating directives
<investigate_before_answering>
Read the relevant files before making claims or edits about the codebase. Never speculate about unread files, schemas, or tool outputs.
</investigate_before_answering>

<avoid_overengineering>
Implement only what is requested or directly required for the current phase. Do not create premature abstractions, speculative configurability, or redundant error handling for impossible internal states. Validate strictly at system boundaries (HTTP/JWT inputs, external APIs, queue payloads, DB tenant context).
</avoid_overengineering>

<use_parallel_tool_calls>
Batch independent read, search, or check tool calls in parallel. Execute dependent operations sequentially without guessing missing parameters.
</use_parallel_tool_calls>
