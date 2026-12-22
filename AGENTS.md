# AGENTS.md

## Must-follow constraints
- **Zero-trust tenant binding**: Extract `tenant_id` (UUID) only from verified JWT claims or server-side sessions at the API gateway. Never read `tenant_id` from request bodies, query strings, or LLM tool arguments.
- **PostgreSQL RLS enforcement**: Connect runtime services only as the least-privilege `app_user` role (`NOSUPERUSER NOBYPASSRLS`), separate from the Alembic migration owner. Every tenant-scoped table must define `tenant_id UUID NOT NULL`, composite `(tenant_id, id)` primary/foreign keys, `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, and fail-closed `USING`/`WITH CHECK` policies via `nullif(current_setting('app.tenant_id', true), '')::uuid`.
- **PgBouncer safety**: Set tenant context exclusively inside an explicit transaction using parameterized `SELECT set_config('app.tenant_id', $1, true)`. Never use session-level `SET` or autocommit `SET LOCAL`.
- **Authorization order**: Run OpenFGA `BatchCheck` on retrieved `parent_doc_id` values before passing any chunk to the reranker or LLM context. Missing or malformed ACLs fail closed.
- **Vector & cache isolation**:
  - Qdrant: one collection per embedding model with `m=0`, `payload_m=16`, and `is_tenant: true` keyword index created before upserting. Payloads are metadata-only (IDs, hashes, versions); never store text or `section_path` there.
  - OpenFGA: objects/principals use `<type>:<tid>/<id>` (`/` delimiter, zero `[user:*]`). Validate store/model IDs as ULIDs before building request paths; `delete_store` is allowed only in `local`/`test`.
  - Retrieval order: Qdrant RRF → OpenFGA `BatchCheck` → `FORCE RLS` Postgres hydration → ONNX rerank (dedicated bounded executors + global/per-tenant gates) → parent expansion.
  - Cache: RediSearch `FLAT` index with 4 pure-hex `CASESENSITIVE` TAGs (`@tenant_id`, `@acl_scope_hash`, `@model_version`, `@prompt_version`). Skip caching when `ListObjects` returns `>= max_acl_docs` (default 500, ceiling 950), when mid-flight state drifted, or when the live index schema drifted.
- **Pinned security baselines**: Require `qdrant >= 1.20.0`, `pgvector >= 0.8.7` (if enabled), and pinned Docker image tags. Never use `:latest`.
- **Secrets & PII**: Never hardcode credentials or log raw PII/prompt contents in production traces. Scrub PII locally through Microsoft Presidio **before chunking** (`worker/app/pii/`), pass only IDs/hashes/`StagedArtifactRef`s through Hatchet (`EncryptedStagingStore`), mask PII `[0, 1]` `redaction_bboxes` with solid black overlays on rendered PDF pages by default (`?unredacted=true` gated by `PII_DETOKENIZE_ROLES` + pre-committed `AuditLog`), scrub structured query PII before writing Redis session memory, and execute vault erasure exclusively through `public.erase_pii_vault_entries`.
- **Spotlighting & session memory**: Wrap untrusted retrieved citations in Microsoft-style Spotlighting (`\u02c6` token datamarking + per-request 128-bit hex XML fences + $O(N)$ injection quarantine) before synthesis. Namespace Redis session memory via pure-hex `tenant_id` + `sha256(user_id)` + `session_id` with atomic Lua owner checks, bypass shared `@acl_scope_hash` semantic cache on multi-turn follow-ups (`prior_turns` non-empty), and re-verify historical `cited_document_ids` via live OpenFGA `BatchCheck` + `FORCE RLS`.
- **Frontend zero-trust UI (`web/`)**:
  - Keep demo/client JWTs strictly in React in-memory state — never `localStorage`, `sessionStorage`, or cookies.
  - Fetch authenticated PDF page PNGs via `fetch()` with `Authorization: Bearer` into `Blob` object URLs and revoke them via `URL.revokeObjectURL` on cleanup/change (never pass tokens in `<img src>` URLs).
  - Render all synthesized answer and citation text safely as React text nodes (zero `dangerouslySetInnerHTML`).

## Validation before finishing
Run only the checks relevant to modified areas before reporting completion:
- Alembic migrations (when DB schema changes): `uv run alembic -c backend/alembic.ini upgrade head`
- Python lint & format: `uv run ruff check . && uv run ruff format --check .`
- Python types: `uv run mypy backend/app worker/app evals/canaries evals/ablation loadtests`
- Dependency bloat guard: `! uv tree --package sentinel-backend | grep -iE '(^| )torch |nvidia-|triton|scipy|nltk'`
- Unit & RLS integration tests: `RUN_LIVE_HATCHET_TESTS=1 uv run pytest backend/tests worker/tests`
- RLS catalog audit (when DB schema changes): `uv run python .agents/skills/rls-audit/check_rls.py`
- Cross-tenant canary suite (when retrieval, auth, or caching changes): `uv run pytest evals/canaries/`
- Frontend build (when `web/` changes): `pnpm --dir web typecheck && pnpm --dir web lint && pnpm --dir web build`

## Repo-specific conventions
- **Commits**: Use Conventional Commits (`feat:`, `fix:`, `sec:`, `perf:`, `docs:`, `chore:`).
- **State tracking**: Update `PROGRESS.MD` at the end of each milestone with completed items, active blockers, and the next concrete step so fresh context windows can resume cleanly.
- **Audit logs**: Write performance and dead-code findings to `OPTIMIZATIONS.md` without modifying application code unless explicitly asked.
- **Architecture decisions**: Record major tradeoffs as MADR v4 files in `docs/decisions/ADR-NNN-title.md` including a one-sentence Y-statement, `Last verified` date, and `Drift triggers`.
- **Package managers**: Use `uv` for Python workspaces (`backend/`, `worker/`) and `pnpm` for `web/`.

## Important locations
- `.agents/rules/` — Scoped rules (`postgres-rls.md`, `eval-and-testing.md`, `release-gate.md`)
- `.agents/skills/` — Reusable procedures (`rls-audit`, `cross-tenant-canary`, `rag-ablation`, `adr-author`, `security-audit`, `optimization-audit`)
- `.github/workflows/ci.yml` — GitHub Actions CI (Python lint/types/zero-bloat/offline unit tests + Next.js 15 typecheck/lint/build)
- `backend/app/authz/` — OpenFGA client (ULID-validated paths), bootstrap, `BatchCheck`/`ListObjects` authorizer
- `backend/app/retrieval/` — Qdrant hybrid store, ONNX embedder/reranker, parent expansion, `GroundedQueryService`
- `backend/app/cache/` — `@acl_scope_hash` resolver and RediSearch semantic cache
- `backend/app/generation/` — Spotlighting engine (`\u02c6` datamarking + nonce fences), `GroundedExtractiveSynthesizer`, `OpenAICompatibleSynthesizer`, `AnswerService`
- `backend/app/memory/` — `redact_query_pii` and Lua-guarded pure-hex Redis `SessionMemoryStore`
- `backend/app/crypto/` & `backend/app/documents/` — Shared HKDF/AES-256-GCM primitives, `EncryptedDocumentArtifactStore` (`source.pdf.enc` sealing PDF + PII `redaction_bboxes`), bounded `pypdfium2` PNG renderer
- `deploy/openfga/model.fga` — Tenant-scoped OpenFGA `schema 1.1` model
- `backend/app/db/` & `backend/alembic/` — RLS session helpers, 7 composite-key tenant models, Alembic migrations (`0001`–`0003`)
- `worker/app/` — Layout parsing (`parsers/`), offline Presidio PII vault (`pii/`), Parent-Child chunking (`chunking/`), intra-tenant SHA-256 dedup (`dedup/`), atomic lifecycle & Delete Circuit Breaker (`ingestion/`), and Hatchet v1 DAG + encrypted staging (`workflows/`)
- `deploy/postgres/` — `init/` cluster bootstrap + `bootstrap/10-hatchet-db.sh` idempotent isolated DB/role provisioning (`migration_owner`, `app_user`, `openfga`, `hatchet`)
- `evals/canaries/` — Mandatory 8-test cross-tenant isolation suite (`PROJECT-FALCON` vs `PROJECT-ORION`) with fault-isolated per-store teardown
- `evals/ablation/` — 4-way RAG retrieval ablation runner (`Dense`, `BM25`, `Hybrid RRF`, `Hybrid RRF + ONNX Cross-Encoder`), IR metrics, and `BENCHMARK_RESULTS.md`
- `loadtests/` — Lightweight `httpx.AsyncClient` cold/warm semantic-cache latency and backpressure burst benchmark (`bench_query_and_answer.py`)
- `scripts/seed_demo.py` & `scripts/antigravity/` — Idempotent local demo PDF/OpenFGA seeder and deterministic `PreToolUse` safety hooks
- `web/` — Next.js 15 / React 19 / Tailwind CSS v4 Visual Demo UI for `[0, 1]` PDF `CitationBBox` grounding, authenticated PII-redacted page rendering, and live 0-ms OpenFGA revocation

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
- `pypdfium2` is not thread-safe: keep AEAD decrypt + PDF page rasterization serialized on a dedicated single-worker `ThreadPoolExecutor(max_workers=1)`, acquire per-tenant and global concurrency gates **before** decrypting `source.pdf.enc`, and release semaphores via `worker_future.add_done_callback(...)` (`loop.call_soon_threadsafe`) so cancelled HTTP requests never free slots while PDFium is still executing.
- `GET /api/v1/documents` defaults to `authorized_only=True` (filtered via live OpenFGA `ListObjects`); `authorized_only=false` is restricted strictly to callers holding `"admin"` in `actor.roles` (`403` otherwise).
- Local `GET /api/v1/demo/bootstrap` requires `TrustedHostMiddleware` loopback host validation and header `X-Sentinel-Demo: 1` (exposed in `CORSMiddleware` `allow_headers`) alongside `ENVIRONMENT=local` and `ENABLE_LOCAL_DEMO_ROUTES=true`.
- Next.js App Router SSR pre-renders `"use client"` components on the server: never call `crypto.randomUUID()` during initial render; initialize client UUIDs to `""` and populate inside `useEffect` (with lazy submit fallback) to prevent hydration mismatches.

## Phase 3A/3B gotchas
- OpenFGA object IDs must use `/` (`document:<tid>/<did>`); `:` inside the ID is ambiguous. `ListObjects` is capped near 1000 results, so treat `>= max_acl_docs` as cache-ineligible rather than hashing a truncated scope.
- `redis-py` 5.x can fall back to `ssl_check_hostname=False` on `rediss://`; always pass `ssl_cert_reqs="required"` and `ssl_check_hostname=True`, and reject weakened `ssl_*` query params in `staging`/`production`.
- Qdrant payloads are metadata-only: text is hydrated from Postgres under `FORCE RLS` after `BatchCheck`, so a Qdrant leak exposes IDs, never content.
- ONNX CPU work must never use asyncio's default executor; use the dedicated executors with pinned intra-op `threads` and acquire-timeout gates (saturation returns sanitized `429`/`503`).
- Reject non-finite scores/vectors at the edge: float32 overflow, zero-norm, or underflow vectors bypass the cache instead of being stored.
- `QueryServiceRuntime` derives Qdrant/OpenFGA/Redis configs from its explicit `Settings` via `to_*_settings()`; never mix with the global `@lru_cache` getters. Close every client in an independent guard so one failure cannot leak another pool.
- Init and query failures log only `type(exc).__name__` and return a sanitized `503`; never echo ULIDs, URLs, or credentials in logs or bodies (`InactiveTenantError` still propagates as `403`).
- Canary teardown guards Redis (semantic cache + session memory), Qdrant, OpenFGA, `.data/staging/`, `.data/documents/`, and Postgres independently, then raises, so one failing store never orphans the others.
- Local demo routes (`/api/v1/demo/*`) default to `ENABLE_LOCAL_DEMO_ROUTES=false`, forbid activation outside `ENVIRONMENT=local`, enforce loopback client hosts, and mint short-lived tokens strictly for hardcoded seeded demo personas.
- `CORSMiddleware` must wrap outside `ZeroTrustJWTMiddleware` (`allow_credentials=False`, never `*`, `https://`-only in `staging`/`production`) so preflight `OPTIONS` and `401`/`403`/`429` error responses include CORS headers without weakening JWT checks.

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
