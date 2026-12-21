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

### Phase 2A — Document Parsing, Visual Grounding, Parent-Child Chunking & Intra-Tenant Deduplication (Completed — 2026-12-13)
- **Worker `uv` Workspace (`pyproject.toml`, `worker/pyproject.toml`, `worker/app/config.py`)**:
  - Registered `worker` (`sentinel-worker`) in `[tool.uv.workspace].members = ["backend", "worker"]` constrained to Python 3.12 (`>=3.12,<3.13`) on macOS ARM64 / CPU-friendly wheels (zero NVIDIA CUDA packages).
  - Extended `ruff`, `mypy --strict`, and `pytest` across both `backend/` and `worker/`.
- **RLS-Enforced Version & Chunk Schema (`backend/app/db/models.py`, `backend/alembic/versions/0002_ingestion_chunks_rls.py`)**:
  - Added `document_versions` and `document_chunks` with composite `(tenant_id, id)` PKs, composite 3-column `(tenant_id, document_id, version_id)` integrity FK, self-referencing `(tenant_id, parent_chunk_id)` composite FK with `ck_document_chunks_no_self_parent` and `ck_document_chunks_hierarchy`, `section_path TEXT[]`, `content_sha256 CHAR(64)`, `chunk_fingerprint CHAR(64)`, `page_no`, normalized top-left `bboxes JSONB`, `ENABLE` + `FORCE ROW LEVEL SECURITY`, and canonical `app_user` policies.
- **IBM Docling Layout Parser & Visual Grounding (`worker/app/parsers/`)**:
  - Implemented `DocumentParser` protocol and `DoclingParser` supporting PDF, Markdown, and strict UTF-8 plain text with `allowed_formats=[InputFormat.PDF, InputFormat.MD]`, `%PDF-` signature validation, hierarchical `TitleItem` / `SectionHeaderItem` breadcrumb tracking, `TableItem` Markdown table extraction, `[0.0, 1.0]` normalized top-left bounding boxes (`prov.bbox.to_top_left_origin`), and config-gated `generate_page_images`.
- **Parent-Child Chunking, Contextual Hook & Two-Tier Intra-Tenant Deduplication (`worker/app/chunking/`, `worker/app/dedup/`, `worker/app/ingestion/`)**:
  - Implemented UTF-8 BOM/NFC/newline text canonicalization, two-tier SHA-256 hashing, and tenant-isolated deterministic UUIDv5 chunk IDs.
  - Implemented `HierarchicalChunker` (~512–1024 token parents, ~128–256 token children with 32-token bounded intra-parent overlap and split-table Markdown header retention) plus pluggable `ContextEnricher` (`NoOpContextEnricher` default).
  - Implemented fail-closed intra-tenant `compute_chunk_diff` (`CrossTenantDeduplicationError` on any cross-tenant input) and out-of-transaction `TenantIngestionPipeline` protecting PgBouncer `15s` idle-transaction timeouts.
- **Tests & Architecture Decision Record**:
  - Added programmatic PDF visual grounding, Parent-Child chunking, and live PgBouncer `FORCE RLS` delta/isolation test suites in `worker/tests/` (18 worker tests including post-audit security regressions; 31 total across `backend/tests` + `worker/tests`).
  - Authored `docs/decisions/ADR-004-docling-parser-and-visual-grounding.md` in MADR v4 format comparing IBM Docling vs Marker and MinerU code/weights licensing.

### Phase 2A.1 — Post-Audit Security Hardening (Completed — 2026-12-13)
Remediated all findings from the Phase 2A `security-audit` (2 High, 4 Medium, 1 Low, and 3 actionable Phase 2A observations):
- **ReDoS & Circular Import Elimination (High)**: Replaced `_TRAILING_LINE_SPACE_RE` (`r"[ \t]+$"`, quadratic $O(N^2)$ backtracking on non-trailing whitespace) in `worker/app/dedup/hashing.py` with $O(N)$ line-wise `line.rstrip(" \t")` (`64 KB` adversarial line completes in `< 1 ms`), decoupled `ChunkLevel` + lazy PEP 562 `DoclingParser` export so `import worker.app.dedup.hashing` succeeds standalone with zero circular import, separated `SENTINEL_VERSION_NAMESPACE` from `SENTINEL_CHUNK_NAMESPACE`, and enforced runtime `isinstance(..., UUID)` / non-nil / integer bounds on `compute_deterministic_chunk_id` and `compute_deterministic_version_id`.
- **DoclingParser Archive-Smuggling, DoS, SSRF & Concurrency Hardening (High/Medium)**: Added `max_page_count` (`500`), `document_timeout_seconds` (`120.0`), `max_total_image_bytes` (`64 MB`), `artifacts_path`, and hard upper ceilings to `ParseOptions` and `WorkerSettings`; rejected ZIP/TAR/GZIP archive signatures across all formats; routed Markdown through strict null-byte/UTF-8 validation and `DocumentConverter.convert_string(format=InputFormat.MD)` so magic-byte archive unpackers cannot be triggered; passed `max_num_pages`, `max_file_size`, and `document_timeout` on PDF conversions; enforced pixel/PNG byte caps in `_extract_page_images`; explicitly pinned `enable_remote_fetch=False`, `enable_local_fetch=False`, `fetch_images=False`, `enable_remote_services=False`, and `allow_external_plugins=False`; guarded lazy `_converter` init with `threading.Lock()`; and raised `worker/pyproject.toml` to `docling>=2.158.0,<3.0.0`.
- **Append-Only Snapshot RLS Grants, 4-Column Parent FK & Catalog Audit (Medium)**: Scoped `app_user` on `document_versions` and `document_chunks` to strictly append-only (`FOR SELECT` + `FOR INSERT` policies and `GRANT SELECT, INSERT` only — zero `UPDATE`/`DELETE`), added `uq_document_chunks_tenant_doc_ver_id`, tightened `fk_document_chunks_parent_chunk` to `(tenant_id, document_id, version_id, parent_chunk_id)` to block intra-tenant cross-document OpenFGA parent-expansion bypasses at DDL level, and updated `.agents/skills/rls-audit/check_rls.py` (`APPEND_ONLY_TENANT_RELATIONS`) to reject `UPDATE`/`DELETE` grants on `audit_logs`, `document_versions`, and `document_chunks`.
- **WorkerSettings Wiring, Pre-DB Payload Guards, First-Version Lock & Multiplicity Diffing (Medium/Low)**: Wired `get_worker_settings()` into `TenantIngestionPipeline`, validated `IngestionRequest` types, non-nil UUIDs, string lengths, and `max_file_size_bytes` *before* SHA-256 hashing or PgBouncer DB checkout, serialized initial v1 creation via transaction-scoped `pg_advisory_xact_lock` keyed on `(tenant_id, document_id)`, annotated the Phase 2B Presidio redaction boundary prior to `ContextEnricher`, and upgraded `compute_chunk_diff` with FIFO multiplicity tracking plus `superseded_chunk_ids` / `retired_chunk_ids`.
- **Security Regression Suite**: Added 7 new regression tests across `worker/tests/` verifying 64 KB linear `normalize_text` runtime, standalone `hashing` import, UUID/namespace boundary checks, `.md`-disguised ZIP smuggling rejection + pinned remote options, append-only `permission denied` on `document_versions`/`document_chunks`, cross-document `parent_chunk_id` FK rejection, pre-DB oversized payload rejection, and concurrent v1 advisory lock serialization.

## Verification Results (2026-12-13 — Phase 2A.1 Post-Audit Hardening)
- `uv run alembic -c backend/alembic.ini upgrade head`: Downgraded to `0001_initial_rls_core` and cleanly applied hardened `0002_ingestion_chunks_rls` as `migration_owner`.
- `uv run python .agents/skills/rls-audit/check_rls.py`: Passed (`exit 0`) across all 5 tenant-scoped tables (`tenants`, `documents`, `audit_logs`, `document_versions`, `document_chunks`), enforcing read-only `tenants` and append-only `audit_logs`, `document_versions`, and `document_chunks`.
- `uv run pytest backend/tests worker/tests -v`: `31 passed` (`13` backend + `18` worker) in ~13.1s with zero warnings and zero skipped RLS checks.
- `uv run ruff check . && uv run ruff format --check . && uv run mypy backend/app worker/app`: Zero lint, format, or strict type errors (`mypy backend/tests worker/tests` also clean).
- Note: DB-touching gates must run outside the agent sandbox (sandbox blocks local TCP to Postgres/PgBouncer and the Colima Docker context).

### Phase 2B — PII Pseudonymization Vault, Hatchet Durable DAG & Lifecycle Controls (Completed — 2026-12-13)
- **RLS-Enforced PII Vault & Tombstone Schema (`backend/app/db/models.py`, `backend/alembic/versions/0003_pii_vault_and_tombstones_rls.py`, `.agents/skills/rls-audit/check_rls.py`)**:
  - Added `pii_vault_entries` and `document_tombstones` with `ENABLE` + `FORCE ROW LEVEL SECURITY`, composite tenant keys/FKs, append-only runtime grants, and a locked-down `SECURITY DEFINER` erasure function (`SET search_path = pg_catalog, public, pg_temp`, bound active-tenant check, atomic `audit_logs` write).
  - Extended `documents` with atomic `active_version_num`/`active_version_id` pointers, `"deleted"` status, and a partial unique content-hash index excluding deleted documents.
  - `check_rls.py` passes across all 7 tenant-scoped tables and the `SECURITY DEFINER` erasure function.
- **Offline Microsoft Presidio PII Scrubber & HKDF/AES-256-GCM Vault (`worker/app/pii/`)**:
  - Implemented offline PII redaction (`en_core_web_sm` + offline email, multi-region phone, IBAN, SSN, credit card, and checksum-validated Turkish TCKN recognizers) executing strictly before chunking and `ContextEnricher`.
  - Implemented per-tenant HKDF-SHA256 subkey derivation, AES-256-GCM vault encryption, tenant-scoped HMAC lookup for deterministic placeholders, audited detokenization, and GDPR/KVKK subject erasure.
- **Hatchet v1 Durable DAG & Fair Queueing (`docker-compose.yml`, `worker/app/workflows/`)**:
  - Pinned `ghcr.io/hatchet-dev/hatchet/hatchet-lite:v0.116.5` by digest (`~34.2 MiB` idle RSS, `127.0.0.1:8888`/`7077`, Postgres msgqueue) and built the 3-step DAG (`parse_document` -> `scrub_pii_and_chunk` -> `persist_and_swap_version`) with `GROUP_ROUND_ROBIN` keyed on `input.tenant_id` and `0600` AES-256-GCM encrypted `.data/staging/` artifact transfer.
- **Lifecycle Controls, Tests & ADRs (`worker/app/ingestion/lifecycle.py`, `worker/tests/`, `docs/decisions/`)**:
  - Implemented atomic `active_version` swap, `DOCUMENT_DELETED` tombstone anti-resurrection guard, and `ReconciliationService` Delete Circuit Breaker.
  - Authored `ADR-005` and `ADR-006`.

### Phase 2B.1 — Post-Audit Security Hardening (Completed — 2026-12-14)
Remediated all findings from the Phase 2B `security-audit` (4 High, 3 Medium, 1 Low, and 4 observations):
- **`SECURITY DEFINER` `pg_temp` Lockdown, `0003` Downgrade Fix & Catalog Audit (High)**: Pinned `SET search_path = pg_catalog, public, pg_temp` (forcing `pg_temp` last) in `public.erase_pii_vault_entries`, schema-qualified operators (`OPERATOR(pg_catalog.=)`, `OPERATOR(pg_catalog.!~)`), enforced `public.tenants.is_active IS TRUE` and 64-char lowercase hex HMAC validation, fixed `0003` transactional `downgrade()` under `FORCE RLS` / `ON DELETE RESTRICT` (verified via live downgrade to `0002` and clean upgrade to `head`), hardened `deploy/postgres/bootstrap/10-hatchet-db.sh` with idempotent `REVOKE ALL ON DATABASE sentinel FROM PUBLIC, :"hatchet_user"`, and updated `.agents/skills/rls-audit/check_rls.py` to require exact `["pg_catalog", "public", "pg_temp"]` token order plus zero `TEMP`/`CREATE` privileges for `PUBLIC` and `app_user`.
- **Detokenization Document-Level ACL Gate & Multi-Version Subject Erasure (High)**: Made `document_id: UUID` mandatory in `detokenize_for_authorized_actor`, added the async `document_authorizer` hook for Phase 3 OpenFGA `BatchCheck` wiring (failing closed with audited `decision="deny"`), restricted lookups via `JOIN documents` (`status == "ready"`) and `NOT EXISTS document_tombstones`, recorded `resolved_document_ids` in `AuditLog.details_json`, and updated `erase_pii_for_subject` to purge matching subject HMACs across all distinct `key_version`s present in `pii_vault_entries`.
- **Zero-PII Exception Sanitization, Filename/ALL-CAPS/NFD Scrubbing & Title Refresh (High/Medium)**: Sanitized `_guard_non_retryable` (`from None`) so raw filenames and `ValidationError` `input_value` strings never leak into Hatchet's unencrypted database; scrubbed `parsed.source_name` (`filename`) before `ContextEnricher`; NFC-normalized `title` and `source_name`; restricted `_is_camelcase_code_identifier` to single-token identifiers (`len == 1`, `>= 4` chars) so names like `"Maria DelRio"` and `"Jane Doe, PhD"` are redacted; failed closed (`PiiScrubbingError`) on spans exceeding `MAX_PII_PLAINTEXT_BYTES`; made Pass 2 residual sweeps case-insensitive (`casefold()` + `re.IGNORECASE`); and updated `TenantIngestionPipeline.persist_and_publish` to refresh `documents.title` on unchanged-body re-ingestions.
- **Delete Circuit Breaker Concurrency, Rolling-Window & Zero-Drop Hardening (High)**: Enforced `zero_document_drop` on any 100% wipe (`active_count >= 1`, retaining `min_corpus` solely for `max_fraction`), made `connector_id: str` mandatory, serialized reconciliation per `(tenant_id, connector_id)` inside a single `pg_advisory_xact_lock`-guarded transaction counting strictly `Document.status == "ready"` rows, and incorporated rolling 24-hour `connector_sync` tombstones into both `proposed_deletions` and `active_count` to defeat iterative ratcheting.
- **Run-Scoped Staging Isolation, Zero Post-Erasure Retention & Short-Circuit Tombstone Guard (Medium)**: Added `run_id: UUID` to `StagedArtifactRef` and `IngestionWorkflowInput` (`<root>/<tenant_hex>/<doc_hex>/<run_hex>/` + AES-256-GCM AAD), immediately unlinked `request.bin` and `parsed.bin` once `scrubbed.bin` is persisted, cleaned up run artifacts on permanent step/enqueue failures, purged `<root>/<tenant_hex>/<doc_hex>` during `DocumentLifecycleService.delete_document` and `erase_pii_for_document`, launched a periodic daemon `purge_stale()` sweeper (with empty-directory pruning) in `worker_main.py`, and enforced `verify_short_circuit_still_live` (`acquire_document_lock` + `assert_not_tombstoned`) on Step 3 short-circuited DAG runs.
- **Decoded Key Validation & Production TLS Guard (Low)**: Validated decoded 32-byte keys against `FORBIDDEN_DECODED_PII_KEYS` (closing non-canonical base64 padding-bit bypasses) and failed closed when `HATCHET_CLIENT_TLS_STRATEGY=none` in `staging` or `production`.
- **Security Regression Suite & Verification Results (2026-12-14)**:
  - `uv run alembic -c backend/alembic.ini downgrade 0002_ingestion_chunks_rls && uv run alembic -c backend/alembic.ini upgrade head`: Clean downgrade and re-apply of hardened `0003_pii_vault_tombstones_rls`.
  - `uv run python .agents/skills/rls-audit/check_rls.py`: Passed (`exit 0`) across all 7 tenant-scoped tables, `TEMP`/`CREATE` revocations, and `search_path = pg_catalog, public, pg_temp`.
  - `RUN_LIVE_HATCHET_TESTS=1 uv run pytest backend/tests worker/tests -v`: `48 passed` (`13` backend + `35` worker, including 4 new multi-vector security regression suites and live Hatchet E2E fair queueing) in ~35.9s with zero warnings.
  - `uv run ruff check . && uv run ruff format --check . && uv run mypy backend/app worker/app`: Zero lint, format, or strict type errors across 54 source and test files.

## Active Blockers
- None.

### Phase 3A — Tiered Qdrant Metadata-Only Hybrid Indexing, OpenFGA `schema 1.1` `BatchCheck` & `FORCE RLS` Hydration (Completed — 2026-12-20)
- **Lightweight ONNX Hybrid Embeddings & Metadata-Only Tiered Qdrant Store (`backend/app/retrieval/`)**:
  - Added `fastembed` (`onnxruntime` ARM64, zero PyTorch/CUDA), `qdrant-client`, and `httpx` to `sentinel-backend`.
  - Implemented `HybridEmbedder` protocol with `FastEmbedHybridEmbedder` (`BAAI/bge-small-en-v1.5` 384-d Cosine + `Qdrant/bm25`) and zero-network `DeterministicHashHybridEmbedder` for deterministic offline CI.
  - Implemented `QdrantHybridStore` enforcing `m=0`, `payload_m=16`, pre-upsert `tenant_id` (`is_tenant=True`) + `document_id` / `version_id` / `is_active` / `chunk_type` payload indexes, and strictly metadata-only child-chunk payloads (`ALLOWED_QDRANT_PAYLOAD_KEYS` — zero `scrubbed_text` or `section_path` in Qdrant).
- **Tenant-Scoped OpenFGA `schema 1.1` Model, Bootstrap & Pre-Rerank `BatchCheck` (`deploy/openfga/model.fga`, `backend/app/authz/`, `backend/app/retrieval/service.py`)**:
  - Authored `deploy/openfga/model.fga` and `model_manifest.py` enforcing `<tenant_uuid>`-scoped principals and objects (`tenant:<tid>`, `user:<tid>/<uid>`, `group:<tid>/<gid>`, `folder:<tid>/<fid>`, `document:<tid>/<did>`) with zero `[user:*]` wildcards, idempotent local/test store+model bootstrap, and pinned ULID validation in `staging`/`production`.
  - Implemented `HybridRetrievalService.retrieve_authorized_children`: Qdrant Dense + Sparse RRF search -> deduplicated OpenFGA `BatchCheck` (`<= 50` checks/call) -> fail-closed `retrieval.authz.deny` `AuditLog` + post-`BatchCheck` PostgreSQL `FORCE RLS` hydration (`Document.status == "ready"`, `active_version_id == version_id`, `NOT EXISTS document_tombstones`).
- **PgBouncer-Safe Lifecycle & PII Vault Wiring (`worker/app/ingestion/`, `worker/app/pii/vault.py`, `worker/app/workflows/`)**:
  - Updated `TenantIngestionPipeline.persist_and_publish` with out-of-transaction dark vector staging (`is_active=False`, intra-tenant unchanged vector reuse) + bounded (`<= 3.0s`) locked `batch_update_points` version cutover and rollback cleanup.
  - Updated `DocumentLifecycleService.delete_document` and `ReconciliationService.reconcile` to commit Postgres tombstones and vault erasures first, then execute idempotent Qdrant hard vector deletes and paginated OpenFGA tuple purges (both `object` and child `parent` links) strictly post-commit out-of-transaction.
  - Closed `detokenize_for_authorized_actor`'s default `document_authorizer` via event-loop-safe `get_default_document_authorizer()` (`async with OpenFgaClient`).
- **Tests & Architecture Decision Record**:
  - Added 4 Phase 3A unit and live Qdrant/OpenFGA/PgBouncer integration suites across `backend/tests/` and `worker/tests/` (`60 passed`: `23` backend + `37` worker including live Hatchet E2E with ONNX FastEmbed + Qdrant, zero warnings).
  - Authored `docs/decisions/ADR-007-qdrant-hybrid-rrf-and-openfga-batchcheck.md` documenting metadata-only payloads, cross-store ordering, and shared-collection sparse `Modifier.IDF` trade-offs.

### Phase 3A.1 — Post-Audit Security Hardening (Completed — 2026-12-20)
- **Config**: HTTPS for Qdrant/OpenFGA, shared secret entropy checks, and `embedding_local_files_only=True` enforced in `staging`/`production` on `Settings`, `QdrantSettings`, and `OpenFgaSettings`.
- **Qdrant/pipeline**: run-unique staging point IDs, cutover activates only the current run's staged IDs and prunes superseded points, rollback verifies `active_version_id != version_id` under lock; server version `>= 1.20.0` verified in `ensure_and_verify_collection`.
- **Lifecycle/worker**: local staging purged first, then external cleanup across all deleted docs (plus 24h `connector_sync` tombstones) collecting errors without aborting; lazy embedder on delete paths; ONNX readiness check at worker startup.
- **OpenFGA**: invalid/nil candidate IDs returned as explicit denials (`invalid_document_id`); `write_tuples` enforces matching tenant prefix on `user`/`object`; `_BINDING_CACHE` capped at 64 entries.
- **Tests**: unit tests for nil-ID denial, cross-tenant tuple rejection, bounded cache, deployed-env config guards, and Qdrant `< 1.20.0` rejection; live tests for concurrent-writer dark staging with safe loser rollback and reconcile partial-failure resilience with 24h tombstone self-healing.

### Phase 3B — Cross-Encoder Reranker, `FORCE RLS` Parent-Child Visual Grounding, `POST /api/v1/query`, Pure-Hex RediSearch `@acl_scope_hash` Cache & 6 Isolation Canaries (Completed — 2026-12-21)
- **Post-Authz Lightweight ONNX Cross-Encoder Reranker (`backend/app/retrieval/reranker.py`)**:
  - Implemented `CrossEncoderReranker` protocol with `FastEmbedCrossEncoderReranker` (`Xenova/ms-marco-MiniLM-L-6-v2` on ARM64 `onnxruntime`, zero PyTorch/CUDA bloat, honoring `embedding_cache_dir` and `embedding_local_files_only=True` in `staging`/`production`), overflow-safe `[0.0, 1.0]` logistic sigmoid calibration, `reranker_min_score` confidence gate, and zero-network `DeterministicLexicalReranker` for offline CI.
  - Enforced strict ADR-002 / ADR-007 ordering: reranking executes out-of-transaction via `asyncio.to_thread` strictly after OpenFGA `BatchCheck` and PostgreSQL `FORCE RLS` child hydration (`Sequence[RetrievedChildChunk]`).
- **Parent-Child Context Expansion & `[0, 1]` Visual Citation Grounding (`backend/app/retrieval/expansion.py`)**:
  - Implemented `ParentContextExpander` hydrating parent `DocumentChunk` rows and `Document.title` inside `tenant_scoped_session(actor.tenant_id)` (`FORCE RLS`, `Document.status == 'ready'`, `active_version_id == version_id`, `~exists(DocumentTombstone)`).
  - Deduplicated shared `parent_chunk_id`s across top-ranked sibling children while preserving top child rank, strictly validating every JSONB bounding box against `NormalizedBBox.to_json_dict()`, unioning `[0, 1]` `bboxes`, and retaining per-child `supporting_spans` with zero raw PII.
- **Pure-Hex 4-TAG RediSearch `@acl_scope_hash` Semantic Cache (`backend/app/cache/`, `backend/app/authz/`)**:
  - Added `redis[hiredis]>=5.2.0,<6.0.0` (zero `torch`/`nvidia-`/`triton`/`scipy`/`nltk` bloat in `sentinel-backend`) and validated `RedisSettings` / `Settings` (`rediss://` TLS and `>= 32`-byte non-placeholder password in `staging`/`production`, `"local_redis_pw_change_me"` added to `FORBIDDEN_PLACEHOLDER_SECRETS`).
  - Added `OpenFgaClient.list_objects` + `OpenFgaAuthorizer.list_accessible_documents` and `AclScopeResolver` computing `@acl_scope_hash` from live OpenFGA `ListObjects` (guarded by strict `len(accessible_doc_ids) >= redis_cache_max_acl_docs` default `500`, `<= 950` below OpenFGA's `1000` ceiling) intersected with PostgreSQL `FORCE RLS` `(document_id, active_version_id)` pairs.
  - Implemented `SemanticCacheService` on Redis Stack 7.4 (`VECTOR FLAT` `FLOAT32` Cosine) with 4 injection-free pure-hex `CASESENSITIVE` `TAG` fields (`@tenant_id`, `@acl_scope_hash`, `@model_version`, `@prompt_version`), post-read raw string equality + live `(document_id, version_id)` subset verification, fail-open fallback to live retrieval on Redis errors, and zero caching of empty/refused results.
- **Authenticated `POST /api/v1/query` Endpoint, 6 Isolation Canaries & `ADR-008` (`backend/app/api/`, `backend/app/retrieval/query_service.py`, `evals/canaries/`, `docs/decisions/`)**:
  - Implemented `GroundedQueryService`, strict `extra="forbid"` Pydantic schemas (`QueryRequest`, `QueryResponse`, `GroundedCitation`, `CitedChildSpan`, `CitationBBox`), uniform `confidence_refused=True` empty-result semantics (zero existence oracles), and lazy/disposable `QueryServiceRuntime` wiring in `backend/app/main.py`.
  - Added `backend/tests/test_reranker_and_expansion.py`, `backend/tests/test_semantic_cache_and_query_api.py`, and all 6 mandatory live adversarial isolation canaries in `evals/canaries/` (`PROJECT-FALCON` vs `PROJECT-ORION`) covering Postgres `FORCE RLS`/PgBouncer, Qdrant tiered hybrid RRF, OpenFGA pre-rerank `BatchCheck` & instant revocation, Presidio PII vault RBAC+ReBAC, Redis `@acl_scope_hash` semantic cache, and `DOCUMENT_DELETED` tombstones/anti-resurrection (`77` backend+worker tests + `6` isolation canaries passing with zero warnings).
  - Authored `docs/decisions/ADR-008-onnx-reranker-parent-expansion-and-acl-semantic-cache.md`.

### Phase 3B.1 — Post-Audit Security Hardening (Completed — 2026-12-21)
- **Redis TLS**: `staging`/`production` reject `ssl_cert_reqs != required` and `ssl_check_hostname` of `false`/`0`/`no`/blank in `REDIS_URL`; `SemanticCacheService.from_settings` pins `ssl_cert_reqs="required"` + `ssl_check_hostname=True` on `rediss://`.
- **ONNX isolation & backpressure**: pinned intra-op `threads` (default `2`, `ONNX_INTRA_OP_THREADS`) on embedder/reranker; `GroundedQueryService` runs embed/rerank on dedicated bounded `ThreadPoolExecutor`s behind per-tenant then global `asyncio.Semaphore` gates with an acquire timeout. Saturation raises `QuerySaturatedError` → sanitized `429` (tenant) / `503` (global) with `Retry-After`; executors shut down in `aclose()`.
- **Init boundary & wiring**: `get_query_service` logs only `type(exc).__name__` and returns sanitized `503` (`InactiveTenantError` still `403`); `QueryServiceRuntime` derives Qdrant/OpenFGA/Redis configs from explicit `Settings` (`to_*_settings()`); every `aclose()` in init rollback/shutdown is independently guarded.
- **OpenFGA**: `_require_ulid` on `store_id`/`authorization_model_id` before any path is built; `OpenFgaClient.environment` (fail-safe default `production`) forbids `delete_store` outside `local`/`test`; `list_accessible_documents` logs a zero-ID warning on malformed/cross-tenant objects.
- **Finite floats, cache consistency**: reranker skips non-finite raw/calibrated scores, Qdrant parser rejects non-finite `point.score`, `_pack_float32_vector` converts `OverflowError` and rejects zero/underflow float32 norms (`<= 1e-12`), `ensure_index` verifies live `FT.INFO` (PREFIX, `FLAT`, `FLOAT32`, `COSINE`, `DIM`, 4 `CASESENSITIVE` TAGs) and fails closed to cache bypass, and `execute_query` skips `semantic_cache.store()` after stale-hydration/expansion drops or in-scope denials.
- **Canaries**: Canary 5 now asserts `cache_hit is False` on cold exact + paraphrased `PROJECT-ORION` probes against a warm `PROJECT-FALCON` cache (read-only cache wrapper, zero ORION keys) before ORION writes; `evals/canaries/conftest.py` tears down Redis, Qdrant, OpenFGA, staging, and Postgres in independent guards.
- **Verification (2026-12-21)**: `RUN_LIVE_HATCHET_TESTS=1 uv run pytest backend/tests worker/tests`: `132 passed` (77 prior + 55 new in `backend/tests/test_phase3b1_hardening.py`); `uv run pytest evals/canaries/`: `6 passed` with no orphaned Redis indexes; `ruff check`/`ruff format --check`, `mypy backend/app worker/app evals/canaries`, `check_rls.py` (7 tables), and the `torch`/`nvidia-`/`triton` tree guard all clean.

### Phase 4A — Spotlighting Answer Synthesis, Redis Session Memory, Authorized PDF Page Rendering with Visual PII Redaction, Canaries 07–08 & Local Demo Seed (Completed — 2026-12-21)
- **Microsoft-Style Spotlighting & Dual Grounded Answer Synthesizers (`backend/app/generation/`, `backend/app/api/query_routes.py`, `backend/app/api/schemas.py`)**:
  - Implemented `SpotlightingEngine` pre-stripping `\u02c6` (`DATAMARK_TOKEN`), control bytes, chat-template markers, and closing XML fences before interleaving `\u02c6` across untrusted tokens inside per-request 128-bit hex `<untrusted_evidence_{nonce}>` fences, paired with an $O(N)$ indirect prompt-injection clause quarantine scanner.
  - Implemented `AnswerSynthesizer` protocol with zero-API-key `GroundedExtractiveSynthesizer` (default `SYNTHESIZER_BACKEND=extractive`) and optional TLS/SSRF-hardened `OpenAICompatibleSynthesizer` (`httpx.AsyncClient(verify=True, follow_redirects=False, trust_env=False)`, deployed-env HTTPS + non-private-IP + credential-free URL enforcement, sanitized upstream error logs, and `verify_synthesized_output` leak/citation verifier).
  - Added `POST /api/v1/answer` returning `answer`, `citations`, `citation_map`, `cache_hit`, `acl_scope_hash_prefix`, `confidence_refused`, `spotlighting_applied`, `synthesizer_model`, and `session_id` while keeping `POST /api/v1/query` 100% unchanged.
- **Pure-Hex Redis Session Memory & Remaining Isolation Canaries (`backend/app/memory/`, `evals/canaries/`)**:
  - Implemented `redact_query_pii` (linear-time email, phone, SSN, Luhn credit card, mod-97 IBAN, checksum TCKN, and Bearer/JWT scrubber) and `SessionMemoryStore` (`rediss://` `ssl_cert_reqs="required"` + `ssl_check_hostname=True` parity, atomic Lua intra-tenant owner guard -> `HTTP 403` + `session.memory.deny` `AuditLog`, Turn-1 recording on warm semantic-cache hits, multi-turn semantic-cache bypass, and 0-ms OpenFGA + `FORCE RLS` historical turn filtering).
  - Added `test_canary_07_spotlighting_prompt_injection.py` and `test_canary_08_session_memory_isolation.py` completing all 8 live `PROJECT-FALCON` vs `PROJECT-ORION` isolation canaries with fault-isolated teardown across Redis, Qdrant, OpenFGA, `.data/staging/`, `.data/documents/`, and Postgres.
- **Shared HKDF/AEAD Crypto, Encrypted PDF Artifact Store & Visual PII Redaction Page Renderer (`backend/app/crypto/`, `backend/app/documents/`, `backend/app/api/document_routes.py`, `worker/app/`)**:
  - Extracted shared HKDF-SHA256 / AES-256-GCM primitives and `PII_DETOKENIZE_ROLES` into `backend/app/crypto/hkdf_aead.py` and added `pypdfium2` + `pillow` to `sentinel-backend` (zero `torch`/`nvidia-*`/`triton`/`scipy`/`nltk` bloat).
  - Updated `PresidioPiiScrubber`, `TenantIngestionPipeline`, Hatchet workflow steps, `DocumentLifecycleService`, and `erase_pii_for_document` to seal `(pdf_bytes, raw_bytes_sha256, redaction_bboxes)` inside `0600` `.data/documents/<tenant_hex>/<doc_hex>/<ver_hex>/source.pdf.enc` and purge immediately on tombstone/erasure.
  - Added `GET /api/v1/documents/{document_id}/pages/{page_no}` enforcing JWT + `DOCUMENT_READ_ROLES` + live OpenFGA `check(user, "viewer", document)` (uniform `403` + `AuditLog` on denial) + `FORCE RLS`, rendering bounded PNGs (`<= 16 MP`, `Cache-Control: private, no-store`) with solid black PII `redaction_bboxes` overlays by default and audited `PII_DETOKENIZE_ROLES` enforcement on `?unredacted=true`.
- **Strict Outermost CORS, Default-Disabled Local Demo Seed & `ADR-009` (`backend/app/main.py`, `backend/app/api/demo_routes.py`, `scripts/seed_demo.py`, `docs/decisions/`)**:
  - Configured outermost `CORSMiddleware` (`CORS_ALLOWED_ORIGINS`, `allow_credentials=False`, never `*`, HTTPS-only in `staging`/`production`), enriched `GET /api/v1/documents` (`authorized_only=true`), added default-disabled (`ENABLE_LOCAL_DEMO_ROUTES=false`) loopback-only `/api/v1/demo/*` routes with hardcoded persona constants + `scripts/seed_demo.py`, and authored `ADR-009`.
- **Verification (2026-12-21)**: `RUN_LIVE_HATCHET_TESTS=1 uv run pytest backend/tests worker/tests`: `139 passed` (zero warnings); `uv run pytest evals/canaries/`: `8 passed` (zero warnings); `ruff check`/`ruff format --check`, `mypy backend/app worker/app evals/canaries`, `check_rls.py` (7 tables), and the `torch`/`nvidia-`/`triton`/`scipy`/`nltk` tree guard all clean.

## Next Concrete Step — Phase 4B (Visual Demo Web UI & RAG Ablation Harness)
- **Phase 4B In-Scope Deliverables**:
  - Visual Demo Web UI (`web/`) in Next.js/React rendering authorized PDF pages (`GET /api/v1/documents/{id}/pages/{page_no}`), overlaying `[0, 1]` citation `bboxes` from `POST /api/v1/answer` (`citation_map`), supporting multi-turn `session_id` chat, persona switching (`Alice` / `Alex` / `Bob`), and live 0-ms OpenFGA `viewer` revocation toggle.
  - Full RAG retrieval ablation matrix (`Dense`, `BM25`, `Hybrid RRF`, `Contextual Hybrid`, `+ Cross-Encoder Reranker`) and DeepEval/RAGAS faithfulness/recall suite (`evals/`).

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
  - `127.0.0.1:8888` — Hatchet Lite v0.116.5 HTTP/UI (`7077` gRPC)

### Validation Commands
```bash
! uv tree --package sentinel-backend | grep -iE '(^| )torch |nvidia-|triton'
uv run alembic -c backend/alembic.ini upgrade head
uv run python .agents/skills/rls-audit/check_rls.py
uv run pytest backend/tests worker/tests -v
uv run pytest evals/canaries/ -v
RUN_LIVE_HATCHET_TESTS=1 uv run pytest worker/tests/test_ingestion_workflow.py -v
uv run ruff check . && uv run ruff format --check . && uv run mypy backend/app worker/app evals/canaries
```
