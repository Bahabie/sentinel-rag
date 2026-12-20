# Sentinel RAG

Zero-trust, multi-tenant Retrieval-Augmented Generation (RAG) platform engineered around defense-in-depth tenant isolation across PostgreSQL 17 Row-Level Security (RLS), PgBouncer transaction pooling, Microsoft Presidio local PII pseudonymization, Hatchet v1 durable DAG orchestration, Qdrant tiered multitenancy, OpenFGA ReBAC, and RedisVL semantic caching.

## Current Status

| Phase | Scope | Status |
| :--- | :--- | :--- |
| **Phase 0** | Monorepo scaffold, scoped rules, verification skills, safety hooks | **Completed** |
| **Phase 1** | Zero-Trust Multi-Tenant Core (Pinned Docker stack, PgBouncer + Postgres 17 `FORCE RLS`, JWT ASGI middleware, RLS catalog audit, ADRs 001–003) | **Completed** |
| **Phase 2A** | Layout Parsing & Chunking (IBM Docling `[0,1]` visual grounding BBoxes, section-bounded Parent-Child chunking, two-tier intra-tenant SHA-256 dedup, ADR-004) | **Completed** |
| **Phase 2B** | PII Vault, Hatchet Durable DAG & Lifecycle Controls (Offline Presidio + HKDF/AES-256-GCM vault, Hatchet v1 `GROUP_ROUND_ROBIN` fair queueing, atomic `active_version` publish, tombstones & Delete Circuit Breaker, ADRs 005–006) | **Completed** |
| **Phase 3A** | Tiered Qdrant Metadata-Only Hybrid Indexing (`m=0`, `payload_m=16`, `is_tenant=True`, ONNX FastEmbed Dense + BM25 RRF), Tenant-Scoped OpenFGA `schema 1.1` Pre-Rerank `BatchCheck`, Post-Authz `FORCE RLS` Hydration & Vault Document Authz (ADR-007) | **Completed** |
| **Phase 3B** | Cross-Encoder Reranker, Parent-Child Expansion, `POST /api/v1/query` Visual Citations, RedisVL `@acl_scope_hash` Cache & 6 Isolation Canaries | Planned |

## Phase 1, Phase 2 & Phase 3A Architecture Highlights

- **Zero-Trust JWT Boundary (`backend/app/security/`)**: Pure-ASGI `ZeroTrustJWTMiddleware` extracts `tenant_id` (non-nil UUID), `user_id`, and `roles` strictly from signed JWT claims into an immutable request-scoped `ContextVar` and resets it in `finally:`.
- **Role-Separated PostgreSQL 17 `FORCE RLS` (`deploy/postgres/`, `backend/alembic/`)**:
  - `migration_owner` owns schema DDL directly on `:5432`; `app_user` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`) connects exclusively through PgBouncer (`:6432`, `POOL_MODE=transaction`, `scram-sha-256`).
  - All 7 tenant-scoped tables (`tenants`, `documents`, `audit_logs`, `document_versions`, `document_chunks`, `pii_vault_entries`, `document_tombstones`) enforce composite `(tenant_id, id)` PKs, leading-`tenant_id` indexes/FKs, `ENABLE` + `FORCE ROW LEVEL SECURITY`, and table-specific least-privilege grants audited by `.agents/skills/rls-audit/check_rls.py`.
- **Layout-Aware Parsing, Pre-Chunking PII Pseudonymization & Parent-Child Diffing (`worker/app/`)**:
  - `DoclingParser` extracts reading-order sections, Markdown tables, and top-left `[0.0, 1.0]` normalized bounding boxes outside database transactions.
  - `PresidioPiiScrubber` runs 100% locally (`en_core_web_sm` + offline email, multi-region phone, IBAN, SSN, credit card, and Turkish TCKN checksum recognizers + two-pass document entity consistency) **before** chunking or `ContextEnricher`, replacing PII with tenant-keyed HMAC placeholders (`[ENTITY_<16-hex>]`) and sealing originals into `pii_vault_entries` under per-tenant HKDF-SHA256 / AES-256-GCM keys with AAD row binding.
  - Role-gated `detokenize_for_authorized_actor` commits an `audit_logs` entry before releasing plaintext; GDPR/KVKK erasure runs exclusively through the locked `SECURITY DEFINER` function `public.erase_pii_vault_entries`.
- **Hatchet v1 Durable DAG, Encrypted Staging & Lifecycle Safety (`worker/app/workflows/`, `worker/app/ingestion/lifecycle.py`)**:
  - Pinned `hatchet-lite:v0.116.5` (`SERVER_MSGQUEUE_KIND=postgres` in isolated `hatchet` DB, ~34 MiB idle RSS) orchestrates `parse_document` -> `scrub_pii_and_chunk` -> `persist_and_swap_version` under `ConcurrencyExpression("input.tenant_id", GROUP_ROUND_ROBIN)`.
  - `EncryptedStagingStore` keeps raw bytes and intermediate step state out of Hatchet's database (`0600` AES-256-GCM files bound to `tenant_id` via AAD).
  - `publish_active_version` validates persisted chunk counts before advancing `documents.active_version_*` atomically; `DocumentTombstone` prevents delayed resurrection; `ReconciliationService` trips a configurable Delete Circuit Breaker (`> 25%` or `0`-document drop above `min_corpus=10`) with `decision="deny"` audit alerts.
- **Tiered Qdrant Metadata-Only Hybrid Indexing & OpenFGA `BatchCheck` (`backend/app/retrieval/`, `backend/app/authz/`, `deploy/openfga/model.fga`)**:
  - Single Qdrant (`v1.20.3`) collection per embedding model configured with `m=0`, `payload_m=16`, pre-upsert `tenant_id` (`is_tenant=True`) keyword index, local ONNX FastEmbed (`BAAI/bge-small-en-v1.5` + `Qdrant/bm25` with `Modifier.IDF`), and strictly metadata-only child payloads (zero corpus text stored in Qdrant).
  - Tenant-scoped OpenFGA `schema 1.1` model (`user:<tid>/<uid>`, `group:<tid>/<gid>`, `folder:<tid>/<fid>`, `document:<tid>/<did>`) executes post-ANN / pre-rerank `BatchCheck`, writes `decision="deny"` `AuditLog` entries on unauthorized candidates, hydrates surviving child chunks from PostgreSQL under `FORCE RLS`, and enforces document-level access in `detokenize_for_authorized_actor`.

## Repository Layout (Verified Phase 1 + Phase 2)

```text
.
├── .agents/
│   ├── hooks.json                          # PreToolUse / PostToolUse safety & ruff hooks
│   ├── rules/                              # Scoped engineering & security rules
│   └── skills/rls-audit/check_rls.py       # 7-table pg_catalog RLS, grant & SECURITY DEFINER verifier
├── backend/
│   ├── alembic/                            # Async migration runner & migrations 0001..0003
│   ├── app/
│   │   ├── api/routes.py                   # /healthz, /api/v1/context, /api/v1/documents
│   │   ├── authz/                          # OpenFGA schema 1.1 manifest, bootstrap & BatchCheck
│   │   ├── core/config.py                  # Validated environment, Qdrant & OpenFGA settings
│   │   ├── db/{models.py,session.py}       # 7 composite-key ORM models & PgBouncer RLS session
│   │   ├── retrieval/                      # ONNX/deterministic embedders, Qdrant store & RLS hydration
│   │   ├── security/{auth.py,context.py}   # Pure-ASGI JWT middleware & immutable ContextVar
│   │   └── main.py                         # FastAPI application factory
│   └── tests/                              # JWT, PgBouncer RLS, OpenFGA & Qdrant hybrid retrieval suites
├── deploy/
│   ├── openfga/model.fga                   # Tenant-scoped OpenFGA schema 1.1 authorization model
│   └── postgres/
│       ├── bootstrap/10-hatchet-db.sh      # Idempotent isolated hatchet_user / hatchet DB bootstrap
│       └── init/01-init-roles-and-dbs.sh   # Cluster role & isolated database init script
├── docs/decisions/                         # MADR v4 ADRs (ADR-001 through ADR-007)
├── worker/
│   ├── app/
│   │   ├── chunking/                       # Section-bounded Parent-Child chunker & ContextEnricher
│   │   ├── dedup/                          # NFC canonicalization, UUIDv5 IDs & Tier-2 chunk differ
│   │   ├── ingestion/{pipeline.py,lifecycle.py} # Atomic publish, tombstones & Delete Circuit Breaker
│   │   ├── parsers/                        # Hardened IBM Docling layout parser & [0,1] BBoxes
│   │   ├── pii/                            # Offline Presidio scrubber, HKDF/AES-GCM vault & erasure
│   │   ├── workflows/                      # Hatchet v1 3-step DAG, encrypted staging & worker CLI
│   │   └── config.py                       # Validated WORKER_* settings
│   └── tests/                              # Parser, PII vault, lifecycle, breaker & Hatchet E2E suites
├── docker-compose.yml                      # Loopback-pinned Postgres 17, PgBouncer, Qdrant, Redis, OpenFGA, Hatchet
└── pyproject.toml                          # Python 3.12 uv workspace configuration
```

## Local Quickstart

### 1. Environment & Container Stack
```bash
cp .env.example .env
# Populate local secrets in .env (including a 32-byte base64 PII_VAULT_ENCRYPTION_KEY and two 32-byte HATCHET_COOKIE_SECRETS)

# On macOS with Colima (Apple Virtualization):
colima start --cpu 4 --memory 4 --vm-type vz --vz-rosetta

# Bring up all pinned infrastructure containers (127.0.0.1 only) and wait for healthchecks:
docker compose up -d --wait
docker compose ps

# Mint a local Hatchet worker token and save it as HATCHET_CLIENT_TOKEN in .env:
HATCHET_TENANT_ID=$(docker compose exec -T postgres psql -U hatchet_user -d hatchet -tAq -c 'SELECT id FROM "Tenant" WHERE "schedulerPartitionId" IS NOT NULL LIMIT 1')
docker compose exec -T hatchet-lite /hatchet-admin token create --config /config --tenant-id "${HATCHET_TENANT_ID}" --name sentinel-local-worker
```

### 2. Python Workspace & Database Migrations
```bash
uv sync
uv run alembic -c backend/alembic.ini upgrade head
```

### 3. Run Phase 1 + Phase 2 Verification Gates
```bash
# 1. PostgreSQL catalog, 7-table grant matrix & SECURITY DEFINER audit (must exit 0)
uv run python .agents/skills/rls-audit/check_rls.py

# 2. Full backend + worker unit, PgBouncer FORCE RLS, and live Hatchet DAG test suites
uv run pytest backend/tests worker/tests -v

# 3. Lint, format, and strict static type checks
uv run ruff check . && uv run ruff format --check . && uv run mypy backend/app worker/app
```

## Architecture Decision Records

- [ADR-001: Shared-Schema PostgreSQL 17 FORCE RLS and Qdrant Tiered Multitenancy](docs/decisions/ADR-001-postgres-rls-qdrant-tiered.md)
- [ADR-002: Two-Layer Hybrid Authorization with OpenFGA ReBAC Before Reranking](docs/decisions/ADR-002-openfga-hybrid-rebac.md)
- [ADR-003: PgBouncer Transaction Pooling with Two-Step Verified Transaction-Local RLS Binding](docs/decisions/ADR-003-pgbouncer-rls-session-isolation.md)
- [ADR-004: IBM Docling Layout Parser, Top-Left Normalized Visual Grounding, and Two-Tier Intra-Tenant Deduplication](docs/decisions/ADR-004-docling-parser-and-visual-grounding.md)
- [ADR-005: Hatchet v1 PostgreSQL-Backed Durable Ingestion DAG, Per-Tenant Round-Robin Fair Queueing, and Encrypted Artifact Staging](docs/decisions/ADR-005-hatchet-durable-ingestion-and-fair-queueing.md)
- [ADR-006: Local Microsoft Presidio PII Scrubbing and Per-Tenant HKDF/AES-256-GCM Pseudonymization Vault](docs/decisions/ADR-006-presidio-pii-pseudonymization-vault.md)
- [ADR-007: Metadata-Only Qdrant Hybrid RRF Indexing, Tenant-Scoped OpenFGA `schema 1.1` `BatchCheck`, and Post-Authz `FORCE RLS` Hydration](docs/decisions/ADR-007-qdrant-hybrid-rrf-and-openfga-batchcheck.md)
