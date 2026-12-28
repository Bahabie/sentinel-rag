# Sentinel RAG

[![CI](https://github.com/Bahabie/sentinel-rag/actions/workflows/ci.yml/badge.svg)](https://github.com/Bahabie/sentinel-rag/actions/workflows/ci.yml)

**Your AI should only know what *you* are allowed to see.**

Sentinel RAG is a zero-trust, multi-tenant Retrieval-Augmented Generation (RAG) platform that lets organizations connect internal PDFs and documents to AI—without risking data leaks, cross-company exposure, PII spills, or prompt-injection attacks.

---

## Why Sentinel RAG?

Most AI document assistants treat security as an afterthought. If two companies, teams, or clients share a system, a single misconfigured filter can leak confidential files into someone else's answer.

Sentinel RAG fixes this from the ground up:

- **Strict tenant boundaries** — Every user only ever searches and reads their own organization's data, enforced at the database, vector store, cache, and API layers.
- **Instant permission changes** — Revoke a user's access to a sensitive document and it disappears from AI answers and cached results immediately (0 ms delay).
- **Automatic privacy protection** — Personal data (names, emails, phone numbers, IBANs, SSNs, credit cards, national IDs) is detected and scrubbed locally *before* documents are indexed, and masked with black bars on rendered PDF pages by default.
- **Verifiable, click-to-source answers** — Every AI answer links directly to the exact highlighted paragraph on the original PDF page, so you can verify facts in seconds.
- **Built-in prompt-injection defense** — Untrusted document text is isolated and fenced before reaching the language model, stopping hidden instructions from hijacking responses.
- **Fast by default** — Permission-aware semantic caching returns repeat answers in **~27 ms** (**12× faster** than cold retrieval) without ever serving stale or unauthorized data.

---

## How It Works

1. **Upload & Protect** — Documents are parsed locally to preserve tables and page layouts. Sensitive personal information is automatically redacted and locked in a per-tenant encrypted vault before anything is chunked or indexed.
2. **Search With Permissions First** — When someone asks a question, Sentinel RAG runs hybrid search (meaning + exact keywords) and checks live access permissions *before* any document content reaches the reranker or AI.
3. **Answer With Proof** — Surviving snippets are safely fenced against prompt injection, turned into a grounded answer, and paired with exact `[0, 1]` bounding boxes so the Next.js workbench highlights the source right on the PDF.

---

## Performance at a Glance

Measured on an Apple Silicon laptop running a 4 GB local VM:

| Metric | Result |
| :--- | :--- |
| **Warm Cached Query (p50)** | **`26.67 ms`** (**`12.09×` faster** than cold queries) |
| **Cold Query (p50)** | **`322.40 ms`** (hybrid search + local CPU reranking) |
| **Burst Resilience (`N=16` concurrent)** | **`0` server errors** — clean `429` backpressure with `Retry-After` |
| **Retrieval Precision (`Hit@1`)** | **`+8.3 pp` lift** (`0.5833` → `0.6667`) with local ONNX reranking |

---

## Try the Live Demo

You can spin up the full stack locally with two sample organizations (`PROJECT-FALCON` and `PROJECT-ORION`) and watch live permission revocation and PII redaction in action.

### 1. Start the infrastructure

```bash
cp .env.example .env
# Add your local secrets in .env (including PII_VAULT_ENCRYPTION_KEY and HATCHET_COOKIE_SECRETS)

# macOS (Colima):
colima start --cpu 4 --memory 4 --vm-type vz --vz-rosetta

docker compose up -d --wait
uv sync
uv run alembic -c backend/alembic.ini upgrade head
```

### 2. Seed sample data & launch the app

```bash
# Terminal 1 — seed demo PDFs, PII masks, and access rules
uv run python scripts/seed_demo.py

# Terminal 2 — start the API
ENABLE_LOCAL_DEMO_ROUTES=true uv run uvicorn backend.app.main:app --host 127.0.0.1 --port 8000

# Terminal 3 — start the web workbench
pnpm --dir web install && pnpm --dir web dev
```

Open **`http://localhost:3000`** to switch between demo users, ask questions, inspect highlighted PDF sources, toggle black PII redaction masks, and revoke document access live.

---

## Built With

- **Backend & AI:** Python 3.12, FastAPI, IBM Docling, Microsoft Presidio, FastEmbed (ONNX), Qdrant
- **Data & Security:** PostgreSQL 17 (`FORCE RLS`), PgBouncer, OpenFGA (ReBAC), Redis Stack, Hatchet v1
- **Frontend:** Next.js 15, React 19, TypeScript, Tailwind CSS v4

---

## Go Deeper (For Engineers)

<details>
<summary><strong>Click to expand architecture internals, benchmarks, repository layout &amp; verification gates</strong></summary>

### Architecture & Security Design

- **Zero-Trust JWT Boundary (`backend/app/security/`)**: Pure-ASGI `ZeroTrustJWTMiddleware` extracts `tenant_id` (non-nil UUID), `user_id`, and `roles` strictly from signed JWT claims into an immutable request-scoped `ContextVar` and resets it in `finally:`.
- **Role-Separated PostgreSQL 17 `FORCE RLS` (`deploy/postgres/`, `backend/alembic/`)**:
  - `migration_owner` owns schema DDL directly on `:5432`; `app_user` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`) connects exclusively through PgBouncer (`:6432`, `POOL_MODE=transaction`, `scram-sha-256`).
  - All 7 tenant-scoped tables (`tenants`, `documents`, `audit_logs`, `document_versions`, `document_chunks`, `pii_vault_entries`, `document_tombstones`) enforce composite `(tenant_id, id)` PKs, leading-`tenant_id` indexes/FKs, `ENABLE` + `FORCE ROW LEVEL SECURITY`, and least-privilege grants verified by `.agents/skills/rls-audit/check_rls.py`.
- **Layout-Aware Parsing, Pre-Chunking PII Vault & Parent-Child Diffing (`worker/app/`)**:
  - `DoclingParser` extracts reading-order sections, Markdown tables, and top-left `[0.0, 1.0]` normalized bounding boxes outside database transactions.
  - `PresidioPiiScrubber` runs 100% locally (`en_core_web_sm` + offline email, multi-region phone, IBAN, SSN, credit card, and Turkish TCKN checksum recognizers + two-pass document entity consistency) **before** chunking or `ContextEnricher`, replacing PII with tenant-keyed HMAC placeholders (`[ENTITY_<16-hex>]`) and sealing originals into `pii_vault_entries` under per-tenant HKDF-SHA256 / AES-256-GCM keys with AAD row binding.
  - Role-gated `detokenize_for_authorized_actor` commits an `audit_logs` entry before releasing plaintext; GDPR/KVKK erasure executes exclusively through the locked `SECURITY DEFINER` function `public.erase_pii_vault_entries` (`search_path = pg_catalog, public, pg_temp`).
- **Hatchet v1 Durable DAG, Encrypted Staging & Lifecycle Safety (`worker/app/workflows/`, `worker/app/ingestion/lifecycle.py`)**:
  - Pinned `hatchet-lite:v0.116.5` (`SERVER_MSGQUEUE_KIND=postgres` in isolated `hatchet` DB, ~34 MiB idle RSS) orchestrates `parse_document -> scrub_pii_and_chunk -> persist_and_swap_version` under `ConcurrencyExpression("input.tenant_id", GROUP_ROUND_ROBIN)`.
  - `EncryptedStagingStore` keeps raw bytes and intermediate step state out of Hatchet's database (`0600` AES-256-GCM files bound to `tenant_id` and `run_id` via AAD).
  - `publish_active_version` validates persisted chunk counts before advancing `documents.active_version_*` atomically; `DocumentTombstone` prevents delayed resurrection; `ReconciliationService` trips a configurable Delete Circuit Breaker (`> 25%` or `0`-document drop above `min_corpus=10`) with `decision="deny"` audit alerts.
- **Tiered Qdrant Metadata-Only Hybrid Indexing & OpenFGA `BatchCheck` (`backend/app/retrieval/`, `backend/app/authz/`, `deploy/openfga/model.fga`)**:
  - Single Qdrant (`v1.20.3`) collection per embedding model configured with `m=0`, `payload_m=16`, pre-upsert `tenant_id` (`is_tenant=True`) keyword index, local ONNX FastEmbed (`BAAI/bge-small-en-v1.5` + `Qdrant/bm25` with `Modifier.IDF`), and strictly metadata-only child payloads (zero corpus text stored in Qdrant).
  - Tenant-scoped OpenFGA `schema 1.1` model (`user:<tid>/<uid>`, `group:<tid>/<gid>`, `folder:<tid>/<fid>`, `document:<tid>/<did>`) executes post-ANN / pre-rerank `BatchCheck`, writes `decision="deny"` `AuditLog` entries on unauthorized candidates, hydrates surviving child chunks from PostgreSQL under `FORCE RLS`, and enforces document-level access in `detokenize_for_authorized_actor`.
- **Post-Authz ONNX Reranking, Parent-Child Grounding & `@acl_scope_hash` Semantic Cache (`backend/app/retrieval/`, `backend/app/cache/`, `backend/app/api/query_routes.py`, `evals/canaries/`)**:
  - `FastEmbedCrossEncoderReranker` (`Xenova/ms-marco-MiniLM-L-6-v2` CPU ONNX) runs strictly out-of-transaction on isolated bounded executors behind per-tenant and global concurrency gates after OpenFGA `BatchCheck` + `FORCE RLS` child hydration, followed by `ParentContextExpander` deduplicating shared `parent_chunk_id`s while preserving top child rank and validated `[0, 1]` PDF `bboxes` (`supporting_spans`) for `POST /api/v1/query`.
  - `AclScopeResolver` + `SemanticCacheService` enforce 4 pure-hex RediSearch `TAG` predicates (`@tenant_id`, `@acl_scope_hash`, `@model_version`, `@prompt_version`) over a `FLAT` Cosine index on Redis Stack 7.4, deriving `@acl_scope_hash` live from OpenFGA `ListObjects` (`< 500` truncation-safe guard) intersected with PostgreSQL `FORCE RLS` `(document_id, active_version_id)` pairs.
  - Uniform `confidence_refused=True` empty-result semantics prevent unauthorized document existence oracles, verified continuously across all 8 adversarial `PROJECT-FALCON` vs `PROJECT-ORION` isolation canaries in `evals/canaries/`.
- **Spotlighting Answer Synthesis, Session Memory & Visual PII-Redacted PDF Rendering (`backend/app/generation/`, `backend/app/memory/`, `backend/app/documents/`, `backend/app/api/document_routes.py`)**:
  - `SpotlightingEngine` wraps authorized citations in per-request 128-bit hex `<untrusted_evidence_{nonce}>` tags with spoof-proof `\u02c6` token datamarking and $O(N)$ indirect prompt-injection quarantine, powering `POST /api/v1/answer` via deterministic `GroundedExtractiveSynthesizer` (zero-API-key default) or optional TLS/SSRF-hardened `OpenAICompatibleSynthesizer`.
  - `SessionMemoryStore` isolates multi-turn follow-up context under pure-hex `tenant_id` + `sha256(user_id)` + `session_id` Redis keys with atomic Lua ownership checks, `redact_query_pii` sanitization, and live 0-ms OpenFGA `BatchCheck` re-verification of historical turns.
  - `EncryptedDocumentArtifactStore` seals source PDFs and Presidio `[0, 1]` PII `redaction_bboxes` inside `0600` per-tenant AES-256-GCM `.data/documents/.../source.pdf.enc` bundles (purged on tombstone/erasure); `GET /api/v1/documents/{document_id}/pages/{page_no}` renders bounded PNGs via `pypdfium2` on a dedicated single-worker executor with solid black PII masks by default (`?unredacted=true` gated by `PII_DETOKENIZE_ROLES` + pre-committed `AuditLog`).

### Detailed Benchmarks & Retrieval Ablation

#### Live API Latency & Backpressure (`loadtests/bench_query_and_answer.py`)

Measured on an Apple Silicon host with a 4 GB Colima VM (full optimization backlog in [`OPTIMIZATIONS.md`](OPTIMIZATIONS.md)):

| Scenario | Requests | p50 Latency | p95 Latency | Outcomes |
| :--- | :---: | :---: | :---: | :--- |
| **Cold `POST /api/v1/query`** (`use_cache=False`) | 12 | `322.40 ms` | `347.22 ms` | `200:12`, `0` 500s |
| **Warm Semantic Cache** (`use_cache=True`) | 16 | `26.67 ms` (**`12.09x`** speedup) | `31.28 ms` | `100.0%` cache hit, `0` 500s |
| **Single-Tenant Backpressure Burst** (`N=16` concurrent, `use_cache=False`) | 16 | — | — | `200:9`, `429:7` (`Retry-After` on all `429`s), `0` 500s |

#### 4-Way Retrieval Ablation (`evals/ablation/BENCHMARK_RESULTS.md`)

Measured empirically against Qdrant `v1.20.3` (`m=0`, `payload_m=16`, `is_tenant=True`) and local CPU/ONNX Runtime over `sentinel-ablation-v1.0` (`48` technical passages across 4 domains, `24` diagnostic queries spanning exact identifiers, zero-overlap conceptual paraphrases, and adversarial distractors):

| Configuration | Recall@5 | MRR@5 | NDCG@5 | Hit@1 | p50 Latency (ms) | p95 Latency (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Dense-Only** (`BAAI/bge-small-en-v1.5`) | `1.0000` | `0.7604` | `0.8225` | `0.5417` | `12.39` | `15.60` |
| **BM25 Sparse-Only** (`Qdrant/bm25` + `Modifier.IDF`) | `0.9583` | `0.7639` | `0.8145` | `0.5833` | `11.88` | `15.28` |
| **Hybrid RRF** (Dense + BM25 RRF fusion) | `0.9583` | `0.7708` | `0.8199` | `0.5833` | `12.35` | `15.30` |
| **Hybrid RRF + Cross-Encoder Reranker** (`Xenova/ms-marco-MiniLM-L-6-v2` ONNX) | `0.9583` | `0.8056` | `0.8452` | `0.6667` | `343.41` | `386.44` |

```bash
# Run live Qdrant + ONNX ablation benchmark (writes evals/ablation/BENCHMARK_RESULTS.md):
uv run python -m evals.ablation.run_ablation --mode live

# Run deterministic zero-Docker in-memory ablation verification:
uv run python -m evals.ablation.run_ablation --mode offline
```

### Repository Layout

```text
.
├── .agents/
│   ├── hooks.json                          # PreToolUse / PostToolUse safety & ruff hooks
│   ├── rules/                              # Scoped engineering & security rules
│   └── skills/rls-audit/check_rls.py       # 7-table pg_catalog RLS, grant & SECURITY DEFINER verifier
├── .github/workflows/ci.yml                # Zero-bloat GitHub Actions CI (Python quality/offline tests + Next.js build)
├── backend/
│   ├── alembic/                            # Async migration runner & migrations 0001..0003
│   ├── app/
│   │   ├── api/{routes.py,query_routes.py,document_routes.py,demo_routes.py,schemas.py}
│   │   ├── authz/                          # OpenFGA schema 1.1 manifest, bootstrap, ListObjects & BatchCheck
│   │   ├── cache/{acl_scope.py,semantic_cache.py} # Live @acl_scope_hash resolver & 4-TAG RediSearch cache
│   │   ├── core/config.py                  # Validated environment, Qdrant, OpenFGA, Redis, LLM & CORS settings
│   │   ├── crypto/hkdf_aead.py             # Shared per-tenant HKDF-SHA256 & AES-256-GCM primitives
│   │   ├── db/{models.py,session.py}       # 7 composite-key ORM models & PgBouncer RLS session
│   │   ├── documents/{artifact_store.py,pdf_renderer.py} # Encrypted PDF + PII BBox store & pypdfium2 renderer
│   │   ├── generation/                     # Spotlighting engine, extractive & OpenAI-compat synthesizers
│   │   ├── memory/                         # Query PII redactor & Lua-guarded Redis session memory
│   │   ├── retrieval/                      # ONNX embedders/reranker, Qdrant store, RLS parent expansion
│   │   ├── security/{auth.py,context.py}   # Pure-ASGI JWT middleware & immutable ContextVar
│   │   └── main.py                         # FastAPI application factory, outermost CORS & lifespan teardown
│   └── tests/                              # JWT, RLS, OpenFGA, Qdrant, Spotlighting, memory & PDF suites
├── deploy/
│   ├── openfga/model.fga                   # Tenant-scoped OpenFGA schema 1.1 authorization model
│   └── postgres/
│       ├── bootstrap/10-hatchet-db.sh      # Idempotent isolated hatchet_user / hatchet DB bootstrap
│       └── init/01-init-roles-and-dbs.sh   # Cluster role & isolated database init script
├── docs/decisions/                         # MADR v4 ADRs (ADR-001 through ADR-009)
├── evals/
│   ├── ablation/                           # 4-way retrieval ablation runner, IR metrics & BENCHMARK_RESULTS.md
│   └── canaries/                           # Mandatory 8-test live PROJECT-FALCON vs PROJECT-ORION canaries
├── loadtests/                              # Async httpx cold/warm cache & backpressure burst benchmark
├── scripts/seed_demo.py                    # Idempotent local demo PDF & OpenFGA tuple seeder
├── web/                                    # Next.js 15 + React 19 + Tailwind v4 zero-trust visual grounding UI
│   └── src/
│       ├── app/{layout.tsx,page.tsx,globals.css}
│       ├── components/{TopSecurityBar.tsx,QueryAndCorpusPane.tsx,PdfGroundingViewer.tsx}
│       └── lib/{api.ts,types.ts}
├── worker/
│   ├── app/
│   │   ├── chunking/                       # Section-bounded Parent-Child chunker & ContextEnricher
│   │   ├── dedup/                          # NFC canonicalization, UUIDv5 IDs & Tier-2 chunk differ
│   │   ├── ingestion/{pipeline.py,lifecycle.py} # Atomic publish, tombstones & Delete Circuit Breaker
│   │   ├── parsers/                        # Hardened IBM Docling layout parser & [0,1] BBoxes
│   │   ├── pii/                            # Offline Presidio scrubber, HKDF/AES-GCM vault & erasure
│   │   ├── workflows/                      # Hatchet v1 3-step DAG, encrypted staging & worker CLI
│   │   └── config.py                       # Validated WORKER_* settings & transport security guard
│   └── tests/                              # Parser, PII vault, lifecycle, breaker & Hatchet E2E suites
├── docker-compose.yml                      # Loopback-pinned Postgres 17, PgBouncer, Qdrant, Redis, OpenFGA, Hatchet
├── OPTIMIZATIONS.md                        # Read-only performance, scalability & operational backlog
└── pyproject.toml                          # Python 3.12 uv workspace configuration
```

### Verification Gates

```bash
# 1. PostgreSQL catalog, 7-table grant matrix & SECURITY DEFINER audit (must exit 0)
uv run python .agents/skills/rls-audit/check_rls.py

# 2. Full backend + worker unit, PgBouncer FORCE RLS, Qdrant, OpenFGA, Redis & Hatchet suites
RUN_LIVE_HATCHET_TESTS=1 uv run pytest backend/tests worker/tests -v

# 3. Mandatory 8-canary cross-tenant isolation suite (PROJECT-FALCON vs PROJECT-ORION)
uv run pytest evals/canaries/ -v

# 4. Lint, format, zero-bloat guard, and strict static type checks
! uv tree --package sentinel-backend | grep -iE '(^| )torch |nvidia-|triton|scipy|nltk'
uv run ruff check . && uv run ruff format --check . && uv run mypy backend/app worker/app evals/canaries evals/ablation loadtests

# 5. Frontend strict typecheck, lint & production build
pnpm --dir web typecheck && pnpm --dir web lint && pnpm --dir web build
```

### Architecture Decision Records

- [ADR-001: Shared-Schema PostgreSQL 17 FORCE RLS and Qdrant Tiered Multitenancy](docs/decisions/ADR-001-postgres-rls-qdrant-tiered.md)
- [ADR-002: Two-Layer Hybrid Authorization with OpenFGA ReBAC Before Reranking](docs/decisions/ADR-002-openfga-hybrid-rebac.md)
- [ADR-003: PgBouncer Transaction Pooling with Two-Step Verified Transaction-Local RLS Binding](docs/decisions/ADR-003-pgbouncer-rls-session-isolation.md)
- [ADR-004: IBM Docling Layout Parser, Top-Left Normalized Visual Grounding, and Two-Tier Intra-Tenant Deduplication](docs/decisions/ADR-004-docling-parser-and-visual-grounding.md)
- [ADR-005: Hatchet v1 PostgreSQL-Backed Durable Ingestion DAG, Per-Tenant Round-Robin Fair Queueing, and Encrypted Artifact Staging](docs/decisions/ADR-005-hatchet-durable-ingestion-and-fair-queueing.md)
- [ADR-006: Local Microsoft Presidio PII Scrubbing and Per-Tenant HKDF/AES-256-GCM Pseudonymization Vault](docs/decisions/ADR-006-presidio-pii-pseudonymization-vault.md)
- [ADR-007: Metadata-Only Qdrant Hybrid RRF Indexing, Tenant-Scoped OpenFGA `schema 1.1` `BatchCheck`, and Post-Authz `FORCE RLS` Hydration](docs/decisions/ADR-007-qdrant-hybrid-rrf-and-openfga-batchcheck.md)
- [ADR-008: Post-Authz ONNX Cross-Encoder Reranking, `FORCE RLS` Parent-Child Visual Grounding, and Pure-Hex RediSearch `@acl_scope_hash` Semantic Caching](docs/decisions/ADR-008-onnx-reranker-parent-expansion-and-acl-semantic-cache.md)
- [ADR-009: Microsoft-Style Spotlighting Answer Synthesis, Pure-Hex Redis Session Memory, and Encrypted PDF Page Rendering with Visual PII Redaction Overlays](docs/decisions/ADR-009-spotlighting-synthesis-session-memory-and-authorized-pdf-rendering.md)

</details>

---

## Credits & Asset Attribution

- **[Glassmorphism Icon Set](https://www.behance.net/gallery/210961753/Glassmorphism-Icon-Set-Free-Download-(png)) (`web/public/icons/`):** Designed by [Selin Kılıç](https://www.behance.net/selinncreates), used in this non-commercial open-source project with the designer's explicit permission. All rights to these icons remain with the original designer and are excluded from this repository's source code license.
