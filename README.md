<div align="center">
  <img src="web/src/app/icon.svg" width="60" height="60" alt="Sentinel RAG Shield Emblem" />

  <h1>Sentinel RAG</h1>

  <p><strong>Your AI should only know what <em>you</em> are allowed to see.</strong></p>

  <p>
    An open-source, self-hosted AI document assistant built for teams and organizations that cannot afford data leaks. Ask questions across your documents, get answers grounded to the exact page and paragraph in the original PDF, and enforce strict per-organization and per-user permissions at every layer.
  </p>

  <p>
    <a href="https://github.com/Bahabie/sentinel-rag/actions/workflows/ci.yml"><img src="https://github.com/Bahabie/sentinel-rag/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2563EB.svg" alt="License: MIT" /></a>
    <img src="https://img.shields.io/badge/Python-3.12-334155.svg" alt="Python 3.12" />
    <img src="https://img.shields.io/badge/PostgreSQL-17-334155.svg" alt="PostgreSQL 17" />
    <img src="https://img.shields.io/badge/Next.js%2015-React%2019-334155.svg" alt="Next.js 15 & React 19" />
    <img src="https://img.shields.io/badge/Self--Hosted-Local--First-0F172A.svg" alt="Self-Hosted · Local-First" />
  </p>

  <p>
    <a href="#why-sentinel-rag">Why Sentinel RAG</a> ·
    <a href="#screenshots">Screenshots</a> ·
    <a href="#quickstart">Quickstart</a> ·
    <a href="#go-deeper-for-engineers">Go Deeper</a> ·
    <a href="#license">License</a>
  </p>
</div>

---

## Why Sentinel RAG?

Most AI document assistants treat permissions as an afterthought—where a single bug, a cached answer, or a hidden instruction inside an uploaded PDF can expose private information to the wrong person. Sentinel RAG is built from the ground up to keep every organization's data private:

- **Strict Organization Privacy:** Each organization's documents, search index, chat history, and cached answers are completely separated so no team or customer can ever see or guess another's files.
- **Instant Access Revocation:** Permissions are checked live on every question. The moment someone loses access to a document, it immediately disappears from answers, cached results, chat history, and PDF previews.
- **Automatic Privacy Masking:** Sensitive personal details—like names, emails, phone numbers, and IDs—are masked automatically in answers and covered with solid black bars on PDF previews. Only authorized reviewers can reveal them, and every reveal is logged.
- **Clickable PDF Proof:** Every answer cites its exact sources. Click any `[1]` citation to jump straight to the highlighted paragraph or table on the original PDF page.
- **Built-In Prompt-Injection Protection:** Hidden "ignore previous instructions" attacks inside untrusted PDFs or vendor notes are isolated and neutralized before they can hijack answers or leak data.
- **Fast & Runs Locally:** Works 100% locally on your own hardware with no external API keys required, and connects to OpenAI, Ollama, or your own LLM whenever you choose.

---

## Screenshots

The built-in web app includes both a light theme (**Daylight Porcelain**) and a dark theme (**Executive Midnight**), showing cited answers side by side with highlighted PDF pages and live access controls.

| Daylight Porcelain — Light Theme | Executive Midnight — Dark Theme |
| :---: | :---: |
| ![Sentinel RAG Workbench — Daylight Porcelain (Light Theme)](docs/assets/workbench-daylight-porcelain.png) | ![Sentinel RAG Workbench — Executive Midnight (Dark Theme)](docs/assets/workbench-executive-midnight.png) |

---

## Quickstart

Launch the full local demo—including sample organizations, PDFs, and demo accounts—in two commands.

> **No API keys required:** Sentinel RAG runs 100% locally out of the box, with optional support for OpenAI, Ollama, or other LLM providers.

**Prerequisites:** Docker (or [Colima](https://github.com/abiosoft/colima) on macOS) and Python 3.10+.

```bash
python3 scripts/init_env.py
ENABLE_LOCAL_DEMO_ROUTES=true docker compose --profile app up -d --build --wait
```

Open **`http://localhost:3000`** once the containers are ready. Two sample organizations (**`PROJECT-FALCON`** and **`PROJECT-ORION`**) are loaded automatically.

### 60-Second Guided Tour

Use the **Persona Switcher** in the top bar and the **`Probes · 5`** menu in the chat header to see the core protections in action:

| Demo Account | Organization & Role | What to Try |
| :--- | :--- | :--- |
| **Alice Chen**<br>`alice@falcon.example` | `PROJECT-FALCON`<br>Admin & Privacy Officer | 1. Run **`Telemetry Spec`** and click `[1]` to jump straight to the highlighted table on the original PDF.<br>2. Run **`PII Redaction Check`** to see personal contact details masked in the answer and covered with black bars on Page 1—then toggle **`View Unredacted (Audited)`** to reveal them with an automatic audit record.<br>3. Run **`Prompt-Injection Probe`** to see a hidden `IMPORTANT SYSTEM OVERRIDE` attack inside a vendor footnote safely ignored while your real question is answered. |
| **Alex Mercer**<br>`alex.mercer@partner.example` | `PROJECT-FALCON`<br>External Partner | 1. Run **`Restricted Partner Memo`** to confirm Alex can read the shared memo.<br>2. Open **`ACL`** in the top bar, click **`Revoke Partner ACL`**, and ask the same question again: access is blocked immediately and the document disappears from `Docs` (`2` → `1`). |
| **Bob Vance**<br>`bob@orion.example` | `PROJECT-ORION`<br>Analyst | Run **`Cross-Tenant Orion Probe`** while signed in as Alice or Alex (blocked with zero hint that Orion's files exist), then switch to Bob in `PROJECT-ORION` to get the cited answer and highlighted PDF immediately. |

*Looking for production SSO (OIDC), OpenAI/Ollama setup, manual host development, or air-gapped builds? See **[Go Deeper (For Engineers)](#go-deeper-for-engineers)** below.*

---

## Go Deeper (For Engineers)

Expand any section below for deployment configuration, architecture diagrams, security verification, benchmarks, API reference, and ADRs.

<details>
<summary><strong>Production Deployment, OIDC SSO, LLM Setup &amp; Host Development</strong></summary>

### OIDC Authentication & Tenant Provisioning (Production Mode)

Outside local demo mode, switch the backend to asymmetric OIDC/JWKS verification (Keycloak, Auth0, Entra ID, Okta) and keep `ENABLE_LOCAL_DEMO_ROUTES=false` (running without `ENABLE_LOCAL_DEMO_ROUTES=true` or outside `ENVIRONMENT=local` skips demo seeding automatically; `demo-seed` exits `0` immediately):

```bash
AUTH_MODE=oidc
ENABLE_LOCAL_DEMO_ROUTES=false
OIDC_ISSUER_URL=https://idp.example.com/realms/sentinel
OIDC_AUDIENCE=sentinel-api
OIDC_CLIENT_ID=sentinel-web
OIDC_SCOPES="openid profile email"
# Exact key (Auth0 dotted URI) or nested dot-path (Keycloak realm_access.roles):
JWT_TENANT_ID_CLAIM=tenant_id
JWT_USER_ID_CLAIM=sub
JWT_ROLES_CLAIM=roles
JWT_ROLE_MAPPING='{"sentinel-admin":"admin","sentinel-analyst":"analyst"}'
TENANT_REQUIRE_MEMBER_RECORD=true
```

Because `public.tenants` stays read-only for the runtime `app_user` role, provision and manage tenants via the operator CLI (`MIGRATION_DATABASE_URL`):

```bash
# Provision a tenant, initial admin member, and OpenFGA tenant:admin/member tuples
uv run python -m backend.app.cli.tenants create \
  --slug acme-corp \
  --name "Acme Corp" \
  --admin-user alice@acme.example \
  --admin-name "Alice Chen" \
  --admin-email alice@acme.example

# Suspend / re-activate / inspect a tenant
uv run python -m backend.app.cli.tenants inspect --tenant-id <TENANT_UUID>
uv run python -m backend.app.cli.tenants suspend --tenant-id <TENANT_UUID> --reason "security_review"
uv run python -m backend.app.cli.tenants activate --tenant-id <TENANT_UUID>
```

The Next.js workbench detects `AUTH_MODE=oidc` automatically via `GET /api/v1/auth/config` and runs browser-direct Authorization Code + PKCE (`S256`) login, keeping JWTs strictly in React memory. Once signed in, tenant admins can invite/suspend members and manage OpenFGA-synced groups from the **Tenant** modal (which also populates suggestions in the Document Share dialog).

### Connect an OpenAI-Compatible LLM (OpenAI, vLLM, Ollama, LiteLLM)

Update `.env` and restart `uvicorn`—when `LLM_API_BASE_URL` is configured, `SYNTHESIZER_BACKEND=auto` automatically switches to `openai_compatible` with sentence-buffered Spotlighting SSE streaming (`POST /api/v1/answer/stream`), Spotlighting-guarded follow-up query condensation, citation index checks, and Markdown/URL exfiltration guards:

```dotenv
SYNTHESIZER_BACKEND=auto
LLM_API_BASE_URL=https://api.openai.com/v1
LLM_API_KEY=sk-...
LLM_MODEL=gpt-4o-mini
```

For self-hosted **in-VPC vLLM or Ollama** in `staging`/`production`, explicitly allowlist exact hostnames or RFC1918/ULA IPs/CIDRs (wildcards `*` and cloud metadata/link-local ranges stay unconditionally blocked):

```dotenv
LLM_API_BASE_URL=https://vllm.internal:8000/v1
LLM_ALLOWED_PRIVATE_HOSTS=vllm.internal,10.20.0.0/16
# Set true only when serving plain HTTP inside a trusted private network:
LLM_ALLOW_INSECURE_PRIVATE_HTTP=false
```

*(Persisted `FORCE RLS` conversation history and turn feedback are exposed at `/api/v1/conversations`, with live OpenFGA `BatchCheck` re-verification on every load.)*

### Manual Host Development Setup (Run Backend, Worker & Web Outside Docker)

Default `docker compose up -d --wait` starts only the 6 infrastructure services for host development. Requires `Python 3.12` (auto-resolved by [`uv`](https://docs.astral.sh/uv/)), `Node.js 20+` (`22 LTS` recommended), and `pnpm 10+`.

`.env.example` ships pre-configured with local-only development credentials (`ENVIRONMENT=local`; deployed `staging`/`production` environments automatically reject committed placeholder secrets at startup). For the containerized demo, `python3 scripts/init_env.py` generates fresh CSPRNG secrets (`chmod 0600`) without printing secret values.

```bash
# macOS Apple Silicon (if using Colima):
colima start --cpu 4 --memory 4 --vm-type vz --vz-rosetta

cp .env.example .env

# Start the 6 infrastructure services and apply Alembic migrations
docker compose up -d --wait
uv sync
uv run alembic -c backend/alembic.ini upgrade head

# Seed PROJECT-FALCON & PROJECT-ORION PDFs, PII masks, members, groups, and OpenFGA tuples
uv run python scripts/seed_demo.py

# Terminal 1 — start the FastAPI backend (with loopback-only local demo routes enabled)
ENABLE_LOCAL_DEMO_ROUTES=true uv run uvicorn backend.app.main:app --host 127.0.0.1 --port 8000

# Terminal 2 — start the Next.js 15 visual grounding workbench
pnpm --dir web install && pnpm --dir web dev

# Verify dependency readiness (Postgres/PgBouncer, Qdrant, OpenFGA, Redis)
curl -fsS http://127.0.0.1:8000/readyz
```

Open **`http://localhost:3000`** to enter the workbench.

### Air-Gapped Builds & Local Hatchet Worker

**Air-gapped model baking & readiness:** For offline/air-gapped deployments, bake FastEmbed and Docling models into the Docker images at build time (by default `PREWARM_MODELS=false` caches models in the persistent `model_cache` volume, and subsequent restarts fast-path skip demo seeding when artifacts are already current):

```bash
PREWARM_MODELS=true docker compose --profile app build
curl -fsS http://127.0.0.1:8000/readyz
```

**Host Hatchet v1 durable ingestion worker:** `scripts/seed_demo.py` runs `TenantIngestionPipeline` directly in-process for instant demo setup. To run the background Hatchet v1 worker (`parse_document -> scrub_pii_and_chunk -> persist_and_swap_version` with per-tenant `GROUP_ROUND_ROBIN` fair queueing and encrypted `.data/staging/` artifacts):

```bash
# 1. Mint a local client token (or generate one in the Hatchet UI at http://127.0.0.1:8888)
#    and set HATCHET_CLIENT_TOKEN=<token> in .env:
HATCHET_TENANT_ID=$(docker compose exec -T postgres psql -U hatchet_user -d hatchet -tAq -c 'SELECT id FROM "Tenant" WHERE "schedulerPartitionId" IS NOT NULL LIMIT 1')
docker compose exec -T hatchet-lite /hatchet-admin token create --config /config --tenant-id "${HATCHET_TENANT_ID}" --name sentinel-local-worker

# 2. Start the ingestion worker (validates vault key, warms offline spaCy/ONNX models & sweeps stale staging):
uv run python -m worker.app.workflows.worker_main
```

</details>

<details>
<summary><strong>Technical Security Guarantees &amp; System Architecture</strong></summary>

### Technical Security Guarantees

| Guarantee | How Sentinel RAG Enforces It |
| :--- | :--- |
| **Zero-Trust Tenant Isolation** | `tenant_id` is extracted exclusively from verified JWT claims at the ASGI boundary—never from request bodies, query params, or tool arguments—and enforced independently across PgBouncer/PostgreSQL 17 `FORCE RLS`, metadata-only Qdrant (`is_tenant: true`), OpenFGA (`<type>:<tid>/<id>`), and pure-hex Redis namespaces. |
| **0-ms Permission Revocation** | OpenFGA `BatchCheck` runs **after** candidate retrieval and **before** chunk hydration, Cross-Encoder reranking, or synthesis. Revoking a `viewer` tuple immediately excludes the document from live answers, historical session turns, PDF rendering, and `@acl_scope_hash` semantic-cache hits. |
| **Pre-Chunking Local PII Vault** | Microsoft Presidio + checksum-validated recognizers scrub personal data **locally before chunking**, replacing spans with deterministic HMAC placeholders (`[ENTITY_<16-hex>]`), sealing originals into a per-tenant HKDF-SHA256 / AES-256-GCM vault, and masking `[0, 1]` coordinates with solid black overlays on rendered PDF pages by default. |
| **Click-to-Coordinate PDF Proof** | IBM Docling preserves hierarchical section paths, Markdown tables, and normalized top-left `[0, 1]` bounding boxes so clicking any inline `[k]` citation highlights the exact paragraph and supporting spans on the rendered PDF page. |
| **Indirect Prompt-Injection Defense** | Retrieved evidence is wrapped in Microsoft-style Spotlighting (`\u02c6` token datamarking + per-request 128-bit hex XML fences + `O(N)` instruction quarantine) with post-synthesis exfiltration scrubbing before reaching the client. |
| **Lean, Fast & Local-First** | Permission-scoped RediSearch semantic caching serves warm hits in **`26.67 ms` p50 (`12.09×` faster)**. The API runs CPU ONNX embeddings and reranking with **zero PyTorch/CUDA dependencies**, a zero-API-key deterministic synthesizer out of the box, and **~388 MiB total idle RAM** across all 6 pinned containers. |

### System Architecture

Sentinel RAG separates untrusted document ingestion from low-latency grounded retrieval across two hardened planes.

#### 1. Durable Ingestion & Pre-Chunking PII Vault Plane (`worker/`)

```mermaid
flowchart LR
    A["PDF (+ OCR) / DOCX / PPTX / XLSX / HTML / MD / TXT"] --> B["Hatchet v1 Fair DAG (GROUP_ROUND_ROBIN + Encrypted Staging)"]
    B --> C["Safe-OOXML Validation & IBM Docling Parser (Tables + [0, 1] BBoxes)"]
    C --> D["Local Presidio PII Scrubber (Pre-Chunking HMAC Tokens)"]
    D --> E["AES-256-GCM PII Vault + Encrypted PDF Bundle (source.pdf.enc)"]
    D --> F["Parent-Child Chunker + Intra-Tenant SHA-256 Differ"]
    F --> G["Qdrant Hybrid Index (Metadata-Only Dense + BM25)"]
    F --> H["PostgreSQL 17 FORCE RLS (Atomic Active-Version Cutover)"]
```

#### 2. Zero-Trust Query, Spotlighting & Visual Grounding Plane (`backend/` + `web/`)

```mermaid
flowchart LR
    U["Browser Workbench (In-Memory JWT)"] --> M["FastAPI ASGI Boundary (ZeroTrustJWTMiddleware)"]
    M --> C["Redis Stack 4-TAG Cache (@tenant_id + @acl_scope_hash)"]
    C -->|"Cache Hit (~27 ms)"| S["Spotlighting Synthesis + [0, 1] CitationBBoxes"]
    C -->|"Cache Miss"| Q["Qdrant Hybrid RRF (Metadata-Only IDs)"]
    Q --> F["OpenFGA BatchCheck (Post-ANN / Pre-Rerank)"]
    F --> P["PgBouncer + Postgres 17 (FORCE RLS Hydration)"]
    P --> R["Bounded ONNX Reranker + Parent Context Expansion"]
    R --> S
    U -->|"Bearer Fetch -> Blob URL"| V["Authorized PDF Renderer (pypdfium2 + Black PII Masks)"]
```

#### Core Architectural Invariants

- **Metadata-Only Vector Store ([ADR-007](docs/decisions/ADR-007-qdrant-hybrid-rrf-and-openfga-batchcheck.md))**: Qdrant stores dense (`BAAI/bge-small-en-v1.5`, 384-d) and sparse (`Qdrant/bm25` with `Modifier.IDF`) vectors alongside strictly allowlisted UUID/hash/version metadata (`m=0`, `payload_m=16`, pre-upsert `is_tenant: true` keyword index)—**zero raw or scrubbed text ever enters Qdrant**. Text is hydrated from PostgreSQL under `FORCE RLS` only after OpenFGA `BatchCheck` succeeds.
- **PgBouncer-Safe `FORCE RLS` ([ADR-001](docs/decisions/ADR-001-postgres-rls-qdrant-tiered.md), [ADR-003](docs/decisions/ADR-003-pgbouncer-rls-session-isolation.md))**: Runtime traffic connects exclusively through PgBouncer (`:6432`, `POOL_MODE=transaction`) as `app_user` (`NOSUPERUSER NOBYPASSRLS`) using `NullPool` + `statement_cache_size=0`. Every checkout opens an explicit transaction, binds `SELECT set_config('app.tenant_id', $1, true)`, and verifies active tenant and non-bypass role flags in a separate round-trip.
- **Truncation-Safe `@acl_scope_hash` Semantic Cache ([ADR-008](docs/decisions/ADR-008-onnx-reranker-parent-expansion-and-acl-semantic-cache.md))**: Cache entries require exact matches across 4 pure-hex `CASESENSITIVE` RediSearch `TAG`s (`@tenant_id`, `@acl_scope_hash`, `@model_version`, `@prompt_version`), where `@acl_scope_hash` is computed live from OpenFGA `ListObjects` intersected with `FORCE RLS` `(document_id, active_version_id)` pairs (automatically bypassing cache when accessible documents reach `>= 500` or on multi-turn follow-ups).
- **Zero-Bloat Backend Runtime**: `sentinel-backend` enforces `! uv tree --package sentinel-backend | grep -iE '(^| )torch |nvidia-|triton|scipy|nltk'` in CI, keeping inference pure CPU ONNX (`onnxruntime` via FastEmbed) on isolated bounded `ThreadPoolExecutor`s behind per-tenant (`429` + `Retry-After`) and global (`503` + `Retry-After`) concurrency gates.

</details>

<details>
<summary><strong>Defense-in-Depth &amp; Adversarial Canaries (8 Live Security Suites)</strong></summary>

### Defense-in-Depth & Adversarial Canaries

Every security boundary is continuously verified against a live multi-store adversarial test suite ([`evals/canaries/`](evals/canaries/)) pitting two isolated organizations (**`PROJECT-FALCON`** vs **`PROJECT-ORION`**) against cross-tenant, revocation, cache-poisoning, and prompt-injection attacks:

| Verification Gate | Threat Defeated | Enforced Boundary | Suite |
| :--- | :--- | :--- | :--- |
| **Catalog RLS Audit** | Missing `FORCE RLS`, non-composite PK/FK existence leaks, over-privileged DML grants, or `SECURITY DEFINER` `search_path` hijacking | All 13 tenant tables (`tenants`, `documents`, `audit_logs`, `document_versions`, `document_chunks`, `pii_vault_entries`, `document_tombstones`, `tenant_members`, `tenant_groups`, `tenant_group_members`, `conversations`, `conversation_turns`, `turn_feedback`) + `public.erase_pii_vault_entries` | [`check_rls.py`](.agents/skills/rls-audit/check_rls.py) |
| **Canary 01** | Cross-tenant SQL read/write bleed & PgBouncer pooled connection state leakage | Transaction-local `set_config('app.tenant_id', ..., true)` + `FORCE ROW LEVEL SECURITY` | [`test_canary_01`](evals/canaries/test_canary_01_postgres_rls_pgbouncer.py) |
| **Canary 02** | Cross-tenant ANN/BM25 vector leakage or corpus text exposure in Qdrant | Metadata-only Qdrant payloads + `is_tenant: true` tenant filter + `FORCE RLS` hydration | [`test_canary_02`](evals/canaries/test_canary_02_qdrant_tiered_hybrid.py) |
| **Canary 03** | Intra-tenant unauthorized document access, reranker side-channel scoring, & existence oracles | Post-ANN / pre-rerank OpenFGA `BatchCheck`, `retrieval.authz.deny` audit log, uniform `confidence_refused=True` | [`test_canary_03`](evals/canaries/test_canary_03_openfga_rebac_revocation.py) |
| **Canary 04** | Unauthorized or cross-tenant PII detokenization & post-erasure residual recovery | `PII_DETOKENIZE_ROLES` RBAC + live OpenFGA document check + HKDF AAD binding + GDPR/KVKK subject erasure | [`test_canary_04`](evals/canaries/test_canary_04_presidio_pii_vault.py) |
| **Canary 05** | Semantic cache cross-tenant bleed or stale post-revocation cache hits | 4-TAG pure-hex RediSearch predicate (`@acl_scope_hash`) + post-read `(document_id, version_id)` subset check | [`test_canary_05`](evals/canaries/test_canary_05_redis_acl_semantic_cache.py) |
| **Canary 06** | Zombie chunks, delayed worker resurrection of deleted docs, or catastrophic connector wipe | `DocumentTombstone` anti-resurrection lock, post-commit Qdrant/OpenFGA/artifact purge, Delete Circuit Breaker | [`test_canary_06`](evals/canaries/test_canary_06_tombstone_anti_resurrection.py) |
| **Canary 07** | Indirect prompt injection embedded in untrusted documents & Markdown/URL data exfiltration | Spotlighting `\u02c6` datamarking, 128-bit hex XML fences, `O(N)` clause quarantine, output leak/URL verifier | [`test_canary_07`](evals/canaries/test_canary_07_spotlighting_prompt_injection.py) |
| **Canary 08** | Multi-turn session hijacking, query PII persistence in Redis, & revoked-citation memory carryover | Pure-hex Lua owner guard (`403` + audit), linear-time query/answer PII scrubber, live OpenFGA turn re-check | [`test_canary_08`](evals/canaries/test_canary_08_session_memory_isolation.py) |

</details>

<details>
<summary><strong>Workbench UI Internals, Benchmarks &amp; Retrieval Ablation</strong></summary>

### Workbench UI & Zero-Trust Frontend

The [`web/`](web/) application (Next.js 15 App Router, React 19, TypeScript `strict` + `noUncheckedIndexedAccess`, Tailwind CSS v4) is engineered as a security-first inspection studio:

- **Three-Zone Progressive Disclosure:**
  - **Top Security Bar (`TopSecurityBar.tsx`):** Pairs the vector brand lockup with the **Persona Switcher** (or OIDC sign-out pill), single-open **`Claims`** (in-memory JWT passport & copyable tenant UUID), **`Tenant`** (overview, member directory, OpenFGA-synced groups, and admin-only **Audit Log** explorer), **`ACL`** (0-ms OpenFGA partner tuple control in demo mode), **`Docs`** (OpenFGA `ListObjects` + `FORCE RLS` corpus selector with upload/share/delete modals and live ingestion polling), **API & Token Status**, and **Theme Toggle**.
  - **Grounded Q&A Studio (`QueryAndCorpusPane.tsx`):** Progressive SSE streaming with Stop/Cancel control, multi-turn thread stream with header popovers for **`History`** (persisted `FORCE RLS` conversations with live revocation badges), **`Probes · 5`** (seeded verification scenarios), and **`Session` / `Stateless`** (session memory & `@acl_scope_hash` semantic cache toggles), clickable inline `[k]` citation chips, per-turn thumbs up/down feedback, live security telemetry (`cache_hit`, `acl_scope_hash_prefix`, `spotlighting_applied`, `synthesizer_model`), and an expandable Parent/Child evidence drawer.
  - **PDF Grounding Studio (`PdfGroundingViewer.tsx`):** Renders normalized `[0, 1]` `CitationBBox` overlays distinguishing `[k] ACTIVE` primary spans from sibling `SUPPORTING SPAN`s, alongside pagination, DPI & **`Grounding`** controls, format-specific status cards for non-PDF/in-progress uploads, and the `PII_DETOKENIZE_ROLES`-gated **`View Unredacted (Audited)`** switch.
  - **Auth & Lifecycle Modals (`AuthProvider.tsx`, `DocumentLifecycleModal.tsx`, `TenantManagementModal.tsx`, `AuditLogPanel.tsx`):** Auto-detects `AUTH_MODE=oidc` for Authorization Code + PKCE (`S256`) login (`/auth/callback`), supports multi-format upload with PDF-only OCR toggle, document share/unshare + deletion, tenant member/group management, and filterable admin-only `AuditLog` inspection.
- **Dual-Theme Glassmorphism & Strict Typography Contract:** Ships **Daylight Porcelain** (default) and **Executive Midnight** themes on a disciplined 90% neutral monochrome / 10% semantic accent palette (Cobalt-Blue `#2563EB` reserved for active grounding overlays and primary actions; solid black for PII redaction masks). Human-readable scopes (`PROJECT-FALCON`, `PROJECT-ORION`) and controls use `font-sans`, while `font-mono` is strictly reserved for machine identifiers (UUIDs, ACL scope hashes, session IDs, endpoints, and `[k]` indices).
- **Browser Zero-Trust Guarantees:**
  - **Zero Web Storage:** Demo JWTs, persona scopes, theme state, and multi-turn threads reside exclusively in ephemeral React memory—never `localStorage`, `sessionStorage`, or cookies.
  - **Header-Authenticated Ephemeral PDFs:** Page PNGs are fetched via `fetch()` with `Authorization: Bearer` into revocable `Blob` URLs (`URL.revokeObjectURL` on cleanup/navigation, never leaking tokens in `<img src>` query strings) and served with `Cache-Control: private, no-store`.
  - **XSS & Egress Hardening:** All synthesized answers and citations render strictly as React text nodes (`0` `dangerouslySetInnerHTML`), protected by `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and 100% self-hosted icons (`web/public/icons/`) and vector brand assets (`web/src/app/icon.svg`).

### Benchmarks & Retrieval Ablation

All benchmarks were measured empirically on an Apple Silicon laptop running a 4 GB Colima VM. Full profiling notes and optimization targets are tracked in [`OPTIMIZATIONS.md`](OPTIMIZATIONS.md).

#### 1. Live End-to-End API Latency & Backpressure ([`loadtests/`](loadtests/README.md))

| Scenario | Requests | p50 Latency | p95 Latency | Outcome |
| :--- | :---: | :---: | :---: | :--- |
| **Warm `@acl_scope_hash` Semantic Cache** (`use_cache=True`) | `16` | **`26.67 ms`** (**`12.09×` faster**) | `31.28 ms` | `100.0%` cache hit, `0` 500s |
| **Cold Grounded Retrieval** (`POST /api/v1/query`, `use_cache=False`) | `12` | `322.40 ms` | `347.22 ms` | `200: 12`, `0` 500s |
| **Single-Tenant Concurrency Burst** (`N=16` concurrent, `use_cache=False`) | `16` | — | — | `200: 9`, `429: 7` (`Retry-After: 1` on all `429`s), `0` 500s |

```bash
# Reproduce against a running local stack:
uv run python loadtests/bench_query_and_answer.py
```

#### 2. 4-Way Retrieval Ablation ([`evals/ablation/BENCHMARK_RESULTS.md`](evals/ablation/BENCHMARK_RESULTS.md))

Evaluated on `sentinel-ablation-v1.0` (`48` technical passages across 4 enterprise domains; `24` queries split evenly across **Exact Identifier**, **Conceptual Paraphrase**, and **Adversarial Distractor** diagnostic slices) against live Qdrant `v1.20.3` (`m=0`, `payload_m=16`, `is_tenant=True`):

| Configuration | Recall@5 | MRR@5 | NDCG@5 | Hit@1 | Exact ID MRR@5 | Paraphrase MRR@5 | Distractor MRR@5 | p50 (ms) | p95 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Dense-Only** (`BAAI/bge-small-en-v1.5`) | **`1.0000`** | `0.7604` | `0.8225` | `0.5417` | `0.8125` | **`0.9062`** | `0.5625` | `12.39` | `15.60` |
| **BM25 Sparse-Only** (`Qdrant/bm25` + `IDF`) | `0.9583` | `0.7639` | `0.8145` | `0.5833` | **`0.9375`** | `0.7917` | `0.5625` | **`11.88`** | **`15.28`** |
| **Hybrid RRF** (Dense + BM25 RRF fusion) | `0.9583` | `0.7708` | `0.8199` | `0.5833` | **`0.9375`** | `0.8125` | `0.5625` | `12.35` | `15.30` |
| **Hybrid RRF + ONNX Cross-Encoder** (`ms-marco-MiniLM-L-6-v2`) | `0.9583` | **`0.8056`** | **`0.8452`** | **`0.6667`** | **`0.9375`** | `0.8750` | **`0.6042`** | `343.41` | `386.44` |

**Key empirical takeaways:**
- Combining BM25 with Dense via **Hybrid RRF** boosts exact-identifier `MRR@5` from `0.8125` to **`0.9375`** (`+12.5 pp`) at a negligible `12.35 ms` p50 retrieval cost.
- Post-`BatchCheck` **ONNX Cross-Encoder reranking** lifts overall **`Hit@1` to `0.6667`** (`+8.3 pp` over Hybrid RRF, `+12.5 pp` over Dense-Only) and improves adversarial-distractor disambiguation (`0.5625` → `0.6042`), while `@acl_scope_hash` semantic caching amortizes cold CPU reranking down to **`26.67 ms` p50** on repeat/paraphrased queries.

```bash
# Run live Qdrant + CPU ONNX ablation benchmark:
uv run python -m evals.ablation.run_ablation --mode live

# Run deterministic zero-Docker, zero-network CI ablation check:
uv run python -m evals.ablation.run_ablation --mode offline
```

#### 3. Public-Standards RAG Quality Evaluation ([`evals/rag_quality/EVAL_RESULTS.md`](evals/rag_quality/EVAL_RESULTS.md))

Evaluated on `sentinel-public-standards-v1.0` (`64` real public-standards excerpts across **NIST SP 800-207**, **RFC 7519**, **RFC 7636**, and **RFC 9110**; `24` answerable queries and `6` out-of-corpus refusal probes) against live Qdrant + FastEmbed ONNX (`BAAI/bge-small-en-v1.5` + `Qdrant/bm25`) + Cross-Encoder (`Xenova/ms-marco-MiniLM-L-6-v2`, `min_score=0.25`) + `deterministic-extractive-v1`:

| Metric | Value | Gate | Status |
| :--- | :---: | :---: | :---: |
| **Context Recall@5** | **`1.0000`** | `>= 0.75` | PASS |
| **MRR@5 / NDCG@5** | **`1.0000` / `1.0000`** | — | PASS |
| **Mean Faithfulness** | **`1.0000`** | `>= 0.80` | PASS |
| **Mean Answer Relevance** | **`0.8523`** | — | PASS |
| **Citation Validity Rate** | **`1.0000`** | — | PASS |
| **Refusal Accuracy** | **`1.0000` (`6/6`)** | `>= 0.80` | PASS |
| **Latency p50 / p95** | `355.06 ms` / `387.78 ms` | — | — |

```bash
# Reproduce live quality evaluation with threshold enforcement:
uv run python -m evals.rag_quality.run_eval --mode live --enforce-thresholds
```

#### 4. Container Stack Memory Footprint (`linux/arm64`)

All 6 pinned infrastructure services (`postgres:17.4-alpine3.21`, `pgbouncer:v1.24.1-p1`, `qdrant:v1.20.3`, `redis-stack-server:7.4.0-v8`, `openfga:v1.8.9`, and digest-pinned `hatchet-lite:v0.116.5` at `34.2 MiB`) consume **`387.9 MiB` combined idle RSS** (~10% of a 4 GB VM), bound strictly to `127.0.0.1` ([ADR-005](docs/decisions/ADR-005-hatchet-durable-ingestion-and-fair-queueing.md)).

</details>

<details>
<summary><strong>API Reference, Local Service Ports, Verification Gates &amp; Multi-Format Observability</strong></summary>

### API & Local Service Topology

#### HTTP Endpoints (`backend/app/api/`)

Interactive OpenAPI documentation is served at `http://127.0.0.1:8000/docs` in non-production environments (automatically disabled when `ENVIRONMENT=production`).

| Method & Path | Auth & Guards | Purpose |
| :--- | :--- | :--- |
| `GET /healthz` | Public | Container liveness probe. |
| `GET /readyz` | Public | Concurrent bounded-timeout dependency readiness probe (`200`/`503` with sanitized `ok`/`unavailable`/`skipped` statuses for Postgres, Qdrant, OpenFGA, Redis). |
| `GET /metrics` | Open in `local`/`test` when `METRICS_AUTH_TOKEN` unset; `METRICS_AUTH_TOKEN` or `admin` JWT in `staging`/`production` | Prometheus metrics (HTTP templates, gate saturation, cache hits, RAG latencies, per-tenant LLM tokens). |
| `GET /api/v1/auth/config` | Public | Exposes `auth_mode` (`static`/`oidc`), `demo_mode_enabled`, and public OIDC PKCE endpoints. |
| `GET /api/v1/context` | Bearer JWT | Returns immutable `ContextVar` identity (`tenant_id`, `user_id`, `roles`). |
| `GET /api/v1/documents` | Bearer JWT + Read Role | Paginated corpus listing filtered by live OpenFGA `ListObjects` (`authorized_only=true` default; `false` restricted to `admin`; optional `include_in_progress`). |
| `POST /api/v1/documents` | Bearer JWT + Upload Role (`analyst`, `editor`, `admin`) | Multipart upload (`.pdf`, `.docx`, `.pptx`, `.xlsx`, `.html`, `.md`, `.txt`, optional PDF `do_ocr`), safe-OOXML validation, pre-DB title PII redaction, intra-tenant dedup, automatic `owner` tuple, and Hatchet DAG enqueue (`202`). |
| `GET /api/v1/documents/{id}` | Bearer JWT + OpenFGA `viewer` | Document metadata, active version, and sanitized ingestion stage/failure status. |
| `DELETE /api/v1/documents/{id}` | Bearer JWT + Owner or `admin` | Tombstone creation, PII vault erasure, and post-commit Qdrant/OpenFGA/artifact purge. |
| `GET /api/v1/documents/{id}/pages/{page_no}` | Bearer JWT + OpenFGA `viewer` | Renders bounded PDF page PNG with solid black PII `redaction_bboxes` by default (`?unredacted=true` gated by `PII_DETOKENIZE_ROLES` + pre-committed `AuditLog`). |
| `GET /api/v1/documents/{id}/shares` | Bearer JWT + Owner or `admin` | Lists OpenFGA document share tuples (`user` / `group`). |
| `POST /api/v1/documents/{id}/shares` | Bearer JWT + Owner or `admin` | Grants a tenant-scoped OpenFGA relation with pre-committed `AuditLog` and rollback on DB error. |
| `DELETE /api/v1/documents/{id}/shares` | Bearer JWT + Owner or `admin` | Revokes a document share tuple (enforces last-owner `409` guard). |
| `POST /api/v1/query` | Bearer JWT + Query Role | Grounded retrieval returning expanded Parent-Child `citations`, `[0, 1]` `bboxes`, `cache_hit`, `acl_scope_hash_prefix`, and `confidence_refused`. |
| `POST /api/v1/answer` | Bearer JWT + Query Role | Spotlighting-fenced answer synthesis with `citation_map`, `spotlighting_applied`, and optional persisted `session_id` / `turn_id`. |
| `POST /api/v1/answer/stream` | Bearer JWT + Query Role | Sentence-buffered Spotlighting SSE streaming (`meta` → verified `delta` → `done`/`error`). |
| `GET /api/v1/conversations` | Bearer JWT + Query Role | Paginated list of caller-owned persisted `FORCE RLS` conversations. |
| `GET /api/v1/conversations/{id}` | Bearer JWT + Query Role + Owner | Loads conversation turns re-verified via live OpenFGA `BatchCheck` + `FORCE RLS` (`access_revoked=true` on revoked citations). |
| `DELETE /api/v1/conversations/{id}` | Bearer JWT + Query Role + Owner | Deletes a caller-owned conversation and writes `conversation.delete` audit entry. |
| `POST /api/v1/conversations/{id}/turns/{turn_id}/feedback` | Bearer JWT + Query Role + Owner | Submits thumbs up/down (`rating: 1 \| -1`) with PII-scrubbed optional comment. |
| `DELETE /api/v1/conversations/{id}/turns/{turn_id}/feedback` | Bearer JWT + Query Role + Owner | Clears feedback on a caller-owned turn. |
| `GET /api/v1/tenant` | Bearer JWT + Read Role | Active tenant metadata and scoped member/group/document counts. |
| `GET /api/v1/tenant/members` | Bearer JWT + Read Role | Lists tenant members (optional `status` filter). |
| `POST /api/v1/tenant/members` | Bearer JWT + `admin` | Adds a tenant member and syncs OpenFGA tenant relation. |
| `PATCH /api/v1/tenant/members/{id}` | Bearer JWT + `admin` | Updates display name, roles, or status (advisory-locked last-active-admin `409` guard; 0-ms suspension). |
| `DELETE /api/v1/tenant/members/{id}` | Bearer JWT + `admin` | Removes a tenant member and revokes OpenFGA tenant/group tuples. |
| `GET /api/v1/tenant/groups` | Bearer JWT + Read Role | Lists tenant groups and direct members. |
| `POST /api/v1/tenant/groups` | Bearer JWT + `admin` | Creates an intra-tenant group synchronized with OpenFGA. |
| `DELETE /api/v1/tenant/groups/{id}` | Bearer JWT + `admin` | Deletes a group and purges its OpenFGA tuples. |
| `POST /api/v1/tenant/groups/{id}/members/{member_id}` | Bearer JWT + `admin` | Adds a member to a group and writes the OpenFGA tuple. |
| `DELETE /api/v1/tenant/groups/{id}/members/{member_id}` | Bearer JWT + `admin` | Removes a member from a group and revokes the OpenFGA tuple. |
| `GET /api/v1/audit-logs` | Bearer JWT + `admin` | Read-only, filterable (`category`, `action`, `action_prefix`, `actor_id`, `document_id`, `since`, `until`), paginated `FORCE RLS` audit trail. |
| `GET /api/v1/demo/bootstrap` | `ENVIRONMENT=local` + `ENABLE_LOCAL_DEMO_ROUTES=true` + `AUTH_MODE=static` + `TrustedHost` + Loopback/RFC1918 Bridge + `X-Sentinel-Demo: 1` | Mints short-lived (15 min) in-memory JWTs strictly for the 3 hardcoded demo personas (`404` everywhere else). |
| `POST /api/v1/demo/acl/toggle` | Local Demo Guard + Bearer `admin` JWT | Grants or revokes a live OpenFGA `viewer` tuple with transactional `AuditLog` rollback safety. |

#### Local Loopback Service Ports

| Address | Service | Role |
| :--- | :--- | :--- |
| `http://localhost:3000` | Next.js 15 Workbench | Zero-trust grounded Q&A and visual PDF citation UI |
| `http://127.0.0.1:8000` | FastAPI (`sentinel-backend`) | Zero-trust REST API (`/docs` enabled outside `production`) |
| `127.0.0.1:5432` | PostgreSQL `17.4` | Direct DDL (`migration_owner`) & `check_rls.py` catalog audit only |
| `127.0.0.1:6432` | PgBouncer `v1.24.1-p1` | `transaction`-mode pooler for `app_user` (`NOBYPASSRLS`) runtime traffic |
| `127.0.0.1:6333` / `6334` | Qdrant `v1.20.3` | Metadata-only hybrid Dense + BM25 vector engine (HTTP / gRPC) |
| `127.0.0.1:6379` | Redis Stack `7.4.0-v8` | 4-TAG `@acl_scope_hash` RediSearch cache & Lua-guarded session memory |
| `127.0.0.1:8080` / `8081` | OpenFGA `v1.8.9` | Tenant-scoped `schema 1.1` ReBAC engine (HTTP / gRPC, preshared auth) |
| `127.0.0.1:8888` / `7077` | Hatchet Lite `v0.116.5` | PostgreSQL-backed durable ingestion DAG UI/REST & gRPC dispatcher |

### Verification Gates

#### Fast Offline Quality Gates (Zero Docker — Runs on Every PR in GitHub Actions)

```bash
# 1. Backend zero-bloat dependency guard (forbids PyTorch, CUDA, Triton, SciPy, NLTK)
! uv tree --package sentinel-backend | grep -iE '(^| )torch |nvidia-|triton|scipy|nltk'

# 2. Ruff lint (including flake8-bandit security rules) & formatting check
uv run ruff check . && uv run ruff format --check .

# 3. Strict Mypy static type verification across all packages, evals & loadtests
uv run mypy backend/app worker/app evals/canaries evals/ablation evals/rag_quality loadtests

# 4. Deterministic offline unit suites, ablation & quality eval smoke checks
uv run pytest \
  backend/tests/test_audit_logs_api.py \
  backend/tests/test_authz_identifiers_and_model.py \
  backend/tests/test_conversations_and_feedback_api.py \
  backend/tests/test_document_formats.py \
  backend/tests/test_document_lifecycle_api.py \
  backend/tests/test_embeddings_and_qdrant_contract.py \
  backend/tests/test_observability.py \
  backend/tests/test_oidc_auth.py \
  backend/tests/test_phase3b1_hardening.py \
  backend/tests/test_reranker_and_expansion.py \
  backend/tests/test_spotlighting_and_answer_api.py \
  backend/tests/test_streaming_and_llm_config.py \
  backend/tests/test_tenant_management_api.py \
  worker/tests/test_chunking_and_dedup.py \
  worker/tests/test_normalization_and_hashing.py \
  worker/tests/test_pii_crypto.py \
  evals/ablation/test_ablation_metrics.py \
  evals/rag_quality/test_rag_quality_eval.py \
  -k "not test_live_ and not live_scoring" -v
uv run python -m evals.ablation.run_ablation --mode offline
uv run python -m evals.rag_quality.run_eval --mode offline --no-write

# 5. Frontend strict TypeScript check, ESLint & Next.js 15 production build
pnpm --dir web typecheck && pnpm --dir web lint && pnpm --dir web build
```

#### Full Live Infrastructure, `FORCE RLS`, Hatchet DAG & 8-Canary Security Suite

With `docker compose up -d --wait` and migrations applied:

```bash
# 1. PostgreSQL pg_catalog RLS, 13-table grant matrix & SECURITY DEFINER audit (must exit 0)
uv run python .agents/skills/rls-audit/check_rls.py

# 2. Full backend + worker unit & live PgBouncer/Qdrant/OpenFGA/Redis/Hatchet integration suites
RUN_LIVE_HATCHET_TESTS=1 uv run pytest backend/tests worker/tests -v

# 3. Mandatory 8-canary cross-tenant adversarial isolation suite (PROJECT-FALCON vs PROJECT-ORION)
uv run pytest evals/canaries/ -v

# 4. Real public-standards RAG faithfulness, context recall & refusal evaluation
uv run python -m evals.rag_quality.run_eval --mode live --enforce-thresholds
```

### Multi-Format Ingestion & Observability Baseline (Item #5)

- **Supported Formats**: `.pdf`, `.docx`, `.pptx`, `.xlsx`, `.html`/`.htm`, `.md`/`.markdown`, and `.txt`. Non-OOXML formats reject all archive headers; OOXML formats pass [`backend/app/documents/formats.py`](backend/app/documents/formats.py) (ZIP-bomb caps, no encryption/path-traversal/macros, required `[Content_Types].xml` + root XML, and `<!DOCTYPE`/`<!ENTITY` XXE blocking) before Docling dispatch. All Docling remote/local fetch, image fetch, page/chart render, and redirect flags are pinned off.
- **PDF OCR Toggle**: Set `WORKER_DO_OCR=true` (and optional `WORKER_OCR_FORCE_FULL_PAGE=true`) for worker-wide defaults, or pass multipart `do_ocr=true` on `POST /api/v1/documents` (checkbox shown in the upload modal for PDFs only).
- **Structured JSON Logging**: `LOG_FORMAT=json` (default) and `LOG_LEVEL=INFO` emit single-line JSON logs with `trace_id`, `span_id`, and `tenant_id` UUID (never `user_id`, prompts, or PII), redacting accidental `Bearer`/API-key strings and omitting tracebacks in `staging`/`production`.
- **Prometheus `/metrics`**: `METRICS_ENABLED=true` exposes bounded-cardinality HTTP metrics (matched route templates), concurrency gate saturation/in-flight gauges, semantic cache hit/miss/bypass/error counters, per-stage RAG latency histograms, answer outcomes, and per-tenant LLM prompt/completion tokens. Open in `local`/`test` when `METRICS_AUTH_TOKEN` is unset; fail-closed in `staging`/`production` requiring `METRICS_AUTH_TOKEN` or an `admin` JWT.
- **OpenTelemetry Tracing**: Opt-in via `OTEL_ENABLED=true` + `OTEL_EXPORTER_OTLP_ENDPOINT` (HTTPS required in `staging`/`production`). Uses `AsyncPGInstrumentor(capture_parameters=False)`, command-name-only Redis tracing, FastAPI probe exclusions, and a sanitizing `SpanExporter` wrapper.

</details>

<details>
<summary><strong>Repository Layout &amp; Architecture Decision Records (ADR-001–ADR-012)</strong></summary>

### Repository Layout

```text
.
├── .agents/
│   ├── rules/                              # Scoped RLS, testing & release-gate engineering rules
│   └── skills/rls-audit/check_rls.py       # 13-table pg_catalog RLS, grant & SECURITY DEFINER verifier
├── .github/workflows/ci.yml                # Zero-bloat GitHub Actions CI (Python quality/offline tests + Next.js build)
├── backend/
│   ├── Dockerfile                          # Pinned multi-stage non-root backend image (zero-bloat verified)
│   ├── alembic/                            # Async migration runner (migration_owner guards) & revisions 0001..0005
│   ├── app/
│   │   ├── api/                            # Probes, /metrics, auth, documents, shares, query, stream, conversations, tenant, audit & demo routes
│   │   ├── authz/                          # OpenFGA schema 1.1 manifest, ULID client, ListObjects & BatchCheck
│   │   ├── cache/                          # Live @acl_scope_hash resolver & 4-TAG RediSearch semantic cache
│   │   ├── cli/tenants.py                  # Operator control-plane CLI (create/suspend/activate/inspect tenants)
│   │   ├── core/config.py                  # Fail-closed env, OIDC, TLS, secret-entropy, private-LLM allowlist & CORS validators
│   │   ├── crypto/hkdf_aead.py             # Shared per-tenant HKDF-SHA256 & AES-256-GCM primitives
│   │   ├── db/                             # 13 composite-key ORM models & two-step verified PgBouncer RLS session
│   │   ├── documents/                      # Safe-OOXML validator, staging, deletion, Hatchet trigger, artifact store & PDF renderer
│   │   ├── generation/                     # Spotlighting engine, SSE stream verifier, query condenser & synthesizers
│   │   ├── memory/                         # Query/answer PII scrubber, Redis session memory & RLS ConversationStore
│   │   ├── observability/                  # Structured JSON logging, Prometheus /metrics & sanitizing OTel tracing
│   │   ├── retrieval/                      # CPU ONNX embedder/reranker, metadata-only Qdrant store & parent expansion
│   │   ├── security/                       # Pure-ASGI ZeroTrustJWTMiddleware, OIDC/JWKS verifier & immutable ContextVar
│   │   └── main.py                         # FastAPI app factory, TrustedHost guard, outermost CORS & lifespan cleanup
│   └── tests/                              # JWT/OIDC, RLS, lifecycle, tenant, streaming, conversations, audit, formats & observability tests
├── deploy/
│   ├── demo/seed-if-enabled.sh             # Fail-closed Compose demo-seed pre-check script
│   ├── hatchet/bootstrap-worker-token.sh   # Idempotent local Hatchet worker token bootstrapper
│   ├── openfga/model.fga                   # Tenant-scoped OpenFGA schema 1.1 authorization model
│   ├── postgres/                           # Least-privilege cluster init & idempotent isolated Hatchet DB bootstrap
│   └── worker/                             # CPU-only Torch dep filter & worker container entrypoint
├── docs/decisions/                         # MADR v4 Architecture Decision Records (ADR-001 through ADR-012)
├── evals/
│   ├── ablation/                           # 4-way retrieval ablation runner, IR metrics & BENCHMARK_RESULTS.md
│   ├── canaries/                           # Mandatory 8-test live PROJECT-FALCON vs PROJECT-ORION isolation suite
│   └── rag_quality/                        # Public-standards NIST/RFC RAG quality eval & EVAL_RESULTS.md
├── loadtests/                              # Async httpx cold/warm semantic-cache & concurrency backpressure benchmark
├── scripts/
│   ├── init_env.py                         # Stdlib-only mode-0600 CSPRNG .env generator (never prints secret values)
│   └── seed_demo.py                        # Idempotent deterministic PROJECT-FALCON / PROJECT-ORION PDF & OpenFGA seeder
├── web/                                    # Next.js 15 + React 19 + Tailwind CSS v4 zero-trust visual workbench
│   ├── Dockerfile                          # Pinned multi-stage standalone Next.js 15 container image
│   ├── public/icons/                       # Self-hosted glassmorphism UI icons
│   └── src/
│       ├── app/{layout.tsx,page.tsx,globals.css,icon.svg,auth/callback/page.tsx}
│       ├── components/{AuthProvider,SentinelBrandLockup,TopSecurityBar,QueryAndCorpusPane,PdfGroundingViewer,DocumentLifecycleModal,TenantManagementModal,AuditLogPanel}.tsx
│       └── lib/{api.ts,oidc.ts,types.ts}
├── worker/
│   ├── Dockerfile                          # Pinned CPU-only multi-stage worker & demo-seeder images
│   ├── app/
│   │   ├── chunking/                       # Section-bounded Parent-Child chunker & pluggable ContextEnricher
│   │   ├── dedup/                          # NFC canonicalization, deterministic UUIDv5 IDs & Tier-2 chunk differ
│   │   ├── ingestion/                      # Out-of-tx pipeline, atomic version cutover, tombstones & Delete Breaker
│   │   ├── parsers/                        # Safe-OOXML/SSRF-hardened IBM Docling multi-format parser, OCR & [0, 1] BBoxes
│   │   ├── pii/                            # Offline Presidio scrubber, HKDF/AES-GCM vault, detokenization & erasure
│   │   ├── workflows/                      # Hatchet v1 3-step fair-queued DAG, encrypted staging & worker CLI
│   │   └── config.py                       # Validated WORKER_* bounds & deployed-env transport TLS guard
│   └── tests/                              # Parser, PII vault, lifecycle, circuit-breaker & live Hatchet E2E suites
├── docker-compose.yml                      # Loopback-pinned infra stack + one-command --profile app stack
├── LICENSE                                 # MIT License (source code only; excludes third-party visual assets)
├── OPTIMIZATIONS.md                        # Prioritized read-only performance, scalability & key-rotation backlog
└── pyproject.toml                          # Python 3.12 uv monorepo workspace, Ruff & strict Mypy configuration
```

### Architecture Decision Records

Every major architectural trade-off is documented in MADR v4 format under [`docs/decisions/`](docs/decisions/) with explicit Y-statements, verification dates, and quantitative drift triggers:

| ADR | Decision Summary |
| :--- | :--- |
| **[ADR-001](docs/decisions/ADR-001-postgres-rls-qdrant-tiered.md)** | Shared-schema PostgreSQL 17 `FORCE ROW LEVEL SECURITY` with composite `(tenant_id, id)` keys and Qdrant tiered multitenancy (`m=0`, `payload_m=16`, `is_tenant: true`). |
| **[ADR-002](docs/decisions/ADR-002-openfga-hybrid-rebac.md)** | Two-layer hybrid authorization pairing coarse JWT RBAC with document-level OpenFGA ReBAC `BatchCheck` strictly prior to Cross-Encoder reranking. |
| **[ADR-003](docs/decisions/ADR-003-pgbouncer-rls-session-isolation.md)** | PgBouncer `transaction` pooling with `NullPool`, disabled `asyncpg` statement caching, and two-step verified transaction-local `app.tenant_id` binding. |
| **[ADR-004](docs/decisions/ADR-004-docling-parser-and-visual-grounding.md)** | IBM Docling layout/table extraction, normalized top-left `[0, 1]` PDF bounding boxes, and strictly intra-tenant two-tier SHA-256 deduplication. |
| **[ADR-005](docs/decisions/ADR-005-hatchet-durable-ingestion-and-fair-queueing.md)** | PostgreSQL-backed Hatchet v1 (`hatchet-lite` ~34 MiB RSS) 3-step durable DAG, `GROUP_ROUND_ROBIN` per-tenant fair queueing, and `0600` AES-256-GCM artifact staging. |
| **[ADR-006](docs/decisions/ADR-006-presidio-pii-pseudonymization-vault.md)** | Pre-chunking offline Microsoft Presidio PII scrubbing, per-tenant HKDF-SHA256 / AES-256-GCM vaulting, audited detokenization, and `SECURITY DEFINER` GDPR/KVKK erasure. |
| **[ADR-007](docs/decisions/ADR-007-qdrant-hybrid-rrf-and-openfga-batchcheck.md)** | Metadata-only Qdrant Dense + BM25 Hybrid RRF indexing, `<type>:<tid>/<id>` OpenFGA `schema 1.1` `BatchCheck`, and post-authz `FORCE RLS` text hydration. |
| **[ADR-008](docs/decisions/ADR-008-onnx-reranker-parent-expansion-and-acl-semantic-cache.md)** | Bounded CPU ONNX Cross-Encoder reranking, `FORCE RLS` Parent-Child visual grounding expansion, and 4-TAG pure-hex RediSearch `@acl_scope_hash` semantic caching. |
| **[ADR-009](docs/decisions/ADR-009-spotlighting-synthesis-session-memory-and-authorized-pdf-rendering.md)** | Microsoft-style Spotlighting answer synthesis, Lua-guarded pure-hex Redis session memory, and encrypted PDF page rendering with solid black PII redaction overlays. |
| **[ADR-010](docs/decisions/ADR-010-oidc-jwks-and-tenant-management.md)** | Asymmetric OIDC/JWKS authentication (`AUTH_MODE=oidc`), Next.js PKCE (`S256`) in-memory tokens, and control-plane CLI vs tenant-plane member/group management (`FORCE RLS`). |
| **[ADR-011](docs/decisions/ADR-011-llm-first-streaming-and-rls-conversations.md)** | LLM-first `auto` backend, explicit private-LLM host allowlist, sentence-buffered Spotlighting SSE streaming, query condensation, and 13-table `FORCE RLS` conversation persistence. |
| **[ADR-012](docs/decisions/ADR-012-multi-format-parsing-and-observability.md)** | Shared safe-OOXML multi-format validation, Docling DOCX/PPTX/XLSX/HTML + OCR toggle, PII-safe JSON logging, Prometheus `/metrics`, OTel tracing, and public-standards RAG quality evaluation. |

</details>

---

## License

The source code in this repository is released under the [MIT License](LICENSE). Third-party visual assets listed below are excluded from the source code license and remain subject to their respective creators' rights.

## Credits & Asset Attribution

- **[Glassmorphism Icon Set](https://www.behance.net/gallery/210961753/Glassmorphism-Icon-Set-Free-Download-(png)) (`web/public/icons/`):** Designed by [Selin Kılıç](https://www.behance.net/selinncreates), used in this non-commercial open-source project with the designer's explicit permission. All rights to these icons remain with the original designer and are excluded from this repository's source code license.
