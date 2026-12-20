# ADR-007: Metadata-Only Qdrant Hybrid RRF Indexing, Tenant-Scoped OpenFGA `schema 1.1` `BatchCheck`, and Post-Authz `FORCE RLS` Hydration

- **Status**: Accepted
- **Date**: 2026-12-20
- **Last verified**: 2026-12-20
- **Decision-makers**: Sentinel RAG Distributed Systems & Security Engineering
- **Drift triggers**:
  - Regulated or high-secrecy enterprise tenants prohibit collection-wide sparse `Modifier.IDF` term-frequency statistics across co-located tenants (triggers dedicated Qdrant collection/cluster isolation per [ADR-001](ADR-001-postgres-rls-qdrant-tiered.md)).
  - Multilingual enterprise corpora require non-English dense retrieval beyond `BAAI/bge-small-en-v1.5` (`384`-d), justifying migration to a dedicated multilingual collection (e.g., `BAAI/bge-m3` or ONNX `multilingual-e5-small`).
  - Qdrant bounded version cutover (`batch_update_points`) p99 latency exceeds `1.5s` on single documents with `> 10,000` child chunks, risking contention against `app_user`'s `15s` PgBouncer transaction timeout.
  - OpenFGA `BatchCheck` p95 latency exceeds `15 ms` or intra-tenant ACL selectivity drops below `5%` for restricted principals (per [ADR-002](ADR-002-openfga-hybrid-rebac.md)).

## Y-Statement Summary

In the context of Phase 3A hybrid vector/lexical retrieval and fine-grained document authorization running within a 16 GB Apple Silicon host / 4 GB Colima VM budget behind PgBouncer transaction pooling, facing vector-store text exfiltration risks, cross-tenant principal collisions, PgBouncer lock/timeout hazards during external network I/O, and PyTorch dependency bloat, we decided for **metadata-only child-chunk Qdrant tiered indexing (`m=0`, `payload_m=16`, `is_tenant: true`) powered by local ONNX FastEmbed (`BAAI/bge-small-en-v1.5` + `Qdrant/bm25` with `Modifier.IDF`), tenant-namespaced OpenFGA `schema 1.1` `BatchCheck` filtering (`user:<tenant_uuid>/<actor_id>` -> `document:<tenant_uuid>/<doc_uuid>`), post-`BatchCheck` PostgreSQL `FORCE RLS` chunk hydration, and out-of-transaction dark staging / post-commit delete ordering**, to achieve **zero document text in Qdrant, structurally impossible cross-tenant tuple collisions, zero revocation lag, and PgBouncer-safe cross-store consistency without PyTorch/CUDA bloat**, accepting **one post-`BatchCheck` PostgreSQL primary-key hydration query per uncached search and collection-wide sparse IDF statistics in shared collections**.

## Context and Problem Statement

Connecting Phase 2's `FORCE RLS` relational chunk/tombstone store and Presidio PII vault to Qdrant (`v1.20.3`) and OpenFGA (`v1.8.9`) introduces four critical distributed-systems and security design tensions:
1. **Vector payload data minimization vs. dual-store text duplication**: Storing chunk text (`scrubbed_text`, `section_path`) directly inside Qdrant duplicates sensitive corpus text outside PostgreSQL's kernel-enforced `FORCE RLS` boundary and risks serving stale text from superseded or recently tombstoned versions.
2. **Cross-tenant Zanzibar principal collisions**: If an authorization model uses un-namespaced user or group identifiers (`user:alex@contractor.com`, `group:engineering`), a shared consultant email or common group slug across two tenants creates cross-tenant graph adjacency if any object tuple is ever miswritten.
3. **PgBouncer `15s` transaction timeout vs. cross-store lifecycle consistency**: Holding a PgBouncer `app_user` transaction open while running CPU/ONNX embeddings or multi-document Qdrant/OpenFGA network calls during bulk connector reconciliation risks `idle_in_transaction_session_timeout` aborts and pool starvation.
4. **Local Apple Silicon compute & RAM envelope**: PyTorch-based dense + SPLADE stacks pull `> 2.5 GB` of dependencies and consume `1–2 GB` of worker RSS per process.

## Considered Options

### 1. Payload Strategy: Metadata-Only Qdrant + Post-`BatchCheck` PostgreSQL `FORCE RLS` Hydration *(Chosen)* vs. Text-Bearing Qdrant Payloads
- **Chosen (Metadata-Only Qdrant + Post-`BatchCheck` RLS Hydration)**:
  - **Pros**: Qdrant payloads store strictly structural non-text fields (`tenant_id`, `document_id`, `version_id`, `version_num`, `chunk_id`, `parent_chunk_id`, `chunk_type="child"`, `chunk_index`, `page_no`, `content_sha256`, `chunk_fingerprint`, `is_active` — enforced via `ALLOWED_QDRANT_PAYLOAD_KEYS`). Dumping `/qdrant/storage` yields zero document prose, zero headings, and zero bounding boxes. Immediately after OpenFGA `BatchCheck`, a single `tenant_scoped_session` hydrates authorized `document_chunks` joined with `documents` (`status = 'ready'`, `active_version_id = document_chunks.version_id`, `NOT EXISTS document_tombstones`), guaranteeing kernel-level `FORCE RLS` verification and dropping any stale or tombstoned vector before Phase 3B reranking.
  - **Cons**: Adds one indexed composite PK/FK PostgreSQL lookup (`~1–3 ms` on local/LAN Postgres) after `BatchCheck` — amortized into the same transaction that appends `retrieval.authz.deny` audit logs whenever unauthorized candidates were filtered.
- **Rejected (Storing `scrubbed_text` and `section_path` in Qdrant Payloads)**:
  - **Reason**: Increases Qdrant segment disk/RAM footprint, creates a second store holding full corpus prose without SQL `FORCE RLS`, and risks returning text from a document tombstoned milliseconds before post-commit Qdrant cleanup completes.

### 2. Embedding Stack: FastEmbed ONNX (`BAAI/bge-small-en-v1.5` + `Qdrant/bm25`) *(Chosen)* vs. PyTorch `sentence-transformers` / External SaaS APIs
- **Chosen (`fastembed` on `onnxruntime` ARM64 + `DeterministicHashHybridEmbedder` for offline CI)**:
  - **Pros**: Pure `onnxruntime` (`~21.5 MiB` wheel) + Rust `tokenizers` + `py-rust-stemmers` with zero PyTorch or CUDA bloat; `384`-d Cosine dense vectors + lexical BM25 TF sparse vectors paired with Qdrant `Fusion.RRF`. `DeterministicHashHybridEmbedder` provides `< 0.1 ms` offline signed feature-hashed dense + sublinear-TF sparse vectors for zero-network deterministic CI against live Qdrant indexes.
  - **Cons**: `bge-small-en-v1.5` targets English semantics (tracked via multilingual Drift trigger).
- **Rejected (PyTorch `sentence-transformers` + neural SPLADE / SaaS Embedding APIs)**:
  - **Reason**: PyTorch bloats worker memory and cold-start times on 16 GB Apple Silicon laptops; third-party SaaS embedding APIs add external network egress, latency, and per-token spend during local/air-gapped deployments.

### 3. Cross-Store Consistency: Out-of-Tx Dark Staging + Bounded Cutover & Post-Commit Delete *(Chosen)* vs. In-Transaction External Network I/O
- **Chosen**:
  - **Ingestion (`TenantIngestionPipeline.persist_and_publish`)**: Computes embeddings (reusing intra-tenant unchanged vectors from Qdrant) and upserts `V_new` child points with `is_active=False` **strictly outside** the Postgres write transaction. Inside the `pg_advisory_xact_lock`-guarded `FORCE RLS` transaction, executes only a single bounded (`timeout <= 3.0s`) Qdrant `batch_update_points` call (`SetPayload(is_active=True)` on `V_new` + `Delete` on `version_id != V_new`), rolling back Postgres and purging dark `V_new` points on failure.
  - **Deletion & Reconciliation (`DocumentLifecycleService` / `ReconciliationService`)**: Never performs Qdrant or OpenFGA network I/O inside a PostgreSQL/PgBouncer transaction. Commits `DocumentTombstone` rows and `public.erase_pii_vault_entries` inside the locked Postgres transaction first, then runs idempotent Qdrant hard deletes (`delete_document_points`) and paginated OpenFGA tuple purges (`delete_document_tuples` across both `object` and child `parent` links) out-of-transaction. Because the Postgres tombstone is already durable, neither concurrent ingestion (`assert_not_tombstoned`) nor post-`BatchCheck` hydration (`~tombstone_exists`) can ever expose or resurrect the deleted document even if post-commit vector cleanup is momentarily retried.
- **Rejected (Executing Qdrant/OpenFGA Deletes Inside `ReconciliationService`'s DB Transaction)**:
  - **Reason**: Reconciling dozens of deleted connector documents inside one DB transaction would hold PgBouncer connections across dozens of HTTP calls, risking `15s` session timeouts and pool exhaustion.

### 4. Authorization Schema & Client: Tenant-Prefixed OpenFGA `schema 1.1` + Typed `httpx.AsyncClient` *(Chosen)*
- **Chosen**:
  - Every Zanzibar identifier embeds `<tenant_uuid>` (`tenant:<tid>`, `user:<tid>/<actor_id>`, `group:<tid>/<group_id>`, `folder:<tid>/<fid>`, `document:<tid>/<did>`). Because OpenFGA v1.8.9 reserves `:` strictly as the `<type>:<id>` delimiter in `user` tuple subjects (`user:...`, `group:...#member`, `folder:...`, `document:...`), using `/` as the intra-ID tenant delimiter ensures every entity is valid in both `user` and `object` positions while tightening [ADR-002](ADR-002-openfga-hybrid-rebac.md)'s illustrative `user:{user_id}` notation (`/` and `:` are both forbidden inside `USER_ID_PATTERN` and `GROUP_ID_PATTERN`). Wildcard `[user:*]` public access is banned, and `tenant#member` never confers implicit `document#viewer` rights.
  - Direct `httpx.AsyncClient` wrapper (`OpenFgaClient`) uses native OpenFGA v1.8.9 `/batch-check` (`<= 50` checks/call, pinned `authorization_model_id`), keeps `mypy --strict` clean without `ignore_missing_imports`, and pairs with `async with` in `worker/app/pii/vault.py`'s closed-by-default `get_default_document_authorizer()` so zero HTTP sessions leak across `pytest-asyncio` event loops.

## Shared-Collection Sparse `Modifier.IDF` Trade-Off

In Qdrant's single-collection tiered multitenancy design (`m=0`, `payload_m=16`, `is_tenant=True`), dense HNSW subgraphs are partitioned per tenant, and every hybrid query enforces mandatory `must=[tenant_id==actor.tenant_id, is_active==True, chunk_type=="child"]` filters on both `Prefetch` branches and outer RRF fusion, backed by post-`BatchCheck` PostgreSQL `FORCE RLS` hydration. Consequently, **zero cross-tenant points or text can ever be retrieved**.

However, Qdrant's server-side `SparseVectorParams(modifier=Modifier.IDF)` maintains **collection-wide** document-frequency (`DF`) counters across the shared sparse inverted index rather than per-`tenant_id` `DF` tables. In theory, an adversary issuing crafted multi-term sparse queries within Tenant B and observing subtle relative RRF rank shifts between two of Tenant B's own documents could infer coarse collection-wide rarity of a token present in Tenant A's corpus.
- **Mitigation & Promotion Rule**: RRF rank-based fusion (`1 / (k + rank)`) discards raw BM25 dot-product magnitudes before returning scores, substantially blunting IDF magnitude inference, and PII identifiers are already HMAC-keyed per tenant (`[ENTITY_<16-hex>]`) by Presidio before indexing so tenant-specific PII tokens never share sparse vocabulary across tenants. For regulated, defense, or high-secrecy enterprise customers requiring zero statistical frequency coupling, [ADR-001](ADR-001-postgres-rls-qdrant-tiered.md)'s promotion trigger moves the tenant into a dedicated Qdrant collection/cluster without altering application retrieval contracts.

## Consequences

- **Security**: Eliminates corpus text exposure in Qdrant storage, prevents cross-tenant Zanzibar principal collisions, closes `vault.py`'s unpassed `document_authorizer` fail-open risk, guarantees immediate ReBAC revocation with `decision="deny"` `AuditLog` persistence, and ensures post-`BatchCheck` `FORCE RLS` verification before Phase 3B reranking.
- **Cost & Footprint**: Zero PyTorch/CUDA packages; Qdrant payloads shrink to compact fixed-size UUID/hash metadata; intra-tenant `chunk_fingerprint` vector reuse avoids redundant ONNX inference on partial document edits.
- **Operations**: Local/test environments bootstrap OpenFGA store and `schema 1.1` model idempotently via `backend.app.authz.bootstrap`, while `staging` and `production` enforce pinned 26-char `OPENFGA_STORE_ID` and `OPENFGA_MODEL_ID` ULIDs at startup.
