# ADR-008: Post-Authz ONNX Cross-Encoder Reranking, `FORCE RLS` Parent-Child Visual Grounding, and Pure-Hex RediSearch `@acl_scope_hash` Semantic Caching

- **Status**: Accepted
- **Date**: 2026-12-21
- **Last verified**: 2026-12-21
- **Decision-makers**: Sentinel RAG Distributed Systems & Security Engineering
- **Drift triggers**:
  - Enterprise principals routinely hold effective `viewer` access to `>= 500` documents (`REDIS_CACHE_MAX_ACL_DOCS`), causing `AclScopeResolver`'s OpenFGA `ListObjects` truncation guard (`>=`) to bypass semantic caching for >15% of traffic and justifying OpenFGA streamed `ListObjects` gRPC or per-tenant ACL epoch counters.
  - Local CPU ONNX `Xenova/ms-marco-MiniLM-L-6-v2` reranking p95 latency exceeds `60 ms` at `top_k = 50` under sustained concurrent load, warranting INT8-quantized ONNX cross-encoders or dedicated inference worker pools.
  - Multilingual enterprise tenants require non-English reranking beyond MS-MARCO (`BAAI/bge-reranker-v2-m3` / `bge-reranker-v2-m3-int8`).
  - Single-partition RediSearch `FLAT` cache cardinality exceeds `25,000` live entries within one `(@tenant_id, @acl_scope_hash, @model_version, @prompt_version)` bucket or Redis Stack memory exceeds `512 MiB` inside the 4 GB local VM budget.

## Y-Statement Summary

In the context of Phase 3B grounded retrieval (`POST /api/v1/query`) on a 16 GB Apple Silicon host / 4 GB Colima VM stack behind PgBouncer transaction pooling, facing pre-authorization reranker leakage, intra-tenant semantic cache bleed, post-revocation and post-tombstone cache staleness, RediSearch tag-escaping hazards, unauthorized document existence oracles, and ML dependency bloat, we decided for **strictly post-`BatchCheck`/post-`FORCE RLS` CPU/ONNX cross-encoder reranking (`Xenova/ms-marco-MiniLM-L-6-v2`), `FORCE RLS` shared-parent context deduplication preserving per-child `[0, 1]` PDF bounding boxes, uniform `confidence_refused=True` empty-result semantics, and a direct `redis.asyncio` RediSearch 4-TAG pure-hex `FLAT` vector semantic cache keyed by live OpenFGA `ListObjects` (`< 500` truncation-safe `>=` guard) intersected with PostgreSQL `FORCE RLS` `(document_id, active_version_id)` pairs**, to achieve **zero post-revocation or post-tombstone cache leaks, injection-free tag filtering, zero unauthorized document existence oracles, and exact visual citation coordinates for Phase 4 PDF highlighting without `torch`/`scipy`/`nltk` backend bloat**, accepting **one `ListObjects` + indexed PK lookup on cached queries and automatic cache bypass for principals with `>= 500` accessible documents**.

## Context and Problem Statement

Completing the retrieval data plane between Phase 3A's `HybridRetrievalService` ([ADR-007](ADR-007-qdrant-hybrid-rrf-and-openfga-batchcheck.md)) and Phase 4's Spotlighting LLM generator and PDF visual citation viewer requires solving five coupled security and systems problems:
1. **Authorization ordering vs. cross-encoder precision**: Bi-encoder + BM25 RRF fusion surfaces candidate child chunks quickly, but precision-critical ranking requires cross-attention over `(query, chunk)` pairs. Scoring chunks before OpenFGA `BatchCheck` or while holding a PgBouncer transaction open either leaks unauthorized prose into model execution or risks `15s` PgBouncer transaction timeouts.
2. **Parent context expansion vs. visual PDF citation granularity**: Child chunks (`~128–256` tokens) pinpoint exact `[0, 1]` PDF bounding boxes, whereas parent chunks (`~512–1024` tokens) supply coherent section context. Multiple top-ranked children frequently belong to the same parent chunk; naive expansion duplicates `parent_text`, while naive parent replacement discards child-level `[0, 1]` highlight coordinates.
3. **Post-revocation & post-tombstone semantic cache safety**: Scoping a semantic cache solely by `tenant_id` or static JWT claims (`user_id`, `roles`) leaks restricted documents after an OpenFGA tuple revocation, group removal, document `v1 -> v2` cutover, or `DOCUMENT_DELETED` tombstone. Furthermore, OpenFGA v1.8.9 silently truncates REST `POST /stores/{id}/list-objects` responses at `1,000` objects.
4. **RediSearch query-syntax escaping & dependency footprint**: UUID hyphens (`-`), colons (`:`), slashes (`/`), and dots (`.`) inside RediSearch `TAG` predicates are query-parser punctuation that cause subtle escaping bugs or filter bypasses, while high-level wrapper libraries can introduce untyped calls or heavy transitive dependencies into `sentinel-backend`.
5. **Existence-oracle side channels**: Returning distinct HTTP status codes or boolean flags when all candidate documents were denied by OpenFGA versus when no chunks met `rerank_min_score` lets an unprivileged caller probe whether confidential codewords exist in a tenant's restricted corpus.

## Considered Options

### 1. Semantic Cache Client & Index Geometry: Direct `redis.asyncio` Pure-Hex 4-TAG `FLAT` Index *(Chosen)* vs. `redisvl` High-Level Wrapper / Global Redis `HNSW`
- **Chosen (`redis[hiredis]` `redis.asyncio` + 4 Pure-Hex `CASESENSITIVE` `TAG` Fields + `FLAT` `FLOAT32` Cosine Index)**:
  - **Pros**:
    - Adding `redis[hiredis]>=5.2.0,<6.0.0` introduces solely `redis` and `hiredis` (`0` `torch`, `nvidia-*`, `triton`, `scipy`, or `nltk` packages in `uv tree --package sentinel-backend`) and passes `mypy --strict` with zero `# type: ignore` comments.
    - Encoding all four indexed `TAG` fields strictly as lowercase hex (`tenant_id = tenant_id.hex`, `acl_scope_hash = sha256(...)`, `model_version = sha256("{embedder}::{reranker}::dim={dim}")`, `prompt_version = sha256("{prompt_ver}:k={top_k}:n={top_n}:min={min:.6f}")`) and guarding them with `^[0-9a-f]{32,64}$` eliminates RediSearch punctuation escaping bugs by construction, while storing and verifying raw canonical strings byte-for-byte inside `payload_json`.
    - Using RediSearch `VECTOR FLAT` executes exact `TAG` bitmap intersection first and runs SIMD cosine distance exclusively over entries matching all four tags — creating zero cross-tenant HNSW graph edges in Redis RAM and avoiding filtered-HNSW recall collapse on small partitions.
  - **Cons**: Linear SIMD scan within a single `(tenant, acl_scope, model, prompt)` partition (bounded by `900s` TTL and tracked via `25,000`-entry Drift trigger).
- **Rejected (Global Redis `HNSW` Index or Unhashed Punctuation-Bearing `TAG` Strings)**:
  - **Reason**: Global Redis `HNSW` mixes cross-tenant vectors inside one shared graph in memory and suffers filtered-KNN empty-result anomalies when one tenant's cache partition is sparse; punctuation-bearing `TAG` literals risk RediSearch tokenizer/escaper mismatches.

### 2. `@acl_scope_hash` Derivation: Live OpenFGA `ListObjects` (`>=` Truncation Guard) $\cap$ Postgres `FORCE RLS` Active Versions *(Chosen)* vs. JWT-Claim Hash or Event-Driven Cache Purge
- **Chosen**:
  - `AclScopeResolver` enumerates `OpenFgaAuthorizer.list_accessible_documents` (`POST /stores/{id}/list-objects`) and enforces a strict `len(accessible_doc_ids) >= redis_cache_max_acl_docs` (`default = 500`, `max = 950`, strictly below OpenFGA v1.8.9's `1,000`-object truncation limit) or `len == 0` guard that sets `cache_eligible = False` and falls back to live retrieval without suppressing `retrieval.authz.deny` audit logs.
  - Accessible IDs are intersected under `tenant_scoped_session(actor.tenant_id)` (`FORCE RLS`) with `Document.status == 'ready'`, `Document.active_version_id IS NOT NULL`, and `NOT EXISTS document_tombstones`, producing sorted `(document_id, active_version_id)` pairs hashed with `(tenant_id, openfga_store_id, openfga_model_id, relation)` via SHA-256.
  - On every cache hit, `_deserialize_and_verify_citations` additionally verifies that every cached citation's `(document_id, version_id)` exists in the live Step 2 `FORCE RLS` map.
- **Rejected (Hashing `(tenant_id, user_id, roles)` or Async Pub/Sub Invalidation)**:
  - **Reason**: JWT claims do not change when an admin revokes an OpenFGA folder/group tuple or tombstones a document; asynchronous cache invalidation introduces distributed TOCTOU windows during which revoked users still receive cached secrets.

### 3. Reranker Stack & Pipeline Placement: Post-Authz Local ONNX `FastEmbedCrossEncoderReranker` + Calibrated Sigmoid *(Chosen)* vs. Pre-Authz Reranking / SaaS Rerank APIs
- **Chosen**:
  - `FastEmbedCrossEncoderReranker` (`Xenova/ms-marco-MiniLM-L-6-v2` on ARM64 `onnxruntime`, `cuda=False`, honoring `embedding_cache_dir` and `embedding_local_files_only=True` in `staging`/`production`) + `DeterministicLexicalReranker` for offline CI.
  - Executes via `asyncio.to_thread` strictly outside PgBouncer transactions and strictly after OpenFGA `BatchCheck` + `FORCE RLS` child hydration (`CrossEncoderReranker.rerank` accepts only `Sequence[RetrievedChildChunk]`).
  - Calibrates raw logits via overflow-safe $\sigma(z) = (1 + e^{-z})^{-1} \in [0, 1]$, applying `reranker_min_score` (`0.05`) and uniform `confidence_refused=True` whenever `citations` is empty (never caching empty/refused responses).
- **Rejected (Pre-`BatchCheck` Reranking or Distinct HTTP `403` on Zero Surviving Chunks)**:
  - **Reason**: Pre-authz reranking exposes unauthorized text to model execution; distinct "denied vs. not found" responses create an intra-tenant document existence oracle.

### 4. Parent-Child Context Expansion: Shared-Parent Deduplication + Unioned `[0, 1]` BBoxes & `supporting_spans` *(Chosen)*
- **Chosen**: `ParentContextExpander` hydrates `chunk_level == 'parent'` rows joined with `Document` (`status == 'ready'`, `active_version_id == version_id`, `~tombstone_exists`) under `FORCE RLS`, collapses siblings sharing `parent_chunk_id` into one `GroundedCitation` ordered by top child `rerank_score`, strictly validates every bbox against `NormalizedBBox.to_json_dict()` (`{"page_no": int >= 1, "bbox": [l, t, r, b]}` in `[0, 1]`), unions `[0, 1]` `bboxes` across matched children, and preserves per-child `supporting_spans`.

## Consequences

- **Security**: Eliminates intra-tenant and post-revocation semantic cache leaks without distributed invalidation races, prevents OpenFGA `1,000`-item `ListObjects` silent truncation from producing incomplete scope hashes, blocks RediSearch tag-filter injection via pure-hex tags, guarantees zero raw PII in `POST /api/v1/query`, and enforces all 6 adversarial `PROJECT-FALCON` vs `PROJECT-ORION` canaries (`evals/canaries/`).
- **Cost & Footprint**: Reuses the single `384`-d query embedding across both Redis semantic cache lookup and Qdrant RRF search; keeps `sentinel-backend` completely free of PyTorch/CUDA/SciPy/NLTK; deduplicates shared `parent_text` payloads before Phase 4 LLM context assembly.
- **Operations**: Redis unavailability or timeout (`0.75s` default) degrades gracefully to live authorized retrieval (`cache_hit=False`); `staging` and `production` enforce `rediss://` TLS, `>= 32`-byte high-entropy Redis passwords, and `EMBEDDING_LOCAL_FILES_ONLY=true` at startup.
