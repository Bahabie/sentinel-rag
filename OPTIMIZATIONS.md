# OPTIMIZATIONS.md

Read-only performance, scalability, and operational backlog derived from Phases 1–4B security audits, live Apple Silicon / Colima retrieval ablations (`evals/ablation/BENCHMARK_RESULTS.md`), and live API latency/backpressure benchmarks (`loadtests/bench_query_and_answer.py`). No application code was altered to produce this log.

---

## Measured Baseline (Apple Silicon Host + 4 GB Colima VM)

- **Cold `POST /api/v1/query` (`use_cache=False`, 12 reqs):** `p50 = 322.40 ms`, `p95 = 347.22 ms` (`200:12`, `0` 500s)
- **Warm Semantic Cache `POST /api/v1/query` (`use_cache=True`, 16 reqs):** `p50 = 26.67 ms`, `p95 = 31.28 ms` (`100.0%` cache hit, **`12.09x` p50 speedup**, `0` 500s)
- **Single-Tenant Backpressure Burst (`N=16` concurrent `use_cache=False`):** `200:9`, `429:7` (`Retry-After` present on all `429` responses, `0` 500s)
- **Retrieval Ablation (`sentinel-ablation-v1.0`):** Hybrid RRF runs in `12.35 ms` p50 (`Hit@1 = 0.5833`, `NDCG@5 = 0.8199`); adding CPU ONNX `Xenova/ms-marco-MiniLM-L-6-v2` raises `Hit@1` to `0.6667` (`+8.3 pp`) and `NDCG@5` to `0.8452` at `343.41 ms` p50 (`386.44 ms` p95).

---

## High Priority

### 1. Reduce Cold CPU Cross-Encoder Reranker Latency (`~322–343 ms` p50 -> `< 60 ms` `ADR-008` Target)
- **Location:** `backend/app/retrieval/reranker.py`, `backend/app/retrieval/query_service.py`
- **Evidence:** Both the ablation harness (`343.41 ms` p50) and live `/api/v1/query` benchmark (`322.40 ms` p50 vs `12.35 ms` RRF-only) confirm that CPU ONNX Cross-Encoder inference accounts for `> 90%` of cold query latency, while warm RediSearch `@acl_scope_hash` hits drop latency `12.09x` to `26.67 ms`.
- **Recommended Optimization:**
  - Cap candidate pairs entering the Cross-Encoder (e.g., top `12–16` post-`BatchCheck` children instead of `50`) and verify `Hit@1` / `NDCG@5` retention with `evals/ablation/run_ablation.py`.
  - Benchmark INT8-quantized ONNX weights or CoreML / GPU execution providers to bring cold p95 below the `ADR-008` `60 ms` drift trigger.

### 2. Distributed Per-Actor Rate Limiting & Deny-Audit Flood Control
- **Location:** `backend/app/api/query_routes.py`, `backend/app/api/document_routes.py`, `backend/app/retrieval/query_service.py`
- **Evidence (Phase 3B & 4A L3):** Per-process `asyncio.Semaphore` gates cleanly enforced `429` + `Retry-After` under the `N=16` single-instance burst, but multi-replica deployments require shared limits across pods, and rapid unauthorized probes to `GET /api/v1/documents/{document_id}/pages/{page_no}` currently write an unthrottled `AuditLog` row per request.
- **Recommended Optimization:** Add a Redis token-bucket rate limiter keyed by `(tenant_hex, sha256(user_id))` at the API edge and sample or window-aggregate repetitive `document.page.authz.deny` audit bursts.

### 3. Multi-Version Keyring Rotation for PII Vault & Encrypted PDF Artifacts
- **Location:** `backend/app/crypto/hkdf_aead.py`, `backend/app/documents/artifact_store.py`, `worker/app/pii/vault.py`
- **Evidence (Phase 2B & 4A L8):** `erase_pii_for_subject` already scans historical `key_version`s in PostgreSQL, whereas `EncryptedDocumentArtifactStore` expects a single active `PII_VAULT_KEY_VERSION` and fails with `503` on version mismatch.
- **Recommended Optimization:** Introduce a versioned keyring (`PII_VAULT_KEYRING_JSON` / KMS envelope keys) so decryption resolves by `envelope.key_version` while new writes seal under the latest version with zero-downtime key rotation.

---

## Medium Priority

### 4. Multi-Process PDFium Rendering Pool for High Concurrency
- **Location:** `backend/app/documents/pdf_renderer.py`
- **Evidence (Phase 4A.1 M2):** Because `pypdfium2` / PDFium C++ is not thread-safe, page rendering is serialized on a dedicated `ThreadPoolExecutor(max_workers=1)` with gate-before-decrypt and `add_done_callback` release.
- **Recommended Optimization:** For multi-user production concurrency, isolate PDFium rendering inside a bounded `ProcessPoolExecutor` (or rendering sidecar) with OS-level hard kill timeouts.

### 5. Semantic Cache Scope Partitioning Beyond OpenFGA `ListObjects` Ceiling (`>= 500` Docs)
- **Location:** `backend/app/cache/acl_scope.py`, `backend/app/authz/service.py`
- **Evidence (`ADR-008`):** `AclScopeResolver` safely bypasses Redis caching when `ListObjects` returns `>= 500` documents (below OpenFGA's `1,000` ceiling) to avoid hashing a truncated ACL set.
- **Recommended Optimization:** Partition cache scopes by explicit `folder_id` / workspace filter or short-TTL group-set hashes paired with version watermarks for high-volume admin users.

### 6. Automated Qdrant Tenant Shard Promotion & Per-Tenant Sparse IDF Isolation
- **Location:** `backend/app/retrieval/qdrant_store.py`
- **Evidence (`ADR-001`, `ADR-007`):** Shared-collection `Qdrant/bm25` with `Modifier.IDF` shares corpus-wide document frequency statistics across tenants.
- **Recommended Optimization:** Automate `ADR-001` tenant promotion to dedicated Qdrant shards/collections when a tenant crosses `100K` child vectors or requires strict statistical frequency isolation.

---

## Low Priority

### 7. Optional OCR-Backed Visual PII Redaction & Query-Time Presidio NER
- **Location:** `worker/app/parsers/docling_parser.py`, `backend/app/documents/pdf_renderer.py`, `backend/app/memory/pii_redactor.py`
- **Evidence (Phase 4A M5, L10):** Visual redaction relies on Docling text-layer coordinates (`do_ocr=False` default), leaving image-only scanned PDFs without extracted `redaction_bboxes`; `pii_redactor.py` uses $O(N)$ structured patterns rather than full NER on free-text names/addresses in user queries.
- **Recommended Optimization:** Enable selective bounded OCR on image-only pages and optionally route user queries through offline Presidio NER when latency budgets permit.

### 8. Startup DNS Resolution Check for `OpenAICompatibleSynthesizer` & Test Wrapper Signature Sync
- **Location:** `backend/app/core/config.py`, `backend/app/generation/synthesizer.py`, `worker/tests/test_qdrant_lifecycle_and_vault_authz_integration.py`
- **Evidence (Phase 3A.1 & 4A L5):**
  - Extend `LLM_API_BASE_URL` validation beyond literal IPs with startup DNS `is_global` verification, total wall-clock deadline, and response byte caps.
  - Sync `_CommitCheckingVectorWrapper.activate_version_and_prune` in `worker/tests/test_qdrant_lifecycle_and_vault_authz_integration.py` with the updated `VectorIndexer` signature.
