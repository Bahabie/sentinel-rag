# ADR-005: Hatchet v1 PostgreSQL-Backed Durable Ingestion DAG, Per-Tenant Round-Robin Fair Queueing, and Encrypted Artifact Staging

- **Status**: Accepted
- **Date**: 2026-12-13
- **Last verified**: 2026-12-13
- **Decision-makers**: Sentinel RAG Distributed Systems & Security Engineering
- **Drift triggers**:
  - Hatchet (`hatchet-dev/hatchet`) changes from permissive MIT licensing to a restrictive or source-available license.
  - Sustained ingestion throughput exceeds ~250 step transitions/second on the shared PostgreSQL 17 instance, causing WAL/vacuum contention with `sentinel` OLTP queries and justifying an isolated PostgreSQL instance or dedicated RabbitMQ broker.
  - Worker deployment expands across untrusted network segments beyond loopback/VPC boundaries, requiring mutual TLS (`mTLS`) on Hatchet gRPC (`:7077`) and S3/GCS KMS-backed object staging instead of local filesystem staging.
  - `hatchet-sdk` upgrades to major version `v2.x` (`NonRetryableException` -> `NonRetryableError` API migration).

## Y-Statement Summary

In the context of a multi-tenant RAG ingestion plane executing CPU-intensive PDF layout parsing, local PII pseudonymization, and PgBouncer-pooled `FORCE RLS` transactions within a 4 GB local Apple Silicon VM budget, facing noisy-neighbor tenant starvation, mid-pipeline crash waste, and queue-database PII leakage risks, we decided for **pinned Hatchet v1 (`ghcr.io/hatchet-dev/hatchet/hatchet-lite:v0.116.5` with `SERVER_MSGQUEUE_KIND=postgres` in an isolated `hatchet` database), `GROUP_ROUND_ROBIN` concurrency keyed on `input.tenant_id`, and per-tenant HKDF/AES-256-GCM encrypted artifact staging**, to achieve **step-level checkpoint recovery, starvation-free tenant fairness, a ~34 MiB engine RAM footprint without RabbitMQ, and zero raw content or PII in Hatchet payloads**, accepting **local filesystem staging cleanup lifecycle management and shared-cluster PostgreSQL queue polling overhead at extreme scale**.

## Context and Problem Statement

Phase 2A established out-of-transaction IBM Docling parsing and hierarchical Parent-Child chunking, but direct synchronous invocation leaves three production gaps:
1. **Noisy-neighbor tenant starvation**: If Tenant A enqueues 5,000 archival PDFs into a FIFO queue while Tenant B uploads a single urgent contract, FIFO workers starve Tenant B behind Tenant A's entire backlog.
2. **Expensive full-pipeline retries**: Layout parsing and PII analysis dominate CPU runtime, while final database persistence can encounter transient PgBouncer or network blips. Retrying from scratch wastes CPU and delays convergence.
3. **Orchestrator state-store PII exposure**: Durable workflow engines persist every task's JSON input and output in their own backing database (`hatchet`) outside Sentinel's `sentinel` PostgreSQL `FORCE RLS` boundary. Passing raw bytes, parsed document text, or plaintext PII mappings across DAG step boundaries would create an unencrypted cross-tenant PII sink.

## Decision Drivers

- **Native per-tenant fair queueing**: Must enforce dynamic per-`tenant_id` concurrency caps with round-robin scheduling across active tenants out of the box.
- **Step-level durable checkpoints**: A transient failure in `persist_and_swap_version` must resume directly from `scrub_pii_and_chunk`'s checkpoint without re-invoking Docling or Presidio.
- **4 GB Apple Silicon Colima VM budget**: Must run natively on `linux/arm64` alongside PostgreSQL 17, PgBouncer, Qdrant, Redis Stack, and OpenFGA without adding multi-container JVM/Erlang memory overhead.
- **Zero-trust payload confidentiality & tenant binding**: Orchestrator payloads must carry zero raw text or PII, and forging `tenant_id` in a queued payload must fail closed cryptographically.
- **Loopback-only fail-closed posture**: Host ports must bind strictly to `127.0.0.1`, self-signup must be disabled, and all credentials must fail closed via `${VAR:?...}`.

## Considered Options

### Orchestration Engine Comparison Matrix

| Dimension | **Hatchet v1 (`hatchet-lite` on Postgres)** *(Chosen)* | **Celery + Redis** | **BullMQ (Redis)** | **Temporal** |
| :--- | :--- | :--- | :--- | :--- |
| **License** | **MIT** | BSD-3-Clause | MIT *(Pro fairness features proprietary)* | MIT |
| **Per-Tenant Fair Queueing** | **Native** (`ConcurrencyExpression("input.tenant_id", GROUP_ROUND_ROBIN)`) | Manual per-tenant queues or custom Lua broker hacks | Dynamic group fairness requires commercial **BullMQ Pro** | Custom per-tenant task queues or fairness weight tuning |
| **Durable Step Checkpoints** | **First-class typed DAGs** (`parents=[...]`, `ctx.task_output(...)`) | Chains/chords lack typed durable checkpoints; visibility-timeout redelivery traps | FlowProducer trees; Node.js-first ecosystem | Full deterministic replay event-sourcing |
| **Extra Broker / Infra** | **None** (`SERVER_MSGQUEUE_KIND=postgres`, isolated `hatchet` DB) | Redis / RabbitMQ | Redis (`maxmemory-policy noeviction`) | Temporal Server + Frontend/History/Matching + DB/ES |
| **ARM64 Idle RAM Footprint** | **~34.2 MiB measured** (`768 MiB` hard cap) | ~80–150 MiB (broker + beat/flower) | Requires separate Node.js orchestrator tier | ~450–900 MiB across server components |
| **Python 3.12 Typing** | Native generics & Pydantic v2 `input_validator` (`hatchet-sdk==1.46.1`) | Untyped `*args`/`**kwargs` task signatures | Weak Python SDK parity | Strong Python SDK, strict sandbox determinism rules |

### Option 1: Hatchet v1 (`hatchet-lite` + PostgreSQL Queue) + Encrypted Artifact Staging *(Chosen)*
- **Pros**:
  - Bundles REST API, gRPC dispatcher, UI, and Postgres-backed queue into a single native `linux/arm64` Go binary consuming **34.24 MiB** idle RSS in our live Colima benchmark.
  - Declarative CEL `ConcurrencyExpression(expression="input.tenant_id", max_runs=2, limit_strategy=ConcurrencyLimitStrategy.GROUP_ROUND_ROBIN)` prevents noisy-neighbor starvation without pre-registering queues per tenant.
  - Framework-neutral async step functions (`parse_document_step`, `scrub_pii_and_chunk_step`, `persist_and_swap_version_step`) run identically inside Hatchet workers and fast `pytest` suites.
- **Cons**:
  - Requires a dedicated `hatchet` database and idempotent bootstrap (`10-hatchet-db.sh`) so Hatchet's internal tables never pollute the `sentinel` `FORCE RLS` catalog audited by `check_rls.py`.
  - Requires encrypted out-of-band staging so Hatchet's `hatchet` database never sees raw document content.

### Option 2: Celery + Redis
- **Pros**: Familiar Python ecosystem and existing Redis container in stack.
- **Cons**: Rejected due to lack of native dynamic per-`tenant_id` round-robin fair queueing (requiring dynamic queue proliferation or brittle Redis locks), lack of typed DAG checkpoint recovery, and `visibility_timeout` duplicate-delivery hazards on long PDF parses.

### Option 3: BullMQ
- **Pros**: Clean DAG flows and fast Lua scripts on Redis.
- **Cons**: Rejected because Sentinel's parsing/NLP worker stack is Python 3.12 (Docling + Presidio + SQLAlchemy asyncpg), and BullMQ's group round-robin fairness requires a proprietary BullMQ Pro license.

### Option 4: Temporal
- **Pros**: Industry gold standard for multi-region workflow replay durability.
- **Cons**: Rejected for Phase 2 due to substantially higher container/memory footprint inside a 4 GB local Colima VM and workflow sandbox determinism constraints that add unnecessary friction for a 3-step ingestion DAG.

## Decision Outcome

1. **Pinned Engine & Isolated Database Topology**:
   - Pin `ghcr.io/hatchet-dev/hatchet/hatchet-lite:v0.116.5@sha256:de8a5caabc4657f64022ca284301a0cceb9167e6fc71e7aaaa1331a562e68a78` paired with `hatchet-sdk==1.46.1`.
   - Provision isolated role `hatchet_user` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`) owning dedicated database `hatchet` via idempotent `hatchet-db-bootstrap` (`deploy/postgres/bootstrap/10-hatchet-db.sh`), with zero `CONNECT` privileges on `sentinel`.
   - Bind host ports strictly to `127.0.0.1:8888` (UI/REST) and `127.0.0.1:7077` (gRPC), enforce `SERVER_ALLOW_SIGNUP=f`, and require fail-closed secrets (`HATCHET_DB_PASSWORD`, two 32-byte `HATCHET_COOKIE_SECRETS`, `HATCHET_ADMIN_EMAIL`, `HATCHET_ADMIN_PASSWORD`, and `HATCHET_CLIENT_TOKEN`).

2. **Verified Colima ARM64 Memory Footprint (`docker stats --no-stream`, 2026-12-13)**:

   | Container | Pinned Image | Measured RSS | Limit | Host Binding |
   | :--- | :--- | :--- | :--- | :--- |
   | `sentinel-postgres` | `postgres:17.4-alpine3.21` | `229.3 MiB` | `3.813 GiB` | `127.0.0.1:5432` |
   | `sentinel-qdrant` | `qdrant/qdrant:v1.20.3` | `62.27 MiB` | `3.813 GiB` | `127.0.0.1:6333-6334` |
   | `sentinel-hatchet` | `hatchet-lite:v0.116.5` | **`34.24 MiB`** | **`768 MiB`** | `127.0.0.1:8888`, `127.0.0.1:7077` |
   | `sentinel-redis` | `redis-stack-server:7.4.0-v8` | `29.43 MiB` | `3.813 GiB` | `127.0.0.1:6379` |
   | `sentinel-openfga` | `openfga/openfga:v1.8.9` | `28.65 MiB` | `3.813 GiB` | `127.0.0.1:8080-8081` |
   | `sentinel-pgbouncer` | `edoburu/pgbouncer:v1.24.1-p1` | `3.97 MiB` | `3.813 GiB` | `127.0.0.1:6432` |
   | **Total Infrastructure** | — | **`387.86 MiB` (10.2% of VM)** | `3.813 GiB` | Loopback only |

3. **3-Step Durable DAG & Zero-PII Encrypted Staging (`worker/app/workflows/`)**:
   - Workflow `sentinel-document-ingestion` chains `parse_document` -> `scrub_pii_and_chunk` -> `persist_and_swap_version` under `ConcurrencyExpression(expression="input.tenant_id", max_runs=WORKER_HATCHET_MAX_RUNS_PER_TENANT, limit_strategy=ConcurrencyLimitStrategy.GROUP_ROUND_ROBIN)`.
   - Permanent domain errors (`DocumentParseError`, `DocumentTombstonedError`, `PiiCryptoError`, `PiiScrubbingError`, `ValidationError`) map to `NonRetryableException` so poison documents fail closed immediately, while transient database/IO errors retry from the last completed step checkpoint.
   - Intermediate payloads (`request`, `parsed`, `scrubbed`) are stored exclusively in `EncryptedStagingStore` (`0700` dirs, atomic `0600` files) encrypted with an HKDF-SHA256 per-tenant `staging` subkey and AES-256-GCM AAD binding `(tenant_id, document_id, raw_bytes_sha256, kind, key_version)`. Hatchet payloads contain only UUIDs, SHA-256 digests, and `StagedArtifactRef` pointers; staged artifacts are deleted immediately after terminal publish and swept on worker startup via `purge_stale`.

## Consequences

- **Security**: Compromising or dumping the `hatchet` database yields zero document text and zero raw PII. Forging `tenant_id` in a workflow payload fails AES-256-GCM AAD authentication (`StagingIntegrityError`) before any database write.
- **Cost & Reliability**: Crash or transient PgBouncer contention during Step 3 retries in milliseconds without repeating multi-second PDF layout extraction or NLP PII analysis.
- **Operations**: Local bootstrap requires minting `HATCHET_CLIENT_TOKEN` once after `docker compose up -d --wait`; multi-host deployments must replace local `.data/staging` with shared encrypted object storage (tracked in Drift triggers).
