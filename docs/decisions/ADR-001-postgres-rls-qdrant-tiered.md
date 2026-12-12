# ADR-001: Shared-Schema PostgreSQL 17 FORCE RLS and Qdrant Tiered Multitenancy

- **Status**: Accepted
- **Date**: 2026-12-12
- **Last verified**: 2026-12-12
- **Decision-makers**: Sentinel RAG Distributed Systems & Security Engineering
- **Drift triggers**:
  - Single enterprise tenant exceeds 5M vector chunks or 25% of total Qdrant HNSW RAM footprint (triggers Qdrant tenant-shard promotion without collection fork).
  - Contractual/regulatory data-residency requirement mandates physical encryption-at-rest key separation (BYOK/CMEK) per customer.
  - PostgreSQL single-cluster write throughput exceeds 15,000 TPS or p99 RLS policy evaluation overhead exceeds 2 ms on composite-indexed queries.

## Y-Statement Summary

In the context of a zero-trust multi-tenant RAG platform serving hundreds of tenants with strict isolation requirements, facing the operational sprawl of per-tenant infrastructure versus the catastrophic blast radius of application-only `WHERE` filters, we decided for **shared-schema PostgreSQL 17 enforcing `ENABLE` + `FORCE ROW LEVEL SECURITY` with composite `(tenant_id, id)` keys paired with a single Qdrant (`>= 1.20.0`) collection per embedding model configured for tiered multitenancy (`m=0`, `payload_m=16`, `is_tenant: true`)**, to achieve **cryptographically/engine-enforced fail-closed tenant isolation with sub-linear infrastructure cost**, accepting **strict schema migration discipline and mandatory pre-ingestion payload index provisioning**.

## Context and Problem Statement

Multi-tenant RAG platforms store two tightly coupled state planes:
1. **Relational metadata, document lineage, and audit logs** in PostgreSQL.
2. **High-dimensional dense and sparse chunk embeddings** in Qdrant.

Application-level `WHERE tenant_id = :tid` filters fail open whenever a developer omits a predicate in a new query, join, background job, or ORM relationship. Conversely, provisioning a dedicated PostgreSQL database and dedicated Qdrant collection per tenant multiplies memory overhead, connection pools, HNSW index metadata, and migration failure modes linearly with tenant count.

## Decision Drivers

- **Fail-closed defense-in-depth**: Missing tenant context must yield zero rows/points rather than cross-tenant leakage.
- **Existence-oracle elimination**: Primary keys, foreign keys, and `UNIQUE` constraints bypass PostgreSQL RLS visibility checks unless partitioned by `tenant_id`.
- **Memory & HNSW efficiency**: Thousands of small Qdrant collections fragment RAM and background optimization threads, while a single global HNSW graph (`m > 0`) causes cross-tenant graph traversal waste and filtered-search recall degradation.
- **CVE & baseline hygiene**: Enforce `qdrant >= 1.20.0` (`pgvector >= 0.8.7` if ever enabled) with pinned container tags.

## Considered Options

### Option 1: Shared PostgreSQL 17 `FORCE RLS` + Qdrant Single-Collection Tiered Multitenancy *(Chosen)*
- **Pros**:
  - PostgreSQL kernel enforces `tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid` across all `SELECT`/`INSERT`/`UPDATE`/`DELETE` statements executed by `app_user` (`NOSUPERUSER NOBYPASSRLS`).
  - Composite `(tenant_id, id)` primary/foreign keys and composite `(tenant_id, ...)` unique constraints eliminate cross-tenant constraint timing/error oracles and keep B-tree index scans localized by `tenant_id`.
  - Qdrant `m=0` disables wasteful global cross-tenant HNSW edges while `payload_m=16` combined with a keyword payload index (`field_name="tenant_id"`, `is_tenant=True`) builds isolated per-tenant subgraph blocks co-located on disk, with seamless online promotion of large tenants to dedicated shards.
- **Cons**:
  - Every new relational table must include `ENABLE` + `FORCE ROW LEVEL SECURITY` and composite keys (mitigated deterministically by `.agents/skills/rls-audit/check_rls.py` in CI).
  - Qdrant `is_tenant: true` keyword index must be created before upserting any vectors.

### Option 2: Database-per-Tenant (PostgreSQL) and Collection-per-Tenant (Qdrant)
- **Pros**: Physical storage and catalog separation per tenant; trivial per-tenant drop/backup.
- **Cons**: Rejected due to linear connection-pool explosion, multi-hour fleet-wide Alembic migrations across hundreds of databases, and severe Qdrant HNSW segment/RAM overhead per collection.

### Option 3: Shared Tables & Global HNSW Collection with Application-Layer Filtering Only
- **Pros**: Minimal DDL ceremony; standard single-column UUID primary keys.
- **Cons**: Rejected because a single missing `WHERE tenant_id = ...` clause or ORM lazy-load exposes cross-tenant records, non-composite `UNIQUE (content_sha256)` leaks document existence across tenants, and global HNSW (`m=16`) suffers filtered-search latency spikes on small tenants.

## Decision Outcome

1. **PostgreSQL 17 Isolation Contract**:
   - Separate `migration_owner` (DDL owner) from runtime `app_user` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`).
   - Every tenant-scoped table defines `tenant_id UUID NOT NULL`, `PRIMARY KEY (tenant_id, id)`, composite `UNIQUE (tenant_id, ...)`, composite `FOREIGN KEY (tenant_id, ref_id)`, leading-`tenant_id` multi-column indexes, `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, and fail-closed `USING` + `WITH CHECK` policies.
   - SHA-256 content deduplication (`UNIQUE (tenant_id, content_sha256)`) is strictly intra-tenant.
2. **Qdrant (`>= 1.20.0`) Tiered Multitenancy Contract**:
   - Provision one collection per embedding model version with global HNSW disabled (`m=0`) and payload-scoped HNSW enabled (`payload_m=16`).
   - Create the `tenant_id` keyword payload index with `is_tenant: true` immediately upon collection creation before any point ingestion.
   - Every vector/hybrid query must supply a mandatory `tenant_id` payload `must` filter derived from verified server-side `TenantContext`.

## Consequences

- **Security**: Eliminates single-bug cross-tenant SQL disclosure and constraint existence side channels; `check_rls.py` blocks unguarded tables prior to merge.
- **Cost**: Reduces baseline RAM and compute footprint by >70% at 100+ tenants compared to per-tenant databases/collections while preserving per-tenant HNSW locality.
- **Operations**: Schema migrations run once against a single relational catalog; backup/restore for an individual tenant uses `tenant_id`-filtered logical export rather than physical snapshot detach.
