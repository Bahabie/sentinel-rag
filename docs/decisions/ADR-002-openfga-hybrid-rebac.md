# ADR-002: Two-Layer Hybrid Authorization with OpenFGA ReBAC Before Reranking

- **Status**: Accepted
- **Date**: 2026-12-12
- **Last verified**: 2026-12-12
- **Decision-makers**: Sentinel RAG Distributed Systems & Security Engineering
- **Drift triggers**:
  - OpenFGA `BatchCheck` p95 latency exceeds 15 ms at 50+ candidate `parent_doc_id` items per query.
  - Intra-tenant document ACL selectivity drops below 5% for restricted users (causing post-retrieval `BatchCheck` to filter out nearly all top-$K$ vector candidates and requiring group-scoped Qdrant pre-filter hints).
  - Authorization model depth exceeds 10 nested group/folder hops per check.

## Y-Statement Summary

In the context of intra-tenant document, folder, and group access control inside a multi-tenant RAG pipeline, facing immediate permission revocation requirements and indirect leakage risks through cross-encoder rerankers and semantic caches, we decided for **a two-layer hybrid model combining storage-level `tenant_id` hard isolation with post-retrieval, pre-reranker/pre-LLM OpenFGA `BatchCheck` on deduplicated `parent_doc_id`s and `@acl_scope_hash`-scoped caching**, to achieve **instant ReBAC revocation without re-indexing vectors and zero unauthorized chunk exposure to downstream models**, accepting **one low-latency gRPC/HTTP `BatchCheck` round-trip per uncached retrieval request**.

## Context and Problem Statement

Tenant isolation alone is insufficient for enterprise RAG: within a single tenant (`PROJECT-FALCON`), an HR or M&A folder cannot be visible to every authenticated employee of that tenant. Furthermore, authorization bugs in RAG pipelines frequently occur in three subtle places:
1. **Stale vector ACL payloads**: Denormalizing user/group lists onto thousands of chunk payloads in Qdrant creates dangerous revocation lag when a user leaves a team or a parent folder's sharing changes.
2. **Pre-authorization reranking/context assembly**: Passing unauthorized chunks to an external reranker API or into an LLM prompt (hoping the model "ignores" them) leaks sensitive content and enables indirect prompt injection.
3. **Unscoped semantic cache hits**: Serving a cached answer computed for an executive to an analyst in the same tenant leaks restricted knowledge even if retrieval is bypassed.

## Decision Drivers

- **Zero revocation lag**: Group membership or folder inheritance changes must take effect immediately without background vector re-upsert storms.
- **Strict authorization ordering**: No unauthorized chunk may reach a cross-encoder reranker, LLM prompt, or response stream.
- **Fail-closed semantics**: Missing tuples, unreachable OpenFGA, or malformed `parent_doc_id` metadata must deny access to the affected chunks.
- **Cache safety**: Semantic cache entries must be partitioned by caller authorization scope in addition to `tenant_id`.

## Considered Options

### Option 1: Storage Tenant Pre-Filter + Post-Retrieval OpenFGA `BatchCheck` Before Rerank/LLM *(Chosen)*
- **Pros**:
  - Storage layer (PostgreSQL RLS + Qdrant `tenant_id` `must` filter) guarantees hard multi-tenant isolation first.
  - Retrieved chunks are deduplicated to unique `parent_doc_id`s (typically 10–30 distinct documents from top-50 chunks) and checked in a single parallelized OpenFGA `BatchCheck` call against an isolated `openfga` PostgreSQL datastore.
  - Unauthorized chunks are stripped **before** invoking the cross-encoder reranker or constructing the LLM context; if zero chunks survive, the pipeline returns a deterministic refusal without calling the LLM.
  - Permission changes (folder inheritance, team removal) apply immediately on the next query with zero Qdrant writes.
- **Cons**:
  - Adds ~3–8 ms for `BatchCheck` on cache misses.
  - Highly restricted users inside a huge tenant could experience top-$K$ candidate starvation if over-fetching is too narrow (mitigated by candidate over-fetch prior to `BatchCheck` and tracked via drift trigger).

### Option 2: Flatten & Sync Allowed User/Group IDs Directly into Qdrant Chunk Payloads
- **Pros**: Single-step vector query with payload pre-filtering; no OpenFGA call at query time.
- **Cons**: Rejected because changing permissions on a top-level folder containing 10,000 documents (500,000 chunks) triggers massive asynchronous Qdrant payload updates during which revoked users retain read access (TOCTOU revocation vulnerability).

### Option 3: Custom Recursive SQL CTE RBAC Tables Inside the Application Database
- **Pros**: No standalone OpenFGA service container.
- **Cons**: Rejected because ad-hoc SQL graph traversal for nested groups, inherited folders, and document overrides becomes error-prone, lacks Zanzibar tuple consistency/model testing tooling, and couples high-QPS authorization checks to the primary transactional RLS pool.

## Decision Outcome

1. **Isolated OpenFGA Infrastructure**: Run a pinned `openfga/openfga` service backed by its own dedicated `openfga` database and `openfga_user` role (`NOSUPERUSER NOBYPASSRLS`), isolated from the `sentinel` application schema.
2. **Mandatory Pipeline Order**:
   - Step 1: Extract `tenant_id` and `user_id` strictly from verified JWT `TenantContext`.
   - Step 2: Check RedisVL semantic cache scoped jointly by `@tenant_id`, `@acl_scope_hash`, `@model_version`, and `@prompt_version`.
   - Step 3: Execute Qdrant hybrid retrieval pre-filtered by `tenant_id`.
   - Step 4: Deduplicate candidate `parent_doc_id` values and execute OpenFGA `BatchCheck(user=f"user:{user_id}", relation="viewer", object=f"document:{tenant_id}:{parent_doc_id}")`. Drop any chunk whose `parent_doc_id` is missing, malformed, or denied; fail closed on OpenFGA timeout/error.
   - Step 5: Pass **only** authorized chunks to the reranker and Spotlighting prompt builder.

## Consequences

- **Security**: Eliminates ACL revocation windows, prevents unauthorized data transmission to third-party reranker/LLM APIs, and blocks intra-tenant semantic cache poisoning/bleed via `@acl_scope_hash`.
- **Cost**: Avoids costly vector payload churn on ACL updates AND reduces reranker/LLM token spend by dropping unauthorized chunks before scoring and generation.
- **Operations**: Requires operating and health-checking `openfga` (`grpc_health_probe` on `:8081`) alongside PostgreSQL 17.
