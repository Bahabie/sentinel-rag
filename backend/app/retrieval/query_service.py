"""End-to-end grounded retrieval orchestrator enforcing ADR-002 & ADR-007 security ordering."""

from __future__ import annotations

import asyncio
import contextlib
import functools
import math
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.authz.service import OpenFgaAuthorizer
from backend.app.cache.acl_scope import DEFAULT_MAX_CACHEABLE_ACL_DOCS, AclScopeResolver
from backend.app.cache.semantic_cache import (
    SemanticCachePartitionKey,
    SemanticCacheService,
    build_cache_partition_key,
)
from backend.app.observability.metrics import (
    GateName,
    observe_rag_stage,
    record_cache_outcome,
    record_gate_saturation,
    track_gate_in_flight,
)
from backend.app.observability.tracing import get_tracer
from backend.app.retrieval.expansion import ExpandedCitation, ParentContextExpander
from backend.app.retrieval.qdrant_store import QdrantHybridStore
from backend.app.retrieval.reranker import (
    DEFAULT_RERANK_MIN_SCORE,
    CrossEncoderReranker,
)
from backend.app.retrieval.service import (
    MAX_CANDIDATE_LIMIT,
    HybridRetrievalService,
    _validate_query_text,
)
from backend.app.security.context import TenantContext

MAX_QUERY_TOP_K = 50
MAX_QUERY_RERANK_TOP_N = 20
DEFAULT_CACHE_PROMPT_VERSION = "phase3b-grounded-retrieval-v1"
DEFAULT_MAX_CONCURRENCY = 8
DEFAULT_TENANT_MAX_CONCURRENCY = 2
DEFAULT_ACQUIRE_TIMEOUT_SECONDS = 2.0


class QuerySaturatedError(RuntimeError):
    """Raised when a bounded CPU concurrency gate cannot be acquired before its timeout."""

    def __init__(self, *, tenant_scoped: bool) -> None:
        super().__init__("Query concurrency gate saturated.")
        self.tenant_scoped = tenant_scoped


class _TenantGates:
    """Reference-counted per-tenant semaphores so idle tenants never accumulate state."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._entries: dict[UUID, tuple[asyncio.Semaphore, int]] = {}

    def checkout(self, tenant_id: UUID) -> asyncio.Semaphore:
        sem, users = self._entries.get(tenant_id) or (asyncio.Semaphore(self._limit), 0)
        self._entries[tenant_id] = (sem, users + 1)
        return sem

    def release(self, tenant_id: UUID) -> None:
        sem, users = self._entries[tenant_id]
        if users <= 1:
            del self._entries[tenant_id]
        else:
            self._entries[tenant_id] = (sem, users - 1)


@dataclass(frozen=True, slots=True)
class GroundedQueryOutcome:
    """Outcome of ACL-scoped semantic cache lookup or live hybrid retrieval + rerank + expansion."""

    citations: tuple[ExpandedCitation, ...]
    cache_hit: bool
    acl_scope_hash_prefix: str | None
    confidence_refused: bool
    reranker_model: str


class GroundedQueryService:
    """Coordinates ACL semantic cache, hybrid RRF, BatchCheck, ONNX rerank, and parent expansion."""

    def __init__(
        self,
        *,
        vector_store: QdrantHybridStore,
        authorizer: OpenFgaAuthorizer,
        reranker: CrossEncoderReranker,
        semantic_cache: SemanticCacheService | None = None,
        acl_scope_resolver: AclScopeResolver | None = None,
        retrieval_service: HybridRetrievalService | None = None,
        expander: ParentContextExpander | None = None,
        rerank_min_score: float = DEFAULT_RERANK_MIN_SCORE,
        cache_prompt_version: str = DEFAULT_CACHE_PROMPT_VERSION,
        max_acl_docs: int = DEFAULT_MAX_CACHEABLE_ACL_DOCS,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
        tenant_max_concurrency: int = DEFAULT_TENANT_MAX_CONCURRENCY,
        acquire_timeout_seconds: float = DEFAULT_ACQUIRE_TIMEOUT_SECONDS,
    ) -> None:
        if (
            isinstance(max_concurrency, bool)
            or isinstance(tenant_max_concurrency, bool)
            or max_concurrency < 1
            or tenant_max_concurrency < 1
        ):
            raise ValueError("Concurrency limits must be integers >= 1.")
        if not math.isfinite(acquire_timeout_seconds) or acquire_timeout_seconds <= 0.0:
            raise ValueError("acquire_timeout_seconds must be a finite float > 0.")
        if (
            isinstance(rerank_min_score, bool)
            or not math.isfinite(rerank_min_score)
            or not (0.0 <= rerank_min_score <= 1.0)
        ):
            raise ValueError("rerank_min_score must be a finite float in [0.0, 1.0].")
        cleaned_prompt_ver = cache_prompt_version.strip()
        if not cleaned_prompt_ver:
            raise ValueError("cache_prompt_version must be non-empty.")

        self._vector_store = vector_store
        self._authorizer = authorizer
        self._reranker = reranker
        self._semantic_cache = semantic_cache
        self._rerank_min_score = float(rerank_min_score)
        self._cache_prompt_version = cleaned_prompt_ver
        self._acl_scope_resolver = acl_scope_resolver or AclScopeResolver(
            authorizer=authorizer,
            max_acl_docs=max_acl_docs,
            session_factory=session_factory,
        )
        self._retrieval_service = retrieval_service or HybridRetrievalService(
            vector_store=vector_store,
            authorizer=authorizer,
            session_factory=session_factory,
        )
        self._expander = expander or ParentContextExpander(session_factory=session_factory)

        # Dedicated bounded executors keep ONNX CPU work off asyncio's default executor.
        self._embed_executor = ThreadPoolExecutor(
            max_workers=max_concurrency, thread_name_prefix="sentinel-embed"
        )
        self._rerank_executor = ThreadPoolExecutor(
            max_workers=max_concurrency, thread_name_prefix="sentinel-rerank"
        )
        self._global_gate = asyncio.Semaphore(max_concurrency)
        self._tenant_gates = _TenantGates(tenant_max_concurrency)
        self._acquire_timeout = float(acquire_timeout_seconds)

    async def aclose(self) -> None:
        """Shut down dedicated ONNX executors (each isolated so one failure cannot skip another)."""
        for executor in (self._embed_executor, self._rerank_executor):
            with contextlib.suppress(Exception):
                await asyncio.to_thread(executor.shutdown, wait=True, cancel_futures=True)

    async def _run_gated(
        self,
        *,
        tenant_id: UUID,
        gate_name: GateName,
        executor: ThreadPoolExecutor,
        func: Callable[..., Any],
        **kwargs: Any,
    ) -> Any:
        """Run CPU-bound func on a dedicated executor under per-tenant then global gates."""
        tenant_sem = self._tenant_gates.checkout(tenant_id)
        try:
            try:
                await asyncio.wait_for(tenant_sem.acquire(), timeout=self._acquire_timeout)
            except TimeoutError:
                record_gate_saturation(gate=gate_name, tenant_scoped=True)
                raise QuerySaturatedError(tenant_scoped=True) from None
            try:
                try:
                    await asyncio.wait_for(
                        self._global_gate.acquire(), timeout=self._acquire_timeout
                    )
                except TimeoutError:
                    record_gate_saturation(gate=gate_name, tenant_scoped=False)
                    raise QuerySaturatedError(tenant_scoped=False) from None
                try:
                    loop = asyncio.get_running_loop()
                    with track_gate_in_flight(gate_name):
                        return await loop.run_in_executor(
                            executor, functools.partial(func, **kwargs)
                        )
                finally:
                    self._global_gate.release()
            finally:
                tenant_sem.release()
        finally:
            self._tenant_gates.release(tenant_id)

    @property
    def reranker(self) -> CrossEncoderReranker:
        """Configured post-authz cross-encoder reranker."""
        return self._reranker

    @property
    def authorizer(self) -> OpenFgaAuthorizer:
        """Configured OpenFGA document authorizer."""
        return self._authorizer

    async def execute_query(
        self,
        *,
        actor: TenantContext,
        query: str,
        top_k: int = 20,
        rerank_top_n: int = 5,
        use_cache: bool = True,
        ip_address: str | None = None,
    ) -> GroundedQueryOutcome:
        """Execute zero-trust grounded retrieval with uniform refusal semantics on empty results."""
        if not isinstance(actor, TenantContext):
            raise TypeError("actor must be a verified TenantContext instance.")
        cleaned_query = _validate_query_text(query)
        if (
            isinstance(top_k, bool)
            or not isinstance(top_k, int)
            or not (1 <= top_k <= MAX_QUERY_TOP_K)
        ):
            msg = f"top_k must be an integer between 1 and {MAX_QUERY_TOP_K}."
            raise ValueError(msg)
        if (
            isinstance(rerank_top_n, bool)
            or not isinstance(rerank_top_n, int)
            or not (1 <= rerank_top_n <= min(MAX_QUERY_RERANK_TOP_N, top_k))
        ):
            msg = (
                f"rerank_top_n must be an integer between 1 and "
                f"{min(MAX_QUERY_RERANK_TOP_N, top_k)}."
            )
            raise ValueError(msg)

        tracer = get_tracer("sentinel-rag.query")
        with tracer.start_as_current_span("rag.query") as root_span:
            root_span.set_attribute("sentinel.tenant_id", str(actor.tenant_id))

            # Step 1: Embed query once out-of-transaction (shared by Redis cache & Qdrant RRF)
            embedder = self._vector_store.embedder
            t_embed = time.perf_counter()
            with tracer.start_as_current_span("rag.embed"):
                query_vector = await self._run_gated(
                    tenant_id=actor.tenant_id,
                    gate_name="query_embed",
                    executor=self._embed_executor,
                    func=embedder.embed_query,
                    text=cleaned_query,
                )
            observe_rag_stage(stage="embed", duration_seconds=time.perf_counter() - t_embed)

            # Step 2: Resolve live @acl_scope_hash & probe Redis semantic cache when enabled
            scope = None
            partition: SemanticCachePartitionKey | None = None
            scope_prefix: str | None = None

            if use_cache and self._semantic_cache is not None:
                t_scope = time.perf_counter()
                with tracer.start_as_current_span("rag.acl_scope"):
                    scope = await self._acl_scope_resolver.resolve_scope(actor=actor)
                observe_rag_stage(stage="acl_scope", duration_seconds=time.perf_counter() - t_scope)
                scope_prefix = scope.acl_scope_hash_prefix
                if scope.cache_eligible and scope.acl_scope_hash is not None:
                    partition = build_cache_partition_key(
                        tenant_id=actor.tenant_id,
                        acl_scope_hash=scope.acl_scope_hash,
                        embedder_model_id=embedder.model_id,
                        reranker_model_id=self._reranker.model_id,
                        dense_dim=embedder.dense_dim,
                        cache_prompt_version=self._cache_prompt_version,
                        top_k=top_k,
                        rerank_top_n=rerank_top_n,
                        rerank_min_score=self._rerank_min_score,
                    )
                    t_cache = time.perf_counter()
                    with tracer.start_as_current_span("rag.cache_lookup"):
                        hit = await self._semantic_cache.lookup(
                            scope=scope,
                            partition=partition,
                            query_dense_vector=query_vector.dense,
                        )
                    observe_rag_stage(
                        stage="cache_lookup", duration_seconds=time.perf_counter() - t_cache
                    )
                    if hit is not None and hit.citations:
                        record_cache_outcome("hit")
                        root_span.set_attribute("sentinel.cache_hit", True)
                        root_span.set_attribute("sentinel.citation_count", len(hit.citations))
                        root_span.set_attribute("sentinel.confidence_refused", False)
                        return GroundedQueryOutcome(
                            citations=hit.citations,
                            cache_hit=True,
                            acl_scope_hash_prefix=scope_prefix,
                            confidence_refused=False,
                            reranker_model=self._reranker.model_id,
                        )
                    record_cache_outcome("miss")
                else:
                    record_cache_outcome("bypass")
            else:
                record_cache_outcome("bypass")

            # Step 3: Qdrant Hybrid RRF -> OpenFGA BatchCheck -> Postgres FORCE RLS child hydration
            candidate_limit = min(MAX_CANDIDATE_LIMIT, max(top_k * 2, 50))
            retrieved = await self._retrieval_service.retrieve_authorized_children(
                actor=actor,
                query_text=cleaned_query,
                top_k=top_k,
                candidate_limit=candidate_limit,
                ip_address=ip_address,
                query_vector=query_vector,
            )
            if not retrieved.chunks:
                # Uniform confidence_refused=True eliminates unauthorized-doc existence oracles
                root_span.set_attribute("sentinel.cache_hit", False)
                root_span.set_attribute("sentinel.citation_count", 0)
                root_span.set_attribute("sentinel.confidence_refused", True)
                return GroundedQueryOutcome(
                    citations=(),
                    cache_hit=False,
                    acl_scope_hash_prefix=scope_prefix,
                    confidence_refused=True,
                    reranker_model=self._reranker.model_id,
                )

            # Step 4: Post-BatchCheck, post-FORCE-RLS ONNX Cross-Encoder Reranker
            t_rerank = time.perf_counter()
            with tracer.start_as_current_span("rag.rerank"):
                reranked = await self._run_gated(
                    tenant_id=actor.tenant_id,
                    gate_name="query_rerank",
                    executor=self._rerank_executor,
                    func=self._reranker.rerank,
                    query=cleaned_query,
                    chunks=retrieved.chunks,
                    top_n=rerank_top_n,
                    min_score=self._rerank_min_score,
                )
            observe_rag_stage(stage="rerank", duration_seconds=time.perf_counter() - t_rerank)
            if not reranked:
                root_span.set_attribute("sentinel.cache_hit", False)
                root_span.set_attribute("sentinel.citation_count", 0)
                root_span.set_attribute("sentinel.confidence_refused", True)
                return GroundedQueryOutcome(
                    citations=(),
                    cache_hit=False,
                    acl_scope_hash_prefix=scope_prefix,
                    confidence_refused=True,
                    reranker_model=self._reranker.model_id,
                )

            # Step 5: Parent-Child FORCE RLS expansion, shared-parent dedup & [0, 1] BBox checks
            t_expand = time.perf_counter()
            with tracer.start_as_current_span("rag.parent_expand"):
                expanded = await self._expander.expand_reranked_children(
                    actor=actor,
                    reranked_children=reranked,
                )
            observe_rag_stage(
                stage="parent_expand", duration_seconds=time.perf_counter() - t_expand
            )
            if not expanded.citations:
                root_span.set_attribute("sentinel.cache_hit", False)
                root_span.set_attribute("sentinel.citation_count", 0)
                root_span.set_attribute("sentinel.confidence_refused", True)
                return GroundedQueryOutcome(
                    citations=(),
                    cache_hit=False,
                    acl_scope_hash_prefix=scope_prefix,
                    confidence_refused=True,
                    reranker_model=self._reranker.model_id,
                )

            # Step 6: Store in Redis cache only when non-empty, eligible, and live versions match.
            # Skip when mid-flight state drifted (stale drops or authz denials inside live scope).
            drifted = (
                retrieved.stale_hydrated_dropped_count > 0
                or expanded.stale_or_invalid_dropped_count > 0
                or (
                    scope is not None
                    and bool(
                        set(retrieved.denied_document_ids).intersection(scope.effective_version_map)
                    )
                )
            )
            if (
                not drifted
                and use_cache
                and self._semantic_cache is not None
                and scope is not None
                and scope.cache_eligible
                and partition is not None
            ):
                await self._semantic_cache.store(
                    scope=scope,
                    partition=partition,
                    query_dense_vector=query_vector.dense,
                    citations=expanded.citations,
                )

            root_span.set_attribute("sentinel.cache_hit", False)
            root_span.set_attribute("sentinel.citation_count", len(expanded.citations))
            root_span.set_attribute("sentinel.confidence_refused", False)
            return GroundedQueryOutcome(
                citations=expanded.citations,
                cache_hit=False,
                acl_scope_hash_prefix=scope_prefix,
                confidence_refused=False,
                reranker_model=self._reranker.model_id,
            )
