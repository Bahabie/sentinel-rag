"""Authenticated zero-trust POST /api/v1/query grounded retrieval endpoint."""

from __future__ import annotations

import asyncio
import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status

from backend.app.api.routes import DOCUMENT_READ_ROLES
from backend.app.api.schemas import (
    CitationBBox,
    CitedChildSpan,
    GroundedCitation,
    QueryRequest,
    QueryResponse,
)
from backend.app.authz.bootstrap import ensure_openfga_store_and_model
from backend.app.authz.openfga import OpenFgaClient
from backend.app.authz.service import OpenFgaAuthorizer
from backend.app.cache.semantic_cache import SemanticCacheService
from backend.app.core.config import Settings, get_settings
from backend.app.db.session import InactiveTenantError
from backend.app.retrieval.expansion import ExpandedCitation
from backend.app.retrieval.qdrant_store import QdrantHybridStore
from backend.app.retrieval.query_service import GroundedQueryService, QuerySaturatedError
from backend.app.retrieval.reranker import FastEmbedCrossEncoderReranker
from backend.app.security.context import TenantContext, get_tenant_context

logger = logging.getLogger(__name__)

query_router = APIRouter()

QUERY_EXECUTE_ROLES: frozenset[str] = DOCUMENT_READ_ROLES


def require_query_role() -> TenantContext:
    """Enforce caller holds a verified read/query RBAC role before any external or DB I/O."""
    ctx = get_tenant_context()
    if not QUERY_EXECUTE_ROLES.intersection(ctx.roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Caller lacks required role to execute retrieval queries.",
        )
    return ctx


async def _close_all(*resources: object) -> None:
    """Close each resource in an independent guard so one failure never leaks another pool."""
    for resource in resources:
        aclose = getattr(resource, "aclose", None)
        if aclose is None:
            continue
        try:
            await aclose()
        except Exception as exc:
            logger.warning("Resource close failed (%s).", type(exc).__name__)


class QueryServiceRuntime:
    """Lazily initialized, cleanly disposable container for GroundedQueryService resources."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        override_service: GroundedQueryService | None = None,
    ) -> None:
        self._settings = settings
        self._service = override_service
        self._owns_resources = override_service is None
        self._lock = asyncio.Lock()
        self._qdrant_store: QdrantHybridStore | None = None
        self._fga_client: OpenFgaClient | None = None
        self._semantic_cache: SemanticCacheService | None = None

    async def get_or_init_service(self) -> GroundedQueryService:
        """Lazily initialize live clients on first query to keep create_app side-effect-free."""
        if self._service is not None:
            return self._service

        async with self._lock:
            if self._service is not None:
                return self._service

            active = self._settings or get_settings()
            qdrant_store: QdrantHybridStore | None = None
            fga_client: OpenFgaClient | None = None
            semantic_cache: SemanticCacheService | None = None
            try:
                fga_settings = active.to_openfga_settings()
                qdrant_store = QdrantHybridStore.from_settings(active.to_qdrant_settings())
                fga_client = OpenFgaClient.from_settings(fga_settings)
                binding = await ensure_openfga_store_and_model(fga_client, settings=fga_settings)
                authorizer = OpenFgaAuthorizer(client=fga_client, binding=binding)
                reranker = FastEmbedCrossEncoderReranker.from_settings(active)
                if active.redis_url is not None:
                    semantic_cache = SemanticCacheService.from_settings(
                        active.to_redis_settings(),
                        dense_dim=qdrant_store.embedder.dense_dim,
                    )
                service = GroundedQueryService(
                    vector_store=qdrant_store,
                    authorizer=authorizer,
                    reranker=reranker,
                    semantic_cache=semantic_cache,
                    rerank_min_score=active.reranker_min_score,
                    cache_prompt_version=active.cache_prompt_version,
                    max_acl_docs=active.redis_cache_max_acl_docs,
                    max_concurrency=active.query_max_concurrency,
                    tenant_max_concurrency=active.query_tenant_max_concurrency,
                    acquire_timeout_seconds=active.query_acquire_timeout_seconds,
                )
            except BaseException:
                await _close_all(semantic_cache, qdrant_store, fga_client)
                raise

            self._qdrant_store = qdrant_store
            self._fga_client = fga_client
            self._semantic_cache = semantic_cache
            self._service = service
            return service

    async def aclose(self) -> None:
        """Close all owned network clients during FastAPI lifespan teardown."""
        if not self._owns_resources:
            return
        service, cache, store, fga = (
            self._service,
            self._semantic_cache,
            self._qdrant_store,
            self._fga_client,
        )
        self._service = None
        self._semantic_cache = None
        self._qdrant_store = None
        self._fga_client = None
        await _close_all(service, cache, store, fga)


async def get_query_service(request: Request) -> GroundedQueryService:
    """FastAPI dependency resolving the application's GroundedQueryService."""
    runtime = getattr(request.app.state, "query_runtime", None)
    if not isinstance(runtime, QueryServiceRuntime):
        msg = "QueryServiceRuntime is not attached to application state."
        raise RuntimeError(msg)
    try:
        return await runtime.get_or_init_service()
    except InactiveTenantError:
        raise
    except Exception as exc:
        logger.error("Query service initialization failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Grounded retrieval service is temporarily unavailable.",
        ) from None


def _to_citation_model(item: ExpandedCitation) -> GroundedCitation:
    return GroundedCitation(
        document_id=item.document_id,
        document_title=item.document_title,
        version_num=item.version_num,
        child_chunk_id=item.child_chunk_id,
        parent_chunk_id=item.parent_chunk_id,
        section_path=list(item.section_path),
        page_no=item.page_no,
        bboxes=[CitationBBox(page_no=b.page_no, bbox=b.bbox) for b in item.bboxes],
        child_text=item.child_text,
        parent_text=item.parent_text,
        rerank_score=item.rerank_score,
        supporting_spans=[
            CitedChildSpan(
                child_chunk_id=span.child_chunk_id,
                page_no=span.page_no,
                bboxes=[CitationBBox(page_no=sb.page_no, bbox=sb.bbox) for sb in span.bboxes],
                child_text=span.child_text,
                rerank_score=span.rerank_score,
            )
            for span in item.supporting_spans
        ],
    )


@query_router.post(
    "/api/v1/query",
    response_model=QueryResponse,
)
async def execute_grounded_query(
    payload: QueryRequest,
    request: Request,
    actor: Annotated[TenantContext, Depends(require_query_role)],
    service: Annotated[GroundedQueryService, Depends(get_query_service)],
) -> QueryResponse:
    """Execute tenant-isolated, OpenFGA-authorized, reranked Parent-Child grounded retrieval."""
    raw_host = request.client.host if request.client is not None else None
    client_ip = raw_host[:64] if isinstance(raw_host, str) and raw_host else None

    try:
        outcome = await service.execute_query(
            actor=actor,
            query=payload.query,
            top_k=payload.top_k,
            rerank_top_n=payload.rerank_top_n,
            use_cache=payload.use_cache,
            ip_address=client_ip,
        )
    except InactiveTenantError:
        raise
    except QuerySaturatedError as exc:
        logger.warning("Grounded query rejected: concurrency gate saturated.")
        raise HTTPException(
            status_code=(
                status.HTTP_429_TOO_MANY_REQUESTS
                if exc.tenant_scoped
                else status.HTTP_503_SERVICE_UNAVAILABLE
            ),
            detail="Grounded retrieval service is busy; retry shortly.",
            headers={"Retry-After": "1"},
        ) from None
    except Exception as exc:
        logger.error("Grounded query execution failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Grounded retrieval service is temporarily unavailable.",
        ) from None

    return QueryResponse(
        citations=[_to_citation_model(item) for item in outcome.citations],
        cache_hit=outcome.cache_hit,
        acl_scope_hash_prefix=outcome.acl_scope_hash_prefix,
        confidence_refused=outcome.confidence_refused,
        reranker_model=outcome.reranker_model,
    )
