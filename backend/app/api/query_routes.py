"""Authenticated zero-trust POST /api/v1/query and POST /api/v1/answer endpoints."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse

from backend.app.api.schemas import (
    AnswerRequest,
    AnswerResponse,
    CitationBBox,
    CitationMapEntry,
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
from backend.app.documents.artifact_store import EncryptedDocumentArtifactStore
from backend.app.documents.deletion import DocumentDeletionService
from backend.app.documents.ingestion_trigger import (
    HatchetIngestionTrigger,
    IngestionTrigger,
)
from backend.app.documents.pdf_renderer import BoundedPdfPageRenderer
from backend.app.documents.staging import EncryptedStagingStore
from backend.app.generation.condenser import QueryCondenser, build_query_condenser_from_settings
from backend.app.generation.service import (
    AnswerService,
    AnswerStreamDelta,
    AnswerStreamDone,
    AnswerStreamMeta,
)
from backend.app.generation.synthesizer import (
    AnswerSynthesizer,
    SynthesisError,
    build_synthesizer_from_settings,
)
from backend.app.memory.conversation_store import ConversationStore
from backend.app.memory.session_memory import SessionMemoryStore, SessionOwnershipError
from backend.app.retrieval.expansion import ExpandedCitation
from backend.app.retrieval.qdrant_store import EphemeralQdrantVectorIndexer, QdrantHybridStore
from backend.app.retrieval.query_service import GroundedQueryService, QuerySaturatedError
from backend.app.retrieval.reranker import FastEmbedCrossEncoderReranker
from backend.app.security.context import TenantContext, get_tenant_context

logger = logging.getLogger(__name__)

query_router = APIRouter()

DOCUMENT_READ_ROLES: frozenset[str] = frozenset(
    {"reader", "analyst", "editor", "reviewer", "admin"}
)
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
    """Lazily initialized, cleanly disposable container for retrieval, answer, and PDF resources."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        override_service: GroundedQueryService | None = None,
        override_answer_service: AnswerService | None = None,
        override_authorizer: OpenFgaAuthorizer | None = None,
        override_artifact_store: EncryptedDocumentArtifactStore | None = None,
        override_pdf_renderer: BoundedPdfPageRenderer | None = None,
        override_staging_store: EncryptedStagingStore | None = None,
        override_ingestion_trigger: IngestionTrigger | None = None,
        override_deletion_service: DocumentDeletionService | None = None,
        override_conversation_store: ConversationStore | None = None,
    ) -> None:
        self._settings = settings
        self._service = override_service
        self._owns_query_service = override_service is None
        self._answer_service = override_answer_service
        self._owns_answer_service = override_answer_service is None
        self._authorizer = override_authorizer
        self._owns_authorizer_client = override_authorizer is None
        self._artifact_store = override_artifact_store
        self._pdf_renderer = override_pdf_renderer
        self._owns_pdf_renderer = override_pdf_renderer is None
        self._staging_store = override_staging_store
        self._ingestion_trigger = override_ingestion_trigger
        self._deletion_service = override_deletion_service
        self._conversation_store = override_conversation_store

        self._lock = asyncio.Lock()
        self._qdrant_store: QdrantHybridStore | None = None
        self._fga_client: OpenFgaClient | None = None
        self._semantic_cache: SemanticCacheService | None = None
        self._session_memory: SessionMemoryStore | None = None
        self._synthesizer: AnswerSynthesizer | None = None
        self._query_condenser: QueryCondenser | None = None

    @property
    def settings(self) -> Settings:
        """Active explicit settings or cached global settings."""
        return self._settings or get_settings()

    async def get_or_init_authorizer(self) -> OpenFgaAuthorizer:
        """Lazily initialize or return the shared OpenFgaAuthorizer."""
        if self._authorizer is not None:
            return self._authorizer
        if self._service is not None:
            svc_authz = getattr(self._service, "_authorizer", None)
            if isinstance(svc_authz, OpenFgaAuthorizer):
                self._authorizer = svc_authz
                self._owns_authorizer_client = False
                return svc_authz

        async with self._lock:
            if self._authorizer is not None:
                return self._authorizer
            active = self.settings
            fga_client: OpenFgaClient | None = None
            try:
                fga_settings = active.to_openfga_settings()
                fga_client = OpenFgaClient.from_settings(fga_settings)
                binding = await ensure_openfga_store_and_model(fga_client, settings=fga_settings)
                authorizer = OpenFgaAuthorizer(client=fga_client, binding=binding)
            except BaseException:
                await _close_all(fga_client)
                raise
            self._fga_client = fga_client
            self._authorizer = authorizer
            return authorizer

    async def get_or_init_service(self) -> GroundedQueryService:
        """Lazily initialize live clients on first query to keep create_app side-effect-free."""
        if self._service is not None:
            return self._service

        async with self._lock:
            if self._service is not None:
                return self._service

            active = self.settings
            qdrant_store: QdrantHybridStore | None = None
            fga_client: OpenFgaClient | None = None
            semantic_cache: SemanticCacheService | None = None
            created_new_fga = False
            try:
                qdrant_store = QdrantHybridStore.from_settings(active.to_qdrant_settings())
                if self._authorizer is not None:
                    authorizer = self._authorizer
                else:
                    created_new_fga = True
                    fga_settings = active.to_openfga_settings()
                    fga_client = OpenFgaClient.from_settings(fga_settings)
                    binding = await ensure_openfga_store_and_model(
                        fga_client,
                        settings=fga_settings,
                    )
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
                if created_new_fga:
                    await _close_all(semantic_cache, qdrant_store, fga_client)
                else:
                    await _close_all(semantic_cache, qdrant_store)
                raise

            self._qdrant_store = qdrant_store
            if created_new_fga:
                self._fga_client = fga_client
                self._authorizer = authorizer
            self._semantic_cache = semantic_cache
            self._service = service
            return service

    async def get_or_init_conversation_store(self) -> ConversationStore:
        """Lazily initialize or return the shared RLS-enforced ConversationStore."""
        if self._conversation_store is not None:
            return self._conversation_store
        if self._answer_service is not None:
            existing = self._answer_service.conversation_store
            if isinstance(existing, ConversationStore):
                self._conversation_store = existing
                return existing
        authorizer = await self.get_or_init_authorizer()
        async with self._lock:
            if self._conversation_store is None:
                self._conversation_store = ConversationStore(authorizer=authorizer)
            return self._conversation_store

    async def get_or_init_answer_service(self) -> AnswerService:
        """Lazily initialize AnswerService wrapping Retrieval, Spotlighting, Condenser & Memory."""
        if self._answer_service is not None:
            return self._answer_service

        query_service = await self.get_or_init_service()
        async with self._lock:
            if self._answer_service is not None:
                return self._answer_service

            active = self.settings
            synthesizer: AnswerSynthesizer | None = None
            query_condenser: QueryCondenser | None = None
            session_memory: SessionMemoryStore | None = None
            try:
                synthesizer = build_synthesizer_from_settings(active)
                query_condenser = build_query_condenser_from_settings(active)
                svc_authz = self._authorizer or getattr(query_service, "_authorizer", None)
                resolved_authz = svc_authz if isinstance(svc_authz, OpenFgaAuthorizer) else None
                if active.redis_url is not None:
                    session_memory = SessionMemoryStore.from_settings(
                        active.to_redis_settings(),
                        authorizer=resolved_authz,
                    )
                if self._conversation_store is None:
                    self._conversation_store = ConversationStore(authorizer=resolved_authz)
                answer_service = AnswerService(
                    query_service=query_service,
                    synthesizer=synthesizer,
                    session_memory=session_memory,
                    conversation_store=self._conversation_store,
                    query_condenser=query_condenser,
                )
            except BaseException:
                await _close_all(synthesizer, query_condenser, session_memory)
                raise

            self._synthesizer = synthesizer
            self._query_condenser = query_condenser
            self._session_memory = session_memory
            self._answer_service = answer_service
            return answer_service

    def get_or_init_artifact_store(self) -> EncryptedDocumentArtifactStore:
        """Lazily initialize EncryptedDocumentArtifactStore from explicit Settings."""
        if self._artifact_store is None:
            self._artifact_store = EncryptedDocumentArtifactStore.from_settings(self.settings)
        return self._artifact_store

    def get_or_init_pdf_renderer(self) -> BoundedPdfPageRenderer:
        """Lazily initialize BoundedPdfPageRenderer from explicit Settings."""
        if self._pdf_renderer is None:
            active = self.settings
            self._pdf_renderer = BoundedPdfPageRenderer(
                max_concurrency=active.pdf_render_max_concurrency,
                tenant_max_concurrency=active.pdf_render_tenant_max_concurrency,
                acquire_timeout_seconds=active.query_acquire_timeout_seconds,
                render_timeout_seconds=active.pdf_render_timeout_seconds,
            )
        return self._pdf_renderer

    def get_or_init_staging_store(self) -> EncryptedStagingStore:
        """Lazily initialize EncryptedStagingStore from explicit Settings."""
        if self._staging_store is None:
            self._staging_store = EncryptedStagingStore.from_settings(self.settings)
        return self._staging_store

    def get_or_init_ingestion_trigger(self) -> IngestionTrigger:
        """Lazily initialize HatchetIngestionTrigger from explicit Settings."""
        if self._ingestion_trigger is None:
            self._ingestion_trigger = HatchetIngestionTrigger.from_settings(self.settings)
        return self._ingestion_trigger

    async def get_or_init_deletion_service(self) -> DocumentDeletionService:
        """Lazily initialize DocumentDeletionService with Qdrant + shared OpenFGA cleanup."""
        if self._deletion_service is not None:
            return self._deletion_service
        authorizer = await self.get_or_init_authorizer()
        async with self._lock:
            if self._deletion_service is not None:
                return self._deletion_service
            active = self.settings
            qdrant_settings = active.to_qdrant_settings() if active.qdrant_api_key else None
            indexer = (
                EphemeralQdrantVectorIndexer(settings=qdrant_settings)
                if qdrant_settings is not None
                else None
            )

            async def _delete_tuples(tenant_id: UUID, document_id: UUID) -> int:
                return await authorizer.delete_document_tuples(
                    tenant_id=tenant_id,
                    document_id=document_id,
                )

            self._deletion_service = DocumentDeletionService(
                purge_after_days=active.tombstone_purge_after_days,
                staging_dir=active.worker_staging_dir,
                document_artifact_dir=active.document_artifact_dir,
                vector_indexer=indexer,
                document_tuple_deleter=_delete_tuples,
            )
            return self._deletion_service

    async def aclose(self) -> None:
        """Close all owned network clients and executors during FastAPI lifespan teardown."""
        to_close: list[object] = []
        if self._owns_answer_service:
            to_close.extend(
                [
                    self._answer_service,
                    self._synthesizer,
                    self._query_condenser,
                    self._session_memory,
                ]
            )
            self._answer_service = None
            self._synthesizer = None
            self._query_condenser = None
            self._session_memory = None
        if self._owns_pdf_renderer and self._pdf_renderer is not None:
            to_close.append(self._pdf_renderer)
            self._pdf_renderer = None
        if self._owns_query_service:
            to_close.extend([self._service, self._semantic_cache, self._qdrant_store])
            self._service = None
            self._semantic_cache = None
            self._qdrant_store = None
        if self._owns_authorizer_client and self._fga_client is not None:
            to_close.append(self._fga_client)
            self._fga_client = None
            self._authorizer = None
        await _close_all(*to_close)


def get_query_runtime(request: Request) -> QueryServiceRuntime:
    """Resolve QueryServiceRuntime attached to FastAPI application state."""
    runtime = getattr(request.app.state, "query_runtime", None)
    if not isinstance(runtime, QueryServiceRuntime):
        msg = "QueryServiceRuntime is not attached to application state."
        raise RuntimeError(msg)
    return runtime


async def get_query_service(request: Request) -> GroundedQueryService:
    """FastAPI dependency resolving the application's GroundedQueryService."""
    runtime = get_query_runtime(request)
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


async def get_answer_service(request: Request) -> AnswerService:
    """FastAPI dependency resolving the application's Spotlighting AnswerService."""
    runtime = get_query_runtime(request)
    try:
        return await runtime.get_or_init_answer_service()
    except InactiveTenantError:
        raise
    except Exception as exc:
        logger.error("Answer service initialization failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Grounded answer synthesis service is temporarily unavailable.",
        ) from None


async def get_openfga_authorizer(request: Request) -> OpenFgaAuthorizer:
    """FastAPI dependency resolving the application's shared OpenFgaAuthorizer."""
    runtime = get_query_runtime(request)
    try:
        return await runtime.get_or_init_authorizer()
    except Exception as exc:
        logger.error("OpenFGA authorizer initialization failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authorization service is temporarily unavailable.",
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


@query_router.post(
    "/api/v1/answer",
    response_model=AnswerResponse,
)
async def execute_grounded_answer(
    payload: AnswerRequest,
    request: Request,
    actor: Annotated[TenantContext, Depends(require_query_role)],
    service: Annotated[AnswerService, Depends(get_answer_service)],
) -> AnswerResponse:
    """Execute Spotlighting-guarded grounded answer synthesis with optional session memory."""
    raw_host = request.client.host if request.client is not None else None
    client_ip = raw_host[:64] if isinstance(raw_host, str) and raw_host else None

    try:
        outcome = await service.execute_answer(
            actor=actor,
            query=payload.query,
            top_k=payload.top_k,
            rerank_top_n=payload.rerank_top_n,
            use_cache=payload.use_cache,
            session_id=payload.session_id,
            ip_address=client_ip,
        )
    except InactiveTenantError:
        raise
    except SessionOwnershipError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Caller is not authorized to access the requested conversation session.",
        ) from None
    except QuerySaturatedError as exc:
        logger.warning("Grounded answer rejected: concurrency gate saturated.")
        raise HTTPException(
            status_code=(
                status.HTTP_429_TOO_MANY_REQUESTS
                if exc.tenant_scoped
                else status.HTTP_503_SERVICE_UNAVAILABLE
            ),
            detail="Grounded retrieval service is busy; retry shortly.",
            headers={"Retry-After": "1"},
        ) from None
    except SynthesisError as exc:
        logger.error("Grounded answer synthesis failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Grounded answer synthesis service is temporarily unavailable.",
        ) from None
    except Exception as exc:
        logger.error("Grounded answer execution failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Grounded answer synthesis service is temporarily unavailable.",
        ) from None

    citation_models = [_to_citation_model(item) for item in outcome.citations]
    return AnswerResponse(
        answer=outcome.answer,
        citations=citation_models,
        citation_map=_build_citation_map(citation_models, outcome.cited_indices),
        cache_hit=outcome.cache_hit,
        acl_scope_hash_prefix=outcome.acl_scope_hash_prefix,
        confidence_refused=outcome.confidence_refused,
        spotlighting_applied=outcome.spotlighting_applied,
        synthesizer_model=outcome.synthesizer_model,
        session_id=outcome.session_id,
        turn_id=outcome.turn_id,
    )


def _format_sse_event(event_name: str, payload: dict[str, Any]) -> str:
    return f"event: {event_name}\ndata: {json.dumps(payload, separators=(',', ':'))}\n\n"


def _build_citation_map(
    citation_models: list[GroundedCitation],
    cited_indices: tuple[int, ...],
) -> dict[str, CitationMapEntry]:
    citation_map: dict[str, CitationMapEntry] = {}
    for idx in cited_indices:
        if 1 <= idx <= len(citation_models):
            cit = citation_models[idx - 1]
            citation_map[str(idx)] = CitationMapEntry(
                citation_index=idx,
                document_id=cit.document_id,
                document_title=cit.document_title,
                version_num=cit.version_num,
                child_chunk_id=cit.child_chunk_id,
                parent_chunk_id=cit.parent_chunk_id,
                page_no=cit.page_no,
                bboxes=cit.bboxes,
                rerank_score=cit.rerank_score,
            )
    return citation_map


@query_router.post("/api/v1/answer/stream")
async def stream_grounded_answer(
    payload: AnswerRequest,
    request: Request,
    actor: Annotated[TenantContext, Depends(require_query_role)],
    service: Annotated[AnswerService, Depends(get_answer_service)],
) -> StreamingResponse:
    """Stream sentence-buffered Spotlighting-verified grounded answers over SSE."""
    raw_host = request.client.host if request.client is not None else None
    client_ip = raw_host[:64] if isinstance(raw_host, str) and raw_host else None

    # Pre-stream phase: run ownership, authz, retrieval & backpressure BEFORE returning 200 SSE.
    try:
        prepared = await service.prepare_answer_stream(
            actor=actor,
            query=payload.query,
            top_k=payload.top_k,
            rerank_top_n=payload.rerank_top_n,
            use_cache=payload.use_cache,
            session_id=payload.session_id,
            ip_address=client_ip,
        )
    except InactiveTenantError:
        raise
    except SessionOwnershipError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Caller is not authorized to access the requested conversation session.",
        ) from None
    except QuerySaturatedError as exc:
        logger.warning("Grounded answer stream rejected: concurrency gate saturated.")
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
        logger.error("Grounded answer stream preparation failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Grounded answer synthesis service is temporarily unavailable.",
        ) from None

    async def _event_generator() -> AsyncIterator[str]:
        try:
            async for event in service.stream_prepared(prepared):
                if isinstance(event, AnswerStreamMeta):
                    citation_models = [_to_citation_model(item) for item in event.citations]
                    yield _format_sse_event(
                        "meta",
                        {
                            "citations": [c.model_dump(mode="json") for c in citation_models],
                            "cache_hit": event.cache_hit,
                            "acl_scope_hash_prefix": event.acl_scope_hash_prefix,
                            "confidence_refused": event.confidence_refused,
                            "spotlighting_applied": event.spotlighting_applied,
                            "synthesizer_model": event.synthesizer_model,
                            "session_id": str(event.session_id) if event.session_id else None,
                        },
                    )
                elif isinstance(event, AnswerStreamDelta):
                    yield _format_sse_event(
                        "delta",
                        {
                            "text": event.text,
                            "cited_indices": list(event.cited_indices),
                        },
                    )
                elif isinstance(event, AnswerStreamDone):
                    outcome = event.outcome
                    citation_models = [_to_citation_model(item) for item in outcome.citations]
                    done_model = AnswerResponse(
                        answer=outcome.answer,
                        citations=citation_models,
                        citation_map=_build_citation_map(citation_models, outcome.cited_indices),
                        cache_hit=outcome.cache_hit,
                        acl_scope_hash_prefix=outcome.acl_scope_hash_prefix,
                        confidence_refused=outcome.confidence_refused,
                        spotlighting_applied=outcome.spotlighting_applied,
                        synthesizer_model=outcome.synthesizer_model,
                        session_id=outcome.session_id,
                        turn_id=outcome.turn_id,
                    )
                    yield _format_sse_event("done", done_model.model_dump(mode="json"))
        except SessionOwnershipError:
            yield _format_sse_event(
                "error",
                {"detail": "Caller is not authorized to access the requested session."},
            )
        except SynthesisError as exc:
            logger.error("Grounded answer stream synthesis failed (%s).", type(exc).__name__)
            yield _format_sse_event(
                "error",
                {"detail": "Grounded answer synthesis service is temporarily unavailable."},
            )
        except Exception as exc:
            logger.error("Grounded answer stream failed (%s).", type(exc).__name__)
            yield _format_sse_event(
                "error",
                {"detail": "Grounded answer synthesis service is temporarily unavailable."},
            )

    return StreamingResponse(
        _event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-store",
            "X-Accel-Buffering": "no",
        },
    )
