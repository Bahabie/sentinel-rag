"""Post-ANN OpenFGA BatchCheck filter + PostgreSQL FORCE RLS child chunk hydration service."""

from __future__ import annotations

import time
import unicodedata
from dataclasses import dataclass
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import exists, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.authz.service import OpenFgaAuthorizer
from backend.app.db.models import AuditLog, Document, DocumentChunk, DocumentTombstone
from backend.app.db.session import tenant_scoped_session
from backend.app.observability.metrics import observe_rag_stage
from backend.app.observability.tracing import get_tracer
from backend.app.retrieval.embeddings import HybridVector
from backend.app.retrieval.qdrant_store import QdrantHybridStore, ScoredPointMetadata
from backend.app.security.context import TenantContext

MAX_QUERY_CHARS = 4096
MAX_CANDIDATE_LIMIT = 100


@dataclass(frozen=True, slots=True)
class RetrievedChildChunk:
    """Authorized, RLS-hydrated, PII-scrubbed child chunk ready for Phase 3B reranking."""

    tenant_id: UUID
    document_id: UUID
    version_id: UUID
    version_num: int
    chunk_id: UUID
    parent_chunk_id: UUID
    chunk_index: int
    rrf_score: float
    text_content: str
    contextual_prefix: str | None
    section_path: tuple[str, ...]
    page_no: int | None
    bboxes: tuple[dict[str, Any], ...]
    content_sha256: str
    chunk_fingerprint: str


@dataclass(frozen=True, slots=True)
class AuthorizedRetrievalResult:
    """Outcome of Qdrant RRF -> OpenFGA BatchCheck -> PgBouncer FORCE RLS hydration."""

    tenant_id: UUID
    chunks: tuple[RetrievedChildChunk, ...]
    candidate_count: int
    authorized_document_ids: tuple[UUID, ...]
    denied_document_ids: tuple[UUID, ...]
    malformed_dropped_count: int
    stale_hydrated_dropped_count: int
    deny_audit_log_id: UUID | None = None


def _validate_query_text(query_text: object) -> str:
    if not isinstance(query_text, str):
        msg = f"query_text must be a str, got {type(query_text).__name__}."
        raise TypeError(msg)
    if "\x00" in query_text:
        raise ValueError("query_text must not contain null bytes.")
    normalized = unicodedata.normalize("NFC", query_text).strip()
    if not normalized:
        raise ValueError("query_text must be non-empty.")
    if len(normalized) > MAX_QUERY_CHARS:
        msg = f"query_text length ({len(normalized)}) exceeds maximum ({MAX_QUERY_CHARS})."
        raise ValueError(msg)
    return normalized


class HybridRetrievalService:
    """Executes Qdrant RRF search, OpenFGA BatchCheck pre-rerank filtering, and RLS hydration."""

    def __init__(
        self,
        *,
        vector_store: QdrantHybridStore,
        authorizer: OpenFgaAuthorizer,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> None:
        self._vector_store = vector_store
        self._authorizer = authorizer
        self._session_factory = session_factory

    async def retrieve_authorized_children(
        self,
        *,
        actor: TenantContext,
        query_text: str,
        top_k: int = 10,
        candidate_limit: int = 50,
        ip_address: str | None = None,
        query_vector: HybridVector | None = None,
    ) -> AuthorizedRetrievalResult:
        """Retrieve RRF candidates, filter via OpenFGA BatchCheck, and hydrate under FORCE RLS."""
        if not isinstance(actor, TenantContext):
            raise TypeError("actor must be a verified TenantContext instance.")
        cleaned_query = _validate_query_text(query_text)
        if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 1:
            raise ValueError("top_k must be an integer >= 1.")
        if (
            isinstance(candidate_limit, bool)
            or not isinstance(candidate_limit, int)
            or candidate_limit < top_k
            or candidate_limit > MAX_CANDIDATE_LIMIT
        ):
            msg = (
                f"candidate_limit must satisfy top_k ({top_k}) <= candidate_limit <= "
                f"{MAX_CANDIDATE_LIMIT}, got {candidate_limit}."
            )
            raise ValueError(msg)

        # Step 1: Out-of-transaction Qdrant Dense + Sparse RRF search (metadata-only payloads)
        tracer = get_tracer("sentinel-rag.retrieval")
        t_qdrant = time.perf_counter()
        with tracer.start_as_current_span("rag.qdrant_rrf") as span:
            span.set_attribute("sentinel.tenant_id", str(actor.tenant_id))
            raw_search = await self._vector_store.search_hybrid_rrf(
                tenant_id=actor.tenant_id,
                query_text=cleaned_query,
                limit=candidate_limit,
                query_vector=query_vector,
            )
            span.set_attribute("sentinel.candidate_count", len(raw_search.candidates))
        observe_rag_stage(stage="qdrant_rrf", duration_seconds=time.perf_counter() - t_qdrant)
        candidates = raw_search.candidates
        malformed_count = raw_search.malformed_dropped_count

        if not candidates and malformed_count == 0:
            return AuthorizedRetrievalResult(
                tenant_id=actor.tenant_id,
                chunks=(),
                candidate_count=0,
                authorized_document_ids=(),
                denied_document_ids=(),
                malformed_dropped_count=0,
                stale_hydrated_dropped_count=0,
                deny_audit_log_id=None,
            )

        # Step 2: Deduplicate candidate document_ids in rank order & run OpenFGA BatchCheck
        ordered_doc_ids = list(dict.fromkeys(c.document_id for c in candidates))
        t_authz = time.perf_counter()
        with tracer.start_as_current_span("rag.openfga_batch_check") as span:
            span.set_attribute("sentinel.tenant_id", str(actor.tenant_id))
            authz = await self._authorizer.filter_authorized_documents(
                tenant_id=actor.tenant_id,
                user_id=actor.user_id,
                document_ids=ordered_doc_ids,
                relation="viewer",
            )
            span.set_attribute("sentinel.authorized_doc_count", len(authz.allowed_document_ids))
            span.set_attribute("sentinel.denied_doc_count", len(authz.denied_document_ids))
        observe_rag_stage(
            stage="openfga_batch_check",
            duration_seconds=time.perf_counter() - t_authz,
        )

        allowed_set = authz.allowed_document_ids
        ordered_allowed_docs = tuple(did for did in ordered_doc_ids if did in allowed_set)
        authorized_candidates: list[ScoredPointMetadata] = [
            c for c in candidates if c.document_id in allowed_set
        ]
        denied_chunk_count = len(candidates) - len(authorized_candidates)

        should_audit_deny = bool(authz.denied_document_ids) or malformed_count > 0
        if not authorized_candidates and not should_audit_deny:
            return AuthorizedRetrievalResult(
                tenant_id=actor.tenant_id,
                chunks=(),
                candidate_count=len(candidates),
                authorized_document_ids=ordered_allowed_docs,
                denied_document_ids=authz.denied_document_ids,
                malformed_dropped_count=malformed_count,
                stale_hydrated_dropped_count=0,
                deny_audit_log_id=None,
            )

        # Step 3: Single PgBouncer FORCE RLS transaction for deny AuditLog + chunk text hydration
        deny_audit_id: UUID | None = None
        hydrated_chunks: list[RetrievedChildChunk] = []
        stale_dropped = 0

        t_hydrate = time.perf_counter()
        with tracer.start_as_current_span("rag.rls_hydrate") as hydrate_span:
            hydrate_span.set_attribute("sentinel.tenant_id", str(actor.tenant_id))
            async with tenant_scoped_session(
                tenant_id=actor.tenant_id,
                session_factory=self._session_factory,
            ) as session:
                if should_audit_deny:
                    deny_audit_id = uuid4()
                    deny_reason = authz.deny_reason or (
                        "malformed_vector_payload" if malformed_count > 0 else "openfga_denied"
                    )
                    session.add(
                        AuditLog(
                            tenant_id=actor.tenant_id,
                            id=deny_audit_id,
                            actor_id=actor.user_id,
                            action="retrieval.authz.deny",
                            document_id=None,
                            ip_address=ip_address,
                            details_json={
                                "authorized_document_count": len(ordered_allowed_docs),
                                "decision": "deny",
                                "denied_chunk_count": denied_chunk_count,
                                "denied_document_ids": [str(d) for d in authz.denied_document_ids],
                                "malformed_dropped_count": malformed_count,
                                "reason": deny_reason,
                                "relation": "viewer",
                            },
                        )
                    )

                if authorized_candidates:
                    surviving_chunk_ids = [c.chunk_id for c in authorized_candidates]
                    tombstone_exists = exists(
                        select(1).where(
                            DocumentTombstone.tenant_id == DocumentChunk.tenant_id,
                            DocumentTombstone.document_id == DocumentChunk.document_id,
                        )
                    )
                    stmt = (
                        select(DocumentChunk)
                        .join(
                            Document,
                            (Document.tenant_id == DocumentChunk.tenant_id)
                            & (Document.id == DocumentChunk.document_id),
                        )
                        .where(
                            DocumentChunk.tenant_id == actor.tenant_id,
                            DocumentChunk.id.in_(surviving_chunk_ids),
                            DocumentChunk.document_id.in_(ordered_allowed_docs),
                            DocumentChunk.chunk_level == "child",
                            Document.status == "ready",
                            Document.active_version_id == DocumentChunk.version_id,
                            ~tombstone_exists,
                        )
                    )
                    db_rows = list((await session.scalars(stmt)).all())
                    rows_by_id: dict[UUID, DocumentChunk] = {row.id: row for row in db_rows}

                    for cand in authorized_candidates:
                        row = rows_by_id.get(cand.chunk_id)
                        if (
                            row is None
                            or row.tenant_id != actor.tenant_id
                            or row.document_id != cand.document_id
                            or row.version_id != cand.version_id
                            or row.parent_chunk_id is None
                        ):
                            stale_dropped += 1
                            continue

                        hydrated_chunks.append(
                            RetrievedChildChunk(
                                tenant_id=row.tenant_id,
                                document_id=row.document_id,
                                version_id=row.version_id,
                                version_num=cand.version_num,
                                chunk_id=row.id,
                                parent_chunk_id=row.parent_chunk_id,
                                chunk_index=row.chunk_index,
                                rrf_score=cand.rrf_score,
                                text_content=row.text_content,
                                contextual_prefix=row.contextual_prefix,
                                section_path=tuple(row.section_path),
                                page_no=row.page_no,
                                bboxes=tuple(dict(b) for b in row.bboxes),
                                content_sha256=row.content_sha256,
                                chunk_fingerprint=row.chunk_fingerprint,
                            )
                        )
                        if len(hydrated_chunks) >= top_k:
                            break
            hydrate_span.set_attribute("sentinel.hydrated_chunk_count", len(hydrated_chunks))
        observe_rag_stage(stage="rls_hydrate", duration_seconds=time.perf_counter() - t_hydrate)

        return AuthorizedRetrievalResult(
            tenant_id=actor.tenant_id,
            chunks=tuple(hydrated_chunks),
            candidate_count=len(candidates),
            authorized_document_ids=ordered_allowed_docs,
            denied_document_ids=authz.denied_document_ids,
            malformed_dropped_count=malformed_count,
            stale_hydrated_dropped_count=stale_dropped,
            deny_audit_log_id=deny_audit_id,
        )
