"""RLS-enforced PostgreSQL conversation history, live ACL re-check, and turn feedback store."""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import delete, exists, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.authz.service import OpenFgaAuthorizer
from backend.app.db.models import (
    AuditLog,
    Conversation,
    ConversationTurnRecord,
    Document,
    DocumentTombstone,
    TurnFeedback,
)
from backend.app.db.session import tenant_scoped_session
from backend.app.memory.pii_redactor import redact_query_pii
from backend.app.memory.session_memory import ConversationTurn, SessionOwnershipError
from backend.app.retrieval.expansion import ExpandedCitation
from backend.app.security.context import NIL_UUID, TenantContext

logger = logging.getLogger(__name__)

REVOKED_TURN_PLACEHOLDER = (
    "This response referenced a document you are no longer authorized to view."
)
_MAX_TITLE_CHARS = 120
_MAX_PERSISTED_TEXT_CHARS = 8192
_MAX_FEEDBACK_COMMENT_CHARS = 1000
_MAX_CONVERSATION_TURNS_RETURNED = 200


@dataclass(frozen=True, slots=True)
class ConversationSummary:
    """Paginated caller-owned conversation list projection."""

    id: UUID
    title: str
    turn_count: int
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class TurnFeedbackEntry:
    """Persisted rating and optional PII-scrubbed comment for a turn."""

    turn_id: UUID
    rating: int
    comment: str | None
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class PersistedTurnDetail:
    """Turn read projection after live OpenFGA BatchCheck + FORCE RLS filtering."""

    id: UUID
    turn_index: int
    redacted_query: str
    condensed_query: str | None
    scrubbed_answer: str
    citations: list[dict[str, Any]]
    citation_map: dict[str, dict[str, Any]]
    cache_hit: bool
    acl_scope_hash_prefix: str | None
    confidence_refused: bool
    spotlighting_applied: bool
    synthesizer_model: str
    access_revoked: bool
    feedback: TurnFeedbackEntry | None
    created_at: datetime


@dataclass(frozen=True, slots=True)
class ConversationDetail:
    """Full caller-owned conversation detail with live ACL-verified turns."""

    id: UUID
    title: str
    created_at: datetime
    updated_at: datetime
    turns: list[PersistedTurnDetail]


def _conversation_lock_key(tenant_id: UUID, conversation_id: UUID) -> int:
    digest = hashlib.sha256(f"conv:{tenant_id}:{conversation_id}".encode()).digest()
    return int.from_bytes(digest[:8], byteorder="big", signed=True)


def _validate_uuid(value: UUID, *, name: str) -> UUID:
    if not isinstance(value, UUID):
        raise TypeError(f"{name} must be a UUID.")
    if value == NIL_UUID:
        raise ValueError(f"Nil {name} is forbidden.")
    return value


def _serialize_citation_snapshot(
    citations: Sequence[ExpandedCitation],
    cited_indices: Sequence[int],
) -> tuple[list[dict[str, Any]], list[UUID]]:
    """Serialize PII-scrubbed citations into bounded JSONB for UI reload after ACL re-check."""
    snapshot: list[dict[str, Any]] = []
    cited_doc_ids: list[UUID] = []
    for idx in cited_indices:
        if 1 <= idx <= len(citations):
            doc_id = citations[idx - 1].document_id
            if doc_id not in cited_doc_ids:
                cited_doc_ids.append(doc_id)

    for one_based, item in enumerate(citations, start=1):
        snapshot.append(
            {
                "citation_index": one_based,
                "cited": one_based in cited_indices,
                "document_id": str(item.document_id),
                "document_title": item.document_title,
                "version_num": item.version_num,
                "child_chunk_id": str(item.child_chunk_id),
                "parent_chunk_id": str(item.parent_chunk_id),
                "section_path": list(item.section_path),
                "page_no": item.page_no,
                "bboxes": [{"page_no": b.page_no, "bbox": list(b.bbox)} for b in item.bboxes],
                "child_text": item.child_text[:2048],
                "parent_text": item.parent_text[:4096],
                "rerank_score": float(item.rerank_score),
                "supporting_spans": [
                    {
                        "child_chunk_id": str(span.child_chunk_id),
                        "page_no": span.page_no,
                        "bboxes": [
                            {"page_no": sb.page_no, "bbox": list(sb.bbox)} for sb in span.bboxes
                        ],
                        "child_text": span.child_text[:2048],
                        "rerank_score": float(span.rerank_score),
                    }
                    for span in item.supporting_spans
                ],
            }
        )
    return snapshot, cited_doc_ids


def _unpack_snapshot_for_api(
    snapshot: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    citations_out: list[dict[str, Any]] = []
    citation_map: dict[str, dict[str, Any]] = {}
    for entry in snapshot:
        if not isinstance(entry, dict):
            continue
        idx_raw = entry.get("citation_index")
        is_cited = bool(entry.get("cited", False))
        cit_model = {
            "document_id": entry.get("document_id"),
            "document_title": entry.get("document_title", ""),
            "version_num": entry.get("version_num", 1),
            "child_chunk_id": entry.get("child_chunk_id"),
            "parent_chunk_id": entry.get("parent_chunk_id"),
            "section_path": entry.get("section_path", []),
            "page_no": entry.get("page_no"),
            "bboxes": entry.get("bboxes", []),
            "child_text": entry.get("child_text", ""),
            "parent_text": entry.get("parent_text", ""),
            "rerank_score": entry.get("rerank_score", 0.0),
            "supporting_spans": entry.get("supporting_spans", []),
        }
        citations_out.append(cit_model)
        if is_cited and isinstance(idx_raw, int) and idx_raw >= 1:
            citation_map[str(idx_raw)] = {
                "citation_index": idx_raw,
                "document_id": cit_model["document_id"],
                "document_title": cit_model["document_title"],
                "version_num": cit_model["version_num"],
                "child_chunk_id": cit_model["child_chunk_id"],
                "parent_chunk_id": cit_model["parent_chunk_id"],
                "page_no": cit_model["page_no"],
                "bboxes": cit_model["bboxes"],
                "rerank_score": cit_model["rerank_score"],
            }
    return citations_out, citation_map


class ConversationStore:
    """Tenant- and user-isolated conversation persistence store with live OpenFGA re-check."""

    def __init__(
        self,
        *,
        authorizer: OpenFgaAuthorizer | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        allow_missing_authorizer_for_tests: bool = False,
    ) -> None:
        self._authorizer = authorizer
        self._session_factory = session_factory
        self._allow_missing_authorizer_for_tests = bool(allow_missing_authorizer_for_tests)

    async def _record_ownership_denial(
        self,
        *,
        actor: TenantContext,
        conversation_id: UUID,
        operation: str,
        ip_address: str | None,
    ) -> None:
        try:
            async with tenant_scoped_session(
                tenant_id=actor.tenant_id,
                session_factory=self._session_factory,
            ) as audit_session:
                audit_session.add(
                    AuditLog(
                        tenant_id=actor.tenant_id,
                        id=uuid4(),
                        actor_id=actor.user_id,
                        action="session.memory.deny",
                        document_id=None,
                        ip_address=ip_address,
                        details_json={
                            "decision": "deny",
                            "operation": operation,
                            "reason": "session_owner_mismatch",
                            "session_id": str(conversation_id),
                        },
                    )
                )
        except Exception as exc:
            logger.warning("Conversation ownership denial audit failed (%s).", type(exc).__name__)

    async def _resolve_live_authorized_docs(
        self,
        *,
        actor: TenantContext,
        document_ids: Sequence[UUID],
    ) -> set[UUID]:
        unique_ids = list(
            dict.fromkeys(did for did in document_ids if isinstance(did, UUID) and did != NIL_UUID)
        )
        if not unique_ids:
            return set()

        allowed_ids: set[UUID]
        if self._authorizer is not None:
            outcome = await self._authorizer.filter_authorized_documents(
                tenant_id=actor.tenant_id,
                user_id=actor.user_id,
                document_ids=unique_ids,
                relation="viewer",
            )
            allowed_ids = set(outcome.allowed_document_ids)
        elif self._allow_missing_authorizer_for_tests:
            allowed_ids = set(unique_ids)
        else:
            logger.warning(
                "ConversationStore authorizer is unconfigured; failing closed on ACL check."
            )
            return set()

        if not allowed_ids:
            return set()

        tombstone_exists = exists(
            select(1).where(
                DocumentTombstone.tenant_id == Document.tenant_id,
                DocumentTombstone.document_id == Document.id,
            )
        )
        async with tenant_scoped_session(
            tenant_id=actor.tenant_id,
            session_factory=self._session_factory,
        ) as session:
            stmt = select(Document.id).where(
                Document.tenant_id == actor.tenant_id,
                Document.id.in_(tuple(allowed_ids)),
                Document.status == "ready",
                Document.active_version_id.is_not(None),
                ~tombstone_exists,
            )
            return set((await session.scalars(stmt)).all())

    async def load_prior_turns(
        self,
        *,
        actor: TenantContext,
        conversation_id: UUID,
        max_turns: int = 6,
        ip_address: str | None = None,
    ) -> tuple[ConversationTurn, ...]:
        """Load caller-owned, live-ACL-filtered prior turns for multi-turn retrieval/condensing."""
        conv_id = _validate_uuid(conversation_id, name="conversation_id")
        if self._authorizer is None and not self._allow_missing_authorizer_for_tests:
            logger.warning(
                "ConversationStore.load_prior_turns called with authorizer=None; failing closed."
            )
            return ()

        owner_mismatch = False
        async with tenant_scoped_session(
            tenant_id=actor.tenant_id,
            session_factory=self._session_factory,
        ) as session:
            conv = await session.scalar(
                select(Conversation).where(
                    Conversation.tenant_id == actor.tenant_id,
                    Conversation.id == conv_id,
                )
            )
            if conv is None:
                return ()
            if conv.user_id != actor.user_id:
                owner_mismatch = True
                rows: list[ConversationTurnRecord] = []
            else:
                stmt = (
                    select(ConversationTurnRecord)
                    .where(
                        ConversationTurnRecord.tenant_id == actor.tenant_id,
                        ConversationTurnRecord.conversation_id == conv_id,
                        ConversationTurnRecord.confidence_refused.is_(False),
                    )
                    .order_by(ConversationTurnRecord.turn_index.desc())
                    .limit(max_turns)
                )
                rows = list((await session.scalars(stmt)).all())
                rows.reverse()

        if owner_mismatch:
            await self._record_ownership_denial(
                actor=actor,
                conversation_id=conv_id,
                operation="read",
                ip_address=ip_address,
            )
            raise SessionOwnershipError(
                "Caller is not authorized to access the requested conversation session."
            )

        all_doc_ids = [did for row in rows for did in (row.cited_document_ids or [])]
        live_ready_ids = await self._resolve_live_authorized_docs(
            actor=actor,
            document_ids=all_doc_ids,
        )

        surviving: list[ConversationTurn] = []
        for row in rows:
            doc_ids = tuple(row.cited_document_ids or [])
            if doc_ids and all(did in live_ready_ids for did in doc_ids):
                surviving.append(
                    ConversationTurn(
                        turn_index=row.turn_index,
                        redacted_query=row.redacted_query[:1024],
                        scrubbed_answer=row.scrubbed_answer[:1024],
                        cited_document_ids=doc_ids,
                        created_at=row.created_at.isoformat(),
                    )
                )
        return tuple(surviving)

    async def append_turn(
        self,
        *,
        actor: TenantContext,
        conversation_id: UUID,
        raw_query: str,
        condensed_query: str | None,
        scrubbed_answer: str,
        citations: Sequence[ExpandedCitation],
        cited_indices: Sequence[int],
        cache_hit: bool,
        acl_scope_hash_prefix: str | None,
        confidence_refused: bool,
        spotlighting_applied: bool,
        synthesizer_model: str,
        ip_address: str | None = None,
    ) -> UUID:
        """Scrub PII, enforce session ownership under advisory lock, and persist a turn."""
        conv_id = _validate_uuid(conversation_id, name="conversation_id")
        redacted_q = redact_query_pii(raw_query.strip())[:_MAX_PERSISTED_TEXT_CHARS]
        redacted_condensed = (
            redact_query_pii(condensed_query.strip())[:_MAX_PERSISTED_TEXT_CHARS]
            if condensed_query and condensed_query.strip()
            else None
        )
        redacted_a = redact_query_pii(scrubbed_answer.strip())[:_MAX_PERSISTED_TEXT_CHARS]
        derived_title = " ".join(redacted_q.split())[:_MAX_TITLE_CHARS] or "Grounded Conversation"
        snapshot, cited_doc_ids = _serialize_citation_snapshot(citations, cited_indices)

        owner_mismatch = False
        turn_id = uuid4()
        now = datetime.now(tz=UTC)
        lock_key = _conversation_lock_key(actor.tenant_id, conv_id)

        async with tenant_scoped_session(
            tenant_id=actor.tenant_id,
            session_factory=self._session_factory,
        ) as session:
            await session.execute(
                text("SELECT pg_advisory_xact_lock(:key)"),
                {"key": lock_key},
            )
            conv = await session.scalar(
                select(Conversation).where(
                    Conversation.tenant_id == actor.tenant_id,
                    Conversation.id == conv_id,
                )
            )
            if conv is None:
                conv = Conversation(
                    tenant_id=actor.tenant_id,
                    id=conv_id,
                    user_id=actor.user_id,
                    title=derived_title,
                    created_at=now,
                    updated_at=now,
                )
                session.add(conv)
                await session.flush()
                next_index = 1
            elif conv.user_id != actor.user_id:
                owner_mismatch = True
                next_index = 0
            else:
                max_idx = await session.scalar(
                    select(func.max(ConversationTurnRecord.turn_index)).where(
                        ConversationTurnRecord.tenant_id == actor.tenant_id,
                        ConversationTurnRecord.conversation_id == conv_id,
                    )
                )
                next_index = int(max_idx or 0) + 1
                conv.updated_at = now

            if not owner_mismatch:
                record = ConversationTurnRecord(
                    tenant_id=actor.tenant_id,
                    id=turn_id,
                    conversation_id=conv_id,
                    user_id=actor.user_id,
                    turn_index=next_index,
                    redacted_query=redacted_q,
                    condensed_query=redacted_condensed,
                    scrubbed_answer=redacted_a,
                    cited_document_ids=cited_doc_ids,
                    citation_snapshot=snapshot,
                    cache_hit=bool(cache_hit),
                    acl_scope_hash_prefix=acl_scope_hash_prefix,
                    confidence_refused=bool(confidence_refused),
                    spotlighting_applied=bool(spotlighting_applied),
                    synthesizer_model=synthesizer_model[:128],
                    created_at=now,
                )
                session.add(record)

        if owner_mismatch:
            await self._record_ownership_denial(
                actor=actor,
                conversation_id=conv_id,
                operation="write",
                ip_address=ip_address,
            )
            raise SessionOwnershipError(
                "Caller is not authorized to modify the requested conversation session."
            )
        return turn_id

    async def list_conversations(
        self,
        *,
        actor: TenantContext,
        limit: int = 50,
        offset: int = 0,
    ) -> list[ConversationSummary]:
        """List caller's own conversations ordered by most recently updated."""
        turn_count_sq = (
            select(
                ConversationTurnRecord.conversation_id.label("conv_id"),
                func.count(ConversationTurnRecord.id).label("cnt"),
            )
            .where(ConversationTurnRecord.tenant_id == actor.tenant_id)
            .group_by(ConversationTurnRecord.conversation_id)
            .subquery()
        )
        stmt = (
            select(Conversation, func.coalesce(turn_count_sq.c.cnt, 0))
            .outerjoin(turn_count_sq, turn_count_sq.c.conv_id == Conversation.id)
            .where(
                Conversation.tenant_id == actor.tenant_id,
                Conversation.user_id == actor.user_id,
            )
            .order_by(Conversation.updated_at.desc(), Conversation.id.desc())
            .limit(limit)
            .offset(offset)
        )
        async with tenant_scoped_session(
            tenant_id=actor.tenant_id,
            session_factory=self._session_factory,
        ) as session:
            rows = (await session.execute(stmt)).all()
            return [
                ConversationSummary(
                    id=conv.id,
                    title=conv.title,
                    turn_count=int(cnt),
                    created_at=conv.created_at,
                    updated_at=conv.updated_at,
                )
                for conv, cnt in rows
            ]

    async def get_conversation_detail(
        self,
        *,
        actor: TenantContext,
        conversation_id: UUID,
    ) -> ConversationDetail | None:
        """Load caller's conversation with live OpenFGA + FORCE RLS re-check on every turn."""
        conv_id = _validate_uuid(conversation_id, name="conversation_id")
        async with tenant_scoped_session(
            tenant_id=actor.tenant_id,
            session_factory=self._session_factory,
        ) as session:
            conv = await session.scalar(
                select(Conversation).where(
                    Conversation.tenant_id == actor.tenant_id,
                    Conversation.id == conv_id,
                    Conversation.user_id == actor.user_id,
                )
            )
            if conv is None:
                return None

            turn_rows = list(
                (
                    await session.scalars(
                        select(ConversationTurnRecord)
                        .where(
                            ConversationTurnRecord.tenant_id == actor.tenant_id,
                            ConversationTurnRecord.conversation_id == conv_id,
                        )
                        .order_by(ConversationTurnRecord.turn_index.asc())
                        .limit(_MAX_CONVERSATION_TURNS_RETURNED)
                    )
                ).all()
            )
            feedback_rows = list(
                (
                    await session.scalars(
                        select(TurnFeedback).where(
                            TurnFeedback.tenant_id == actor.tenant_id,
                            TurnFeedback.conversation_id == conv_id,
                            TurnFeedback.user_id == actor.user_id,
                        )
                    )
                ).all()
            )

        feedback_by_turn = {
            fb.turn_id: TurnFeedbackEntry(
                turn_id=fb.turn_id,
                rating=int(fb.rating),
                comment=fb.comment,
                updated_at=fb.updated_at,
            )
            for fb in feedback_rows
        }

        referenced_doc_ids = [did for row in turn_rows for did in (row.cited_document_ids or [])]
        live_ready_ids = await self._resolve_live_authorized_docs(
            actor=actor,
            document_ids=referenced_doc_ids,
        )

        turns_out: list[PersistedTurnDetail] = []
        for row in turn_rows:
            doc_ids = tuple(row.cited_document_ids or [])
            revoked = (not row.confidence_refused) and (
                not doc_ids or any(did not in live_ready_ids for did in doc_ids)
            )
            if revoked:
                turns_out.append(
                    PersistedTurnDetail(
                        id=row.id,
                        turn_index=row.turn_index,
                        redacted_query=row.redacted_query,
                        condensed_query=row.condensed_query,
                        scrubbed_answer=REVOKED_TURN_PLACEHOLDER,
                        citations=[],
                        citation_map={},
                        cache_hit=row.cache_hit,
                        acl_scope_hash_prefix=row.acl_scope_hash_prefix,
                        confidence_refused=row.confidence_refused,
                        spotlighting_applied=row.spotlighting_applied,
                        synthesizer_model=row.synthesizer_model,
                        access_revoked=True,
                        feedback=feedback_by_turn.get(row.id),
                        created_at=row.created_at,
                    )
                )
            else:
                cit_list, cit_map = _unpack_snapshot_for_api(row.citation_snapshot or [])
                turns_out.append(
                    PersistedTurnDetail(
                        id=row.id,
                        turn_index=row.turn_index,
                        redacted_query=row.redacted_query,
                        condensed_query=row.condensed_query,
                        scrubbed_answer=row.scrubbed_answer,
                        citations=cit_list,
                        citation_map=cit_map,
                        cache_hit=row.cache_hit,
                        acl_scope_hash_prefix=row.acl_scope_hash_prefix,
                        confidence_refused=row.confidence_refused,
                        spotlighting_applied=row.spotlighting_applied,
                        synthesizer_model=row.synthesizer_model,
                        access_revoked=False,
                        feedback=feedback_by_turn.get(row.id),
                        created_at=row.created_at,
                    )
                )

        return ConversationDetail(
            id=conv.id,
            title=conv.title,
            created_at=conv.created_at,
            updated_at=conv.updated_at,
            turns=turns_out,
        )

    async def delete_conversation(
        self,
        *,
        actor: TenantContext,
        conversation_id: UUID,
        ip_address: str | None = None,
    ) -> bool:
        """Delete a caller-owned conversation (feedback -> turns -> header) with audit log."""
        conv_id = _validate_uuid(conversation_id, name="conversation_id")
        async with tenant_scoped_session(
            tenant_id=actor.tenant_id,
            session_factory=self._session_factory,
        ) as session:
            conv = await session.scalar(
                select(Conversation).where(
                    Conversation.tenant_id == actor.tenant_id,
                    Conversation.id == conv_id,
                    Conversation.user_id == actor.user_id,
                )
            )
            if conv is None:
                return False

            await session.execute(
                delete(TurnFeedback).where(
                    TurnFeedback.tenant_id == actor.tenant_id,
                    TurnFeedback.conversation_id == conv_id,
                )
            )
            await session.execute(
                delete(ConversationTurnRecord).where(
                    ConversationTurnRecord.tenant_id == actor.tenant_id,
                    ConversationTurnRecord.conversation_id == conv_id,
                )
            )
            await session.execute(
                delete(Conversation).where(
                    Conversation.tenant_id == actor.tenant_id,
                    Conversation.id == conv_id,
                    Conversation.user_id == actor.user_id,
                )
            )
            session.add(
                AuditLog(
                    tenant_id=actor.tenant_id,
                    id=uuid4(),
                    actor_id=actor.user_id,
                    action="conversation.delete",
                    document_id=None,
                    ip_address=ip_address,
                    details_json={"conversation_id": str(conv_id)},
                )
            )
            return True

    async def upsert_turn_feedback(
        self,
        *,
        actor: TenantContext,
        conversation_id: UUID,
        turn_id: UUID,
        rating: int,
        comment: str | None,
        ip_address: str | None = None,
    ) -> TurnFeedbackEntry | None:
        """Create or update caller's thumbs up/down feedback on their own conversation turn."""
        conv_id = _validate_uuid(conversation_id, name="conversation_id")
        tid_turn = _validate_uuid(turn_id, name="turn_id")
        if rating not in (-1, 1):
            raise ValueError("rating must be -1 or 1.")
        scrubbed_comment = (
            redact_query_pii(comment.strip())[:_MAX_FEEDBACK_COMMENT_CHARS]
            if comment and comment.strip()
            else None
        )
        now = datetime.now(tz=UTC)

        async with tenant_scoped_session(
            tenant_id=actor.tenant_id,
            session_factory=self._session_factory,
        ) as session:
            turn = await session.scalar(
                select(ConversationTurnRecord)
                .join(
                    Conversation,
                    (Conversation.tenant_id == ConversationTurnRecord.tenant_id)
                    & (Conversation.id == ConversationTurnRecord.conversation_id),
                )
                .where(
                    ConversationTurnRecord.tenant_id == actor.tenant_id,
                    ConversationTurnRecord.conversation_id == conv_id,
                    ConversationTurnRecord.id == tid_turn,
                    Conversation.user_id == actor.user_id,
                )
            )
            if turn is None:
                return None

            existing = await session.scalar(
                select(TurnFeedback).where(
                    TurnFeedback.tenant_id == actor.tenant_id,
                    TurnFeedback.turn_id == tid_turn,
                    TurnFeedback.user_id == actor.user_id,
                )
            )
            if existing is None:
                session.add(
                    TurnFeedback(
                        tenant_id=actor.tenant_id,
                        id=uuid4(),
                        conversation_id=conv_id,
                        turn_id=tid_turn,
                        user_id=actor.user_id,
                        rating=rating,
                        comment=scrubbed_comment,
                        created_at=now,
                        updated_at=now,
                    )
                )
            else:
                await session.execute(
                    update(TurnFeedback)
                    .where(
                        TurnFeedback.tenant_id == actor.tenant_id,
                        TurnFeedback.id == existing.id,
                    )
                    .values(rating=rating, comment=scrubbed_comment, updated_at=now)
                )

            session.add(
                AuditLog(
                    tenant_id=actor.tenant_id,
                    id=uuid4(),
                    actor_id=actor.user_id,
                    action="turn.feedback.submit",
                    document_id=None,
                    ip_address=ip_address,
                    details_json={
                        "conversation_id": str(conv_id),
                        "turn_id": str(tid_turn),
                        "rating": rating,
                        "has_comment": scrubbed_comment is not None,
                    },
                )
            )
            return TurnFeedbackEntry(
                turn_id=tid_turn,
                rating=rating,
                comment=scrubbed_comment,
                updated_at=now,
            )

    async def delete_turn_feedback(
        self,
        *,
        actor: TenantContext,
        conversation_id: UUID,
        turn_id: UUID,
        ip_address: str | None = None,
    ) -> bool:
        """Delete caller's feedback on their own conversation turn."""
        conv_id = _validate_uuid(conversation_id, name="conversation_id")
        tid_turn = _validate_uuid(turn_id, name="turn_id")
        async with tenant_scoped_session(
            tenant_id=actor.tenant_id,
            session_factory=self._session_factory,
        ) as session:
            existing = await session.scalar(
                select(TurnFeedback).where(
                    TurnFeedback.tenant_id == actor.tenant_id,
                    TurnFeedback.conversation_id == conv_id,
                    TurnFeedback.turn_id == tid_turn,
                    TurnFeedback.user_id == actor.user_id,
                )
            )
            if existing is None:
                return False

            await session.execute(
                delete(TurnFeedback).where(
                    TurnFeedback.tenant_id == actor.tenant_id,
                    TurnFeedback.id == existing.id,
                )
            )
            session.add(
                AuditLog(
                    tenant_id=actor.tenant_id,
                    id=uuid4(),
                    actor_id=actor.user_id,
                    action="turn.feedback.delete",
                    document_id=None,
                    ip_address=ip_address,
                    details_json={
                        "conversation_id": str(conv_id),
                        "turn_id": str(tid_turn),
                    },
                )
            )
            return True
