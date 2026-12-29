"""Authenticated zero-trust conversation history and turn feedback API endpoints."""

from __future__ import annotations

import logging
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from backend.app.api.query_routes import get_query_runtime, require_query_role
from backend.app.api.schemas import (
    CitationMapEntry,
    ConversationDeleteResponse,
    ConversationDetailResponse,
    ConversationSummaryRead,
    ConversationTurnRead,
    GroundedCitation,
    TurnFeedbackDeleteResponse,
    TurnFeedbackRequest,
    TurnFeedbackResponse,
)
from backend.app.db.session import InactiveTenantError
from backend.app.memory.conversation_store import ConversationStore
from backend.app.security.context import NIL_UUID, TenantContext

logger = logging.getLogger(__name__)

conversation_router = APIRouter()


async def get_conversation_store(request: Request) -> ConversationStore:
    """Resolve the shared RLS-enforced ConversationStore."""
    runtime = get_query_runtime(request)
    try:
        return await runtime.get_or_init_conversation_store()
    except InactiveTenantError:
        raise
    except Exception as exc:
        logger.error("Conversation store initialization failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Conversation history service is temporarily unavailable.",
        ) from None


def _require_non_nil_uuid(value: UUID, *, field_name: str) -> UUID:
    if value == NIL_UUID:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Nil {field_name} is forbidden.",
        )
    return value


def _extract_client_ip(request: Request) -> str | None:
    raw_host = request.client.host if request.client is not None else None
    return raw_host[:64] if isinstance(raw_host, str) and raw_host else None


@conversation_router.get(
    "/api/v1/conversations",
    response_model=list[ConversationSummaryRead],
)
async def list_conversations(
    actor: Annotated[TenantContext, Depends(require_query_role)],
    store: Annotated[ConversationStore, Depends(get_conversation_store)],
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[ConversationSummaryRead]:
    """List the caller's persisted conversations ordered by most recent activity."""
    items = await store.list_conversations(actor=actor, limit=limit, offset=offset)
    return [
        ConversationSummaryRead(
            id=item.id,
            title=item.title,
            turn_count=item.turn_count,
            created_at=item.created_at,
            updated_at=item.updated_at,
        )
        for item in items
    ]


@conversation_router.get(
    "/api/v1/conversations/{conversation_id}",
    response_model=ConversationDetailResponse,
)
async def get_conversation(
    conversation_id: UUID,
    actor: Annotated[TenantContext, Depends(require_query_role)],
    store: Annotated[ConversationStore, Depends(get_conversation_store)],
) -> ConversationDetailResponse:
    """Load a caller-owned conversation with live OpenFGA BatchCheck + FORCE RLS filtering."""
    conv_id = _require_non_nil_uuid(conversation_id, field_name="conversation_id")
    detail = await store.get_conversation_detail(actor=actor, conversation_id=conv_id)
    if detail is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Conversation not found.",
        )

    turns_out: list[ConversationTurnRead] = []
    for turn in detail.turns:
        feedback_model = (
            TurnFeedbackResponse(
                turn_id=turn.feedback.turn_id,
                rating=1 if turn.feedback.rating == 1 else -1,
                comment=turn.feedback.comment,
                updated_at=turn.feedback.updated_at,
            )
            if turn.feedback is not None
            else None
        )
        turns_out.append(
            ConversationTurnRead(
                id=turn.id,
                turn_index=turn.turn_index,
                redacted_query=turn.redacted_query,
                condensed_query=turn.condensed_query,
                scrubbed_answer=turn.scrubbed_answer,
                citations=[GroundedCitation.model_validate(c) for c in turn.citations],
                citation_map={
                    k: CitationMapEntry.model_validate(v) for k, v in turn.citation_map.items()
                },
                cache_hit=turn.cache_hit,
                acl_scope_hash_prefix=turn.acl_scope_hash_prefix,
                confidence_refused=turn.confidence_refused,
                spotlighting_applied=turn.spotlighting_applied,
                synthesizer_model=turn.synthesizer_model,
                access_revoked=turn.access_revoked,
                feedback=feedback_model,
                created_at=turn.created_at,
            )
        )

    return ConversationDetailResponse(
        id=detail.id,
        title=detail.title,
        created_at=detail.created_at,
        updated_at=detail.updated_at,
        turns=turns_out,
    )


@conversation_router.delete(
    "/api/v1/conversations/{conversation_id}",
    response_model=ConversationDeleteResponse,
)
async def delete_conversation(
    conversation_id: UUID,
    request: Request,
    actor: Annotated[TenantContext, Depends(require_query_role)],
    store: Annotated[ConversationStore, Depends(get_conversation_store)],
) -> ConversationDeleteResponse:
    """Delete a caller-owned conversation, its turns/feedback, and best-effort Redis keys."""
    conv_id = _require_non_nil_uuid(conversation_id, field_name="conversation_id")
    deleted = await store.delete_conversation(
        actor=actor,
        conversation_id=conv_id,
        ip_address=_extract_client_ip(request),
    )
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Conversation not found.",
        )

    # Best-effort cleanup of hot Redis session memory keys for this conversation.
    runtime = get_query_runtime(request)
    answer_svc = getattr(runtime, "_answer_service", None)
    sess_mem = getattr(answer_svc, "session_memory", None)
    if sess_mem is not None and hasattr(sess_mem, "delete_session"):
        try:
            await sess_mem.delete_session(actor=actor, session_id=conv_id)
        except Exception as exc:
            logger.warning("Best-effort Redis session delete failed (%s).", type(exc).__name__)

    return ConversationDeleteResponse(conversation_id=conv_id)


@conversation_router.post(
    "/api/v1/conversations/{conversation_id}/turns/{turn_id}/feedback",
    response_model=TurnFeedbackResponse,
)
async def submit_turn_feedback(
    conversation_id: UUID,
    turn_id: UUID,
    payload: TurnFeedbackRequest,
    request: Request,
    actor: Annotated[TenantContext, Depends(require_query_role)],
    store: Annotated[ConversationStore, Depends(get_conversation_store)],
) -> TurnFeedbackResponse:
    """Upsert thumbs up (+1) or thumbs down (-1) feedback on a caller-owned turn."""
    conv_id = _require_non_nil_uuid(conversation_id, field_name="conversation_id")
    tid = _require_non_nil_uuid(turn_id, field_name="turn_id")
    saved = await store.upsert_turn_feedback(
        actor=actor,
        conversation_id=conv_id,
        turn_id=tid,
        rating=payload.rating,
        comment=payload.comment,
        ip_address=_extract_client_ip(request),
    )
    if saved is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Conversation turn not found.",
        )
    return TurnFeedbackResponse(
        turn_id=saved.turn_id,
        rating=1 if saved.rating == 1 else -1,
        comment=saved.comment,
        updated_at=saved.updated_at,
    )


@conversation_router.delete(
    "/api/v1/conversations/{conversation_id}/turns/{turn_id}/feedback",
    response_model=TurnFeedbackDeleteResponse,
)
async def delete_turn_feedback(
    conversation_id: UUID,
    turn_id: UUID,
    request: Request,
    actor: Annotated[TenantContext, Depends(require_query_role)],
    store: Annotated[ConversationStore, Depends(get_conversation_store)],
) -> TurnFeedbackDeleteResponse:
    """Remove the caller's feedback rating from a conversation turn."""
    conv_id = _require_non_nil_uuid(conversation_id, field_name="conversation_id")
    tid = _require_non_nil_uuid(turn_id, field_name="turn_id")
    deleted = await store.delete_turn_feedback(
        actor=actor,
        conversation_id=conv_id,
        turn_id=tid,
        ip_address=_extract_client_ip(request),
    )
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Feedback entry not found.",
        )
    return TurnFeedbackDeleteResponse(turn_id=tid)
