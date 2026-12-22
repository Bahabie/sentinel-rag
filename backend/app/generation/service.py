"""Grounded answer orchestration layering Spotlighting & SessionMemory over GroundedQueryService."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from uuid import UUID

from backend.app.generation.spotlighting import CANONICAL_REFUSAL_TEXT, SpotlightingEngine
from backend.app.generation.synthesizer import AnswerSynthesizer, GroundedExtractiveSynthesizer
from backend.app.memory.session_memory import ConversationTurn, SessionMemoryStore
from backend.app.retrieval.expansion import ExpandedCitation
from backend.app.retrieval.query_service import GroundedQueryService
from backend.app.retrieval.service import MAX_QUERY_CHARS, _validate_query_text
from backend.app.security.context import NIL_UUID, TenantContext


@dataclass(frozen=True, slots=True)
class GroundedAnswerOutcome:
    """Outcome of Spotlighting-protected grounded synthesis and optional session memory."""

    answer: str
    citations: tuple[ExpandedCitation, ...]
    cited_indices: tuple[int, ...]
    cache_hit: bool
    acl_scope_hash_prefix: str | None
    confidence_refused: bool
    spotlighting_applied: bool
    synthesizer_model: str
    session_id: UUID | None = None


def _compose_contextual_retrieval_query(
    *,
    current_query: str,
    prior_turns: tuple[ConversationTurn, ...],
) -> str:
    """Prepend bounded redacted prior-turn question context for multi-turn retrieval recall."""
    if not prior_turns:
        return current_query
    last_question = prior_turns[-1].redacted_query.strip()
    if not last_question or last_question.casefold() == current_query.casefold():
        return current_query
    combined = f"{last_question} {current_query}".strip()
    if len(combined) <= MAX_QUERY_CHARS:
        return combined
    return current_query


class AnswerService:
    """Coordinates SessionMemoryStore, GroundedQueryService, SpotlightingEngine, and Synthesizer."""

    def __init__(
        self,
        *,
        query_service: GroundedQueryService,
        synthesizer: AnswerSynthesizer | None = None,
        session_memory: SessionMemoryStore | None = None,
        spotlighting: SpotlightingEngine | None = None,
    ) -> None:
        self._query_service = query_service
        self._synthesizer: AnswerSynthesizer = synthesizer or GroundedExtractiveSynthesizer()
        self._session_memory = session_memory
        self._spotlighting = spotlighting or SpotlightingEngine()

    @property
    def query_service(self) -> GroundedQueryService:
        """Underlying zero-trust GroundedQueryService."""
        return self._query_service

    @property
    def synthesizer(self) -> AnswerSynthesizer:
        """Active AnswerSynthesizer implementation."""
        return self._synthesizer

    @property
    def session_memory(self) -> SessionMemoryStore | None:
        """Optional Redis-backed SessionMemoryStore."""
        return self._session_memory

    async def aclose(self) -> None:
        """Close synthesizer and session memory resources in independent guards."""
        for resource in (self._synthesizer, self._session_memory):
            aclose = getattr(resource, "aclose", None)
            if aclose is not None:
                with contextlib.suppress(Exception):
                    await aclose()

    async def execute_answer(
        self,
        *,
        actor: TenantContext,
        query: str,
        top_k: int = 20,
        rerank_top_n: int = 5,
        use_cache: bool = True,
        session_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> GroundedAnswerOutcome:
        """Execute multi-turn session lookup, authorized retrieval, Spotlighting, and synthesis."""
        if not isinstance(actor, TenantContext):
            raise TypeError("actor must be a verified TenantContext instance.")
        cleaned_query = _validate_query_text(query)
        if session_id is not None:
            if not isinstance(session_id, UUID):
                raise TypeError("session_id must be a UUID when provided.")
            if session_id == NIL_UUID:
                raise ValueError("Nil session_id is forbidden.")

        prior_turns: tuple[ConversationTurn, ...] = ()
        if session_id is not None and self._session_memory is not None:
            prior_turns = await self._session_memory.load_turns(
                actor=actor,
                session_id=session_id,
                ip_address=ip_address,
            )

        retrieval_query = _compose_contextual_retrieval_query(
            current_query=cleaned_query,
            prior_turns=prior_turns,
        )
        # Prevent private multi-turn follow-up context from reading/writing shared @acl_scope_hash
        # cache entries, while still honoring semantic cache on Turn 1 (prior_turns empty).
        effective_use_cache = bool(use_cache and not prior_turns)

        retrieval_outcome = await self._query_service.execute_query(
            actor=actor,
            query=retrieval_query,
            top_k=top_k,
            rerank_top_n=rerank_top_n,
            use_cache=effective_use_cache,
            ip_address=ip_address,
        )

        if retrieval_outcome.confidence_refused or not retrieval_outcome.citations:
            return GroundedAnswerOutcome(
                answer=CANONICAL_REFUSAL_TEXT,
                citations=(),
                cited_indices=(),
                cache_hit=retrieval_outcome.cache_hit,
                acl_scope_hash_prefix=retrieval_outcome.acl_scope_hash_prefix,
                confidence_refused=True,
                spotlighting_applied=False,
                synthesizer_model=self._synthesizer.model_id,
                session_id=session_id,
            )

        spotlighted = self._spotlighting.build_context(
            query=cleaned_query,
            citations=retrieval_outcome.citations,
            prior_turns=prior_turns,
        )
        draft = await self._synthesizer.synthesize(
            query=cleaned_query,
            citations=retrieval_outcome.citations,
            spotlighted=spotlighted,
            prior_turns=prior_turns,
        )

        if draft.refused or not draft.cited_indices:
            return GroundedAnswerOutcome(
                answer=CANONICAL_REFUSAL_TEXT,
                citations=(),
                cited_indices=(),
                cache_hit=retrieval_outcome.cache_hit,
                acl_scope_hash_prefix=retrieval_outcome.acl_scope_hash_prefix,
                confidence_refused=True,
                spotlighting_applied=True,
                synthesizer_model=self._synthesizer.model_id,
                session_id=session_id,
            )

        # Record Turn 1 (even on cache_hit=True!) and subsequent non-refused turns to session memory
        if session_id is not None and self._session_memory is not None:
            cited_doc_ids = tuple(
                dict.fromkeys(
                    retrieval_outcome.citations[idx - 1].document_id
                    for idx in draft.cited_indices
                    if 1 <= idx <= len(retrieval_outcome.citations)
                )
            )
            await self._session_memory.append_turn(
                actor=actor,
                session_id=session_id,
                raw_query=cleaned_query,
                scrubbed_answer=draft.answer,
                cited_document_ids=cited_doc_ids,
                ip_address=ip_address,
            )

        return GroundedAnswerOutcome(
            answer=draft.answer,
            citations=retrieval_outcome.citations,
            cited_indices=draft.cited_indices,
            cache_hit=retrieval_outcome.cache_hit,
            acl_scope_hash_prefix=retrieval_outcome.acl_scope_hash_prefix,
            confidence_refused=False,
            spotlighting_applied=True,
            synthesizer_model=self._synthesizer.model_id,
            session_id=session_id,
        )
