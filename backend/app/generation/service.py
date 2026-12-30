"""Grounded answer orchestration layering Spotlighting, Condenser & Memory over Retrieval."""

from __future__ import annotations

import contextlib
import logging
import time
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

from backend.app.db.session import InactiveTenantError
from backend.app.generation.condenser import (
    QueryCondenser,
    compose_contextual_retrieval_query,
)
from backend.app.generation.spotlighting import (
    CANONICAL_REFUSAL_TEXT,
    SpotlightedContext,
    SpotlightingEngine,
)
from backend.app.generation.streaming import SentenceStreamVerifier
from backend.app.generation.synthesizer import AnswerSynthesizer, GroundedExtractiveSynthesizer
from backend.app.memory.session_memory import (
    ConversationTurn,
    SessionMemoryStore,
    SessionOwnershipError,
)
from backend.app.observability.metrics import observe_rag_stage, record_answer_outcome
from backend.app.observability.tracing import get_tracer
from backend.app.retrieval.expansion import ExpandedCitation
from backend.app.retrieval.query_service import GroundedQueryOutcome, GroundedQueryService
from backend.app.retrieval.service import _validate_query_text
from backend.app.security.context import NIL_UUID, TenantContext

logger = logging.getLogger(__name__)


class PersistentConversationStore(Protocol):
    """Protocol for RLS-enforced persisted conversation history storage."""

    async def load_prior_turns(
        self,
        *,
        actor: TenantContext,
        conversation_id: UUID,
        max_turns: int = 6,
        ip_address: str | None = None,
    ) -> tuple[ConversationTurn, ...]: ...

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
    ) -> UUID: ...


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
    turn_id: UUID | None = None
    condensed_query: str | None = None


@dataclass(frozen=True, slots=True)
class AnswerStreamMeta:
    """Initial SSE metadata emitted once retrieval and Spotlighting setup succeed."""

    citations: tuple[ExpandedCitation, ...]
    cache_hit: bool
    acl_scope_hash_prefix: str | None
    confidence_refused: bool
    spotlighting_applied: bool
    synthesizer_model: str
    session_id: UUID | None


@dataclass(frozen=True, slots=True)
class AnswerStreamDelta:
    """Single Spotlighting-verified sentence slice safe for progressive UI display."""

    text: str
    cited_indices: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class AnswerStreamDone:
    """Authoritative final SSE event after full-answer Spotlighting verification."""

    outcome: GroundedAnswerOutcome


AnswerStreamEvent = AnswerStreamMeta | AnswerStreamDelta | AnswerStreamDone


@dataclass(frozen=True, slots=True)
class PreparedAnswerStream:
    """Pre-stream validated state so HTTP 403/429/503 fail before opening text/event-stream."""

    actor: TenantContext
    cleaned_query: str
    retrieval_query: str
    prior_turns: tuple[ConversationTurn, ...]
    retrieval_outcome: GroundedQueryOutcome
    spotlighted: SpotlightedContext | None
    session_id: UUID | None
    ip_address: str | None


def _compose_contextual_retrieval_query(
    *,
    current_query: str,
    prior_turns: tuple[ConversationTurn, ...],
) -> str:
    """Backwards-compatible alias delegating to condenser fallback."""
    return compose_contextual_retrieval_query(
        current_query=current_query,
        prior_turns=prior_turns,
    )


class AnswerService:
    """Coordinates SessionMemory, ConversationStore, Condenser, Retrieval & Spotlighting."""

    def __init__(
        self,
        *,
        query_service: GroundedQueryService,
        synthesizer: AnswerSynthesizer | None = None,
        session_memory: SessionMemoryStore | None = None,
        conversation_store: PersistentConversationStore | None = None,
        query_condenser: QueryCondenser | None = None,
        spotlighting: SpotlightingEngine | None = None,
    ) -> None:
        self._query_service = query_service
        self._synthesizer: AnswerSynthesizer = synthesizer or GroundedExtractiveSynthesizer()
        self._session_memory = session_memory
        self._conversation_store = conversation_store
        self._query_condenser = query_condenser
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

    @property
    def conversation_store(self) -> PersistentConversationStore | None:
        """Optional RLS-enforced Postgres ConversationStore."""
        return self._conversation_store

    async def aclose(self) -> None:
        """Close synthesizer, condenser, and session memory resources in independent guards."""
        for resource in (self._synthesizer, self._query_condenser, self._session_memory):
            aclose = getattr(resource, "aclose", None)
            if aclose is not None:
                with contextlib.suppress(Exception):
                    await aclose()

    async def _load_prior_turns(
        self,
        *,
        actor: TenantContext,
        session_id: UUID | None,
        ip_address: str | None,
    ) -> tuple[ConversationTurn, ...]:
        if session_id is None:
            return ()
        prior_turns: tuple[ConversationTurn, ...] = ()
        if self._session_memory is not None:
            prior_turns = await self._session_memory.load_turns(
                actor=actor,
                session_id=session_id,
                ip_address=ip_address,
            )
        if not prior_turns and self._conversation_store is not None:
            try:
                prior_turns = await self._conversation_store.load_prior_turns(
                    actor=actor,
                    conversation_id=session_id,
                    ip_address=ip_address,
                )
            except (SessionOwnershipError, InactiveTenantError):
                raise
            except Exception as exc:
                logger.warning(
                    "ConversationStore prior-turn load degraded (%s).",
                    type(exc).__name__,
                )
                return ()
        return prior_turns

    async def _condense_query(
        self,
        *,
        cleaned_query: str,
        prior_turns: tuple[ConversationTurn, ...],
    ) -> str:
        if not prior_turns:
            return cleaned_query
        tracer = get_tracer("sentinel-rag.generation")
        with tracer.start_as_current_span("rag.condense"):
            if self._query_condenser is not None:
                return await self._query_condenser.condense(
                    current_query=cleaned_query,
                    prior_turns=prior_turns,
                )
            return compose_contextual_retrieval_query(
                current_query=cleaned_query,
                prior_turns=prior_turns,
            )

    async def _persist_turn(
        self,
        *,
        actor: TenantContext,
        session_id: UUID | None,
        cleaned_query: str,
        condensed_query: str | None,
        answer: str,
        citations: tuple[ExpandedCitation, ...],
        cited_indices: tuple[int, ...],
        cache_hit: bool,
        acl_scope_hash_prefix: str | None,
        confidence_refused: bool,
        spotlighting_applied: bool,
        ip_address: str | None,
    ) -> UUID | None:
        if session_id is None or confidence_refused or not cited_indices:
            return None

        cited_doc_ids = tuple(
            dict.fromkeys(
                citations[idx - 1].document_id
                for idx in cited_indices
                if 1 <= idx <= len(citations)
            )
        )
        if self._session_memory is not None:
            await self._session_memory.append_turn(
                actor=actor,
                session_id=session_id,
                raw_query=cleaned_query,
                scrubbed_answer=answer,
                cited_document_ids=cited_doc_ids,
                ip_address=ip_address,
            )

        turn_id: UUID | None = None
        if self._conversation_store is not None:
            try:
                turn_id = await self._conversation_store.append_turn(
                    actor=actor,
                    conversation_id=session_id,
                    raw_query=cleaned_query,
                    condensed_query=condensed_query,
                    scrubbed_answer=answer,
                    citations=citations,
                    cited_indices=cited_indices,
                    cache_hit=cache_hit,
                    acl_scope_hash_prefix=acl_scope_hash_prefix,
                    confidence_refused=confidence_refused,
                    spotlighting_applied=spotlighting_applied,
                    synthesizer_model=self._synthesizer.model_id,
                    ip_address=ip_address,
                )
            except (SessionOwnershipError, InactiveTenantError):
                raise
            except Exception as exc:
                logger.warning(
                    "ConversationStore turn persistence degraded (%s).",
                    type(exc).__name__,
                )
                return None
        return turn_id

    async def prepare_answer_stream(
        self,
        *,
        actor: TenantContext,
        query: str,
        top_k: int = 20,
        rerank_top_n: int = 5,
        use_cache: bool = True,
        session_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> PreparedAnswerStream:
        """Run validation, ownership, condensation, retrieval, and Spotlighting before SSE."""
        if not isinstance(actor, TenantContext):
            raise TypeError("actor must be a verified TenantContext instance.")
        cleaned_query = _validate_query_text(query)
        if session_id is not None:
            if not isinstance(session_id, UUID):
                raise TypeError("session_id must be a UUID when provided.")
            if session_id == NIL_UUID:
                raise ValueError("Nil session_id is forbidden.")

        prior_turns = await self._load_prior_turns(
            actor=actor,
            session_id=session_id,
            ip_address=ip_address,
        )
        retrieval_query = await self._condense_query(
            cleaned_query=cleaned_query,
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

        spotlighted: SpotlightedContext | None = None
        if not retrieval_outcome.confidence_refused and retrieval_outcome.citations:
            spotlighted = self._spotlighting.build_context(
                query=cleaned_query,
                citations=retrieval_outcome.citations,
                prior_turns=prior_turns,
            )

        return PreparedAnswerStream(
            actor=actor,
            cleaned_query=cleaned_query,
            retrieval_query=retrieval_query,
            prior_turns=prior_turns,
            retrieval_outcome=retrieval_outcome,
            spotlighted=spotlighted,
            session_id=session_id,
            ip_address=ip_address,
        )

    async def stream_prepared(
        self,
        prepared: PreparedAnswerStream,
    ) -> AsyncIterator[AnswerStreamEvent]:
        """Yield meta, sentence-verified deltas, and authoritative done event."""
        retrieval = prepared.retrieval_outcome
        condensed = (
            prepared.retrieval_query
            if prepared.prior_turns and prepared.retrieval_query != prepared.cleaned_query
            else None
        )

        if retrieval.confidence_refused or not retrieval.citations or prepared.spotlighted is None:
            outcome = GroundedAnswerOutcome(
                answer=CANONICAL_REFUSAL_TEXT,
                citations=(),
                cited_indices=(),
                cache_hit=retrieval.cache_hit,
                acl_scope_hash_prefix=retrieval.acl_scope_hash_prefix,
                confidence_refused=True,
                spotlighting_applied=False,
                synthesizer_model=self._synthesizer.model_id,
                session_id=prepared.session_id,
                turn_id=None,
                condensed_query=condensed,
            )
            yield AnswerStreamMeta(
                citations=(),
                cache_hit=outcome.cache_hit,
                acl_scope_hash_prefix=outcome.acl_scope_hash_prefix,
                confidence_refused=True,
                spotlighting_applied=False,
                synthesizer_model=outcome.synthesizer_model,
                session_id=outcome.session_id,
            )
            record_answer_outcome(
                endpoint="answer_stream",
                refused=True,
                spotlighting_applied=False,
                cache_hit=outcome.cache_hit,
            )
            yield AnswerStreamDone(outcome=outcome)
            return

        spotlighted = prepared.spotlighted
        yield AnswerStreamMeta(
            citations=retrieval.citations,
            cache_hit=retrieval.cache_hit,
            acl_scope_hash_prefix=retrieval.acl_scope_hash_prefix,
            confidence_refused=False,
            spotlighting_applied=True,
            synthesizer_model=self._synthesizer.model_id,
            session_id=prepared.session_id,
        )

        verifier = SentenceStreamVerifier(
            num_citations=len(retrieval.citations),
            fence_nonce=spotlighted.fence_nonce,
        )
        aborted = False
        tracer = get_tracer("sentinel-rag.generation")
        t_synth = time.perf_counter()
        with tracer.start_as_current_span("rag.synthesize") as synth_span:
            synth_span.set_attribute("sentinel.synthesizer_model", self._synthesizer.model_id)
            synth_span.set_attribute("sentinel.spotlighting_applied", True)
            async for raw_piece in self._synthesizer.synthesize_stream(
                query=prepared.cleaned_query,
                citations=retrieval.citations,
                spotlighted=spotlighted,
                prior_turns=prepared.prior_turns,
            ):
                chunks, aborted = verifier.push(raw_piece)
                for chunk in chunks:
                    yield AnswerStreamDelta(text=chunk.text, cited_indices=chunk.cited_indices)
                if aborted:
                    break
        observe_rag_stage(stage="synthesize", duration_seconds=time.perf_counter() - t_synth)

        tail_chunks, final_check = verifier.finish()
        if not final_check.aborted_for_safety:
            for chunk in tail_chunks:
                yield AnswerStreamDelta(text=chunk.text, cited_indices=chunk.cited_indices)

        draft = final_check.draft
        if draft.refused or not draft.cited_indices:
            outcome = GroundedAnswerOutcome(
                answer=CANONICAL_REFUSAL_TEXT,
                citations=(),
                cited_indices=(),
                cache_hit=retrieval.cache_hit,
                acl_scope_hash_prefix=retrieval.acl_scope_hash_prefix,
                confidence_refused=True,
                spotlighting_applied=True,
                synthesizer_model=self._synthesizer.model_id,
                session_id=prepared.session_id,
                turn_id=None,
                condensed_query=condensed,
            )
            record_answer_outcome(
                endpoint="answer_stream",
                refused=True,
                spotlighting_applied=True,
                cache_hit=retrieval.cache_hit,
            )
            yield AnswerStreamDone(outcome=outcome)
            return

        turn_id = await self._persist_turn(
            actor=prepared.actor,
            session_id=prepared.session_id,
            cleaned_query=prepared.cleaned_query,
            condensed_query=condensed,
            answer=draft.answer,
            citations=retrieval.citations,
            cited_indices=draft.cited_indices,
            cache_hit=retrieval.cache_hit,
            acl_scope_hash_prefix=retrieval.acl_scope_hash_prefix,
            confidence_refused=False,
            spotlighting_applied=True,
            ip_address=prepared.ip_address,
        )
        outcome = GroundedAnswerOutcome(
            answer=draft.answer,
            citations=retrieval.citations,
            cited_indices=draft.cited_indices,
            cache_hit=retrieval.cache_hit,
            acl_scope_hash_prefix=retrieval.acl_scope_hash_prefix,
            confidence_refused=False,
            spotlighting_applied=True,
            synthesizer_model=self._synthesizer.model_id,
            session_id=prepared.session_id,
            turn_id=turn_id,
            condensed_query=condensed,
        )
        record_answer_outcome(
            endpoint="answer_stream",
            refused=False,
            spotlighting_applied=True,
            cache_hit=retrieval.cache_hit,
        )
        yield AnswerStreamDone(outcome=outcome)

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
        """Execute multi-turn session lookup, condensation, retrieval, Spotlighting & synthesis."""
        prepared = await self.prepare_answer_stream(
            actor=actor,
            query=query,
            top_k=top_k,
            rerank_top_n=rerank_top_n,
            use_cache=use_cache,
            session_id=session_id,
            ip_address=ip_address,
        )
        retrieval = prepared.retrieval_outcome
        condensed = (
            prepared.retrieval_query
            if prepared.prior_turns and prepared.retrieval_query != prepared.cleaned_query
            else None
        )

        if retrieval.confidence_refused or not retrieval.citations or prepared.spotlighted is None:
            record_answer_outcome(
                endpoint="answer",
                refused=True,
                spotlighting_applied=False,
                cache_hit=retrieval.cache_hit,
            )
            return GroundedAnswerOutcome(
                answer=CANONICAL_REFUSAL_TEXT,
                citations=(),
                cited_indices=(),
                cache_hit=retrieval.cache_hit,
                acl_scope_hash_prefix=retrieval.acl_scope_hash_prefix,
                confidence_refused=True,
                spotlighting_applied=False,
                synthesizer_model=self._synthesizer.model_id,
                session_id=prepared.session_id,
                turn_id=None,
                condensed_query=condensed,
            )

        tracer = get_tracer("sentinel-rag.generation")
        t_synth = time.perf_counter()
        with tracer.start_as_current_span("rag.synthesize") as synth_span:
            synth_span.set_attribute("sentinel.synthesizer_model", self._synthesizer.model_id)
            synth_span.set_attribute("sentinel.spotlighting_applied", True)
            draft = await self._synthesizer.synthesize(
                query=prepared.cleaned_query,
                citations=retrieval.citations,
                spotlighted=prepared.spotlighted,
                prior_turns=prepared.prior_turns,
            )
        observe_rag_stage(stage="synthesize", duration_seconds=time.perf_counter() - t_synth)

        if draft.refused or not draft.cited_indices:
            record_answer_outcome(
                endpoint="answer",
                refused=True,
                spotlighting_applied=True,
                cache_hit=retrieval.cache_hit,
            )
            return GroundedAnswerOutcome(
                answer=CANONICAL_REFUSAL_TEXT,
                citations=(),
                cited_indices=(),
                cache_hit=retrieval.cache_hit,
                acl_scope_hash_prefix=retrieval.acl_scope_hash_prefix,
                confidence_refused=True,
                spotlighting_applied=True,
                synthesizer_model=self._synthesizer.model_id,
                session_id=prepared.session_id,
                turn_id=None,
                condensed_query=condensed,
            )

        turn_id = await self._persist_turn(
            actor=prepared.actor,
            session_id=prepared.session_id,
            cleaned_query=prepared.cleaned_query,
            condensed_query=condensed,
            answer=draft.answer,
            citations=retrieval.citations,
            cited_indices=draft.cited_indices,
            cache_hit=retrieval.cache_hit,
            acl_scope_hash_prefix=retrieval.acl_scope_hash_prefix,
            confidence_refused=False,
            spotlighting_applied=True,
            ip_address=prepared.ip_address,
        )

        record_answer_outcome(
            endpoint="answer",
            refused=False,
            spotlighting_applied=True,
            cache_hit=retrieval.cache_hit,
        )
        return GroundedAnswerOutcome(
            answer=draft.answer,
            citations=retrieval.citations,
            cited_indices=draft.cited_indices,
            cache_hit=retrieval.cache_hit,
            acl_scope_hash_prefix=retrieval.acl_scope_hash_prefix,
            confidence_refused=False,
            spotlighting_applied=True,
            synthesizer_model=self._synthesizer.model_id,
            session_id=prepared.session_id,
            turn_id=turn_id,
            condensed_query=condensed,
        )
