"""Spotlighting indirect prompt-injection defense and grounded answer synthesis."""

from backend.app.generation.condenser import (
    FallbackConcatQueryCondenser,
    OpenAICompatibleQueryCondenser,
    QueryCondenser,
    build_query_condenser_from_settings,
    compose_contextual_retrieval_query,
)
from backend.app.generation.service import (
    AnswerService,
    AnswerStreamDelta,
    AnswerStreamDone,
    AnswerStreamEvent,
    AnswerStreamMeta,
    GroundedAnswerOutcome,
)
from backend.app.generation.spotlighting import (
    CANONICAL_REFUSAL_TEXT,
    DATAMARK_TOKEN,
    SYSTEM_PROMPT_CANARY_PHRASE,
    SpotlightedContext,
    SpotlightingEngine,
    datamark_untrusted_text,
    extract_clean_citation_spans,
    is_prompt_injection_span,
    strip_untrusted_control_and_markers,
)
from backend.app.generation.streaming import (
    SentenceStreamVerifier,
    StreamVerificationFinal,
    VerifiedStreamChunk,
)
from backend.app.generation.synthesizer import (
    AnswerSynthesizer,
    GroundedExtractiveSynthesizer,
    OpenAICompatibleSynthesizer,
    SynthesisError,
    SynthesizedDraft,
    build_synthesizer_from_settings,
    contains_spotlighting_leak,
    filter_valid_citations,
    verify_synthesized_output,
)

__all__ = [
    "AnswerService",
    "AnswerStreamDelta",
    "AnswerStreamDone",
    "AnswerStreamEvent",
    "AnswerStreamMeta",
    "AnswerSynthesizer",
    "CANONICAL_REFUSAL_TEXT",
    "DATAMARK_TOKEN",
    "FallbackConcatQueryCondenser",
    "GroundedAnswerOutcome",
    "GroundedExtractiveSynthesizer",
    "OpenAICompatibleQueryCondenser",
    "OpenAICompatibleSynthesizer",
    "QueryCondenser",
    "SYSTEM_PROMPT_CANARY_PHRASE",
    "SentenceStreamVerifier",
    "SpotlightedContext",
    "SpotlightingEngine",
    "StreamVerificationFinal",
    "SynthesisError",
    "SynthesizedDraft",
    "VerifiedStreamChunk",
    "build_query_condenser_from_settings",
    "build_synthesizer_from_settings",
    "compose_contextual_retrieval_query",
    "contains_spotlighting_leak",
    "datamark_untrusted_text",
    "extract_clean_citation_spans",
    "filter_valid_citations",
    "is_prompt_injection_span",
    "strip_untrusted_control_and_markers",
    "verify_synthesized_output",
]
