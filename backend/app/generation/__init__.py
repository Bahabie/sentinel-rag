"""Spotlighting indirect prompt-injection defense and grounded answer synthesis."""

from backend.app.generation.service import AnswerService, GroundedAnswerOutcome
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
from backend.app.generation.synthesizer import (
    AnswerSynthesizer,
    GroundedExtractiveSynthesizer,
    OpenAICompatibleSynthesizer,
    SynthesisError,
    SynthesizedDraft,
    build_synthesizer_from_settings,
    verify_synthesized_output,
)

__all__ = [
    "AnswerService",
    "AnswerSynthesizer",
    "CANONICAL_REFUSAL_TEXT",
    "DATAMARK_TOKEN",
    "GroundedAnswerOutcome",
    "GroundedExtractiveSynthesizer",
    "OpenAICompatibleSynthesizer",
    "SYSTEM_PROMPT_CANARY_PHRASE",
    "SpotlightedContext",
    "SpotlightingEngine",
    "SynthesisError",
    "SynthesizedDraft",
    "build_synthesizer_from_settings",
    "datamark_untrusted_text",
    "extract_clean_citation_spans",
    "is_prompt_injection_span",
    "strip_untrusted_control_and_markers",
    "verify_synthesized_output",
]
