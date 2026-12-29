"""Sentence-buffered Spotlighting verifier protecting streaming SSE answer output."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass

from backend.app.generation.spotlighting import (
    CANONICAL_REFUSAL_TEXT,
    DATAMARK_TOKEN,
    is_prompt_injection_span,
)
from backend.app.generation.synthesizer import (
    SynthesizedDraft,
    _strip_exfiltration_markup,
    contains_spotlighting_leak,
    filter_valid_citations,
    verify_synthesized_output,
)

logger = logging.getLogger(__name__)

_SENTENCE_BOUNDARY_RE = re.compile(r"(\n|[.!?]\s+)")
_INLINE_CITATION_TAG_RE = re.compile(r"\[\d{1,3}\]")


@dataclass(frozen=True, slots=True)
class VerifiedStreamChunk:
    """Spotlighting-verified answer slice safe to emit over SSE."""

    text: str
    cited_indices: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class StreamVerificationFinal:
    """Authoritative final draft after end-of-stream verification."""

    draft: SynthesizedDraft
    aborted_for_safety: bool


def _has_open_markup(prefix: str) -> bool:
    """Avoid splitting inside unclosed Markdown images/links, HTML tags, or [k] citations."""
    if prefix.count("<") > prefix.count(">"):
        return True
    if prefix.count("[") > prefix.count("]"):
        return True
    # Check for unclosed Markdown link/image destination like ![alt](https://...
    last_open_paren = prefix.rfind("](")
    if last_open_paren != -1 and prefix.find(")", last_open_paren + 2) == -1:
        return True
    return False


class SentenceStreamVerifier:
    """Buffers streaming LLM deltas into sentences and enforces Spotlighting before emission."""

    def __init__(
        self,
        *,
        num_citations: int,
        fence_nonce: str,
        max_uncited_hold_chars: int = 400,
        max_total_chars: int = 32768,
    ) -> None:
        self._num_citations = num_citations
        self._fence_nonce = fence_nonce
        self._max_uncited_hold_chars = max_uncited_hold_chars
        self._max_total_chars = max_total_chars

        self._raw_accumulated = ""
        self._pending_buffer = ""
        self._held_raw_sentences: list[str] = []
        self._has_valid_citation = False
        self._emitted_any = False
        self._aborted = False
        self._seen_cited_indices: list[int] = []

    @property
    def aborted(self) -> bool:
        """True if the stream tripped a Spotlighting leak, injection, or size guard."""
        return self._aborted

    def _abort(self) -> None:
        self._aborted = True
        self._pending_buffer = ""
        self._held_raw_sentences.clear()

    def _pop_complete_sentences(self) -> list[str]:
        completed: list[str] = []
        search_from = 0
        while True:
            match = _SENTENCE_BOUNDARY_RE.search(self._pending_buffer, pos=search_from)
            if match is None:
                break
            boundary_end = match.end()
            # Keep sentence terminator attached (strip only trailing horizontal whitespace)
            candidate = self._pending_buffer[:boundary_end]
            trimmed = candidate.strip()
            if not trimmed:
                self._pending_buffer = self._pending_buffer[boundary_end:]
                search_from = 0
                continue
            if _has_open_markup(trimmed):
                search_from = boundary_end
                continue
            completed.append(trimmed)
            self._pending_buffer = self._pending_buffer[boundary_end:]
            search_from = 0
        return completed

    def _process_sentence(self, raw_sentence: str) -> VerifiedStreamChunk | None:
        cleaned = raw_sentence.replace(DATAMARK_TOKEN, "").strip()
        if not cleaned:
            return None
        if contains_spotlighting_leak(cleaned, fence_nonce=self._fence_nonce):
            logger.warning("Streaming output tripped Spotlighting leak guard before emission.")
            self._abort()
            return None
        if is_prompt_injection_span(cleaned):
            logger.warning("Streaming output tripped prompt-injection guard before emission.")
            self._abort()
            return None

        if not self._has_valid_citation:
            self._held_raw_sentences.append(cleaned)
            combined_raw = " ".join(self._held_raw_sentences)
            if len(combined_raw) > self._max_total_chars:
                logger.warning("Streaming output exceeded safe total buffer limit.")
                self._abort()
                return None
            # Attempt full verification on held sentences: emit only once >= 1 valid [1..N] exists.
            exfil_clean = _strip_exfiltration_markup(combined_raw).strip()
            if not exfil_clean:
                return None
            if is_prompt_injection_span(exfil_clean):
                self._abort()
                return None
            sanitized_text, valid_indices = filter_valid_citations(
                exfil_clean,
                num_citations=self._num_citations,
            )
            prose_only = _INLINE_CITATION_TAG_RE.sub("", sanitized_text)
            if not valid_indices or not any(ch.isalnum() for ch in prose_only):
                # Hold until a valid citation arrives or finish() refuses the entire response.
                return None
            draft = verify_synthesized_output(
                combined_raw,
                num_citations=self._num_citations,
                fence_nonce=self._fence_nonce,
            )
            if draft.refused:
                self._abort()
                return None
            self._held_raw_sentences.clear()
            self._has_valid_citation = True
            self._emitted_any = True
            for idx in draft.cited_indices:
                if idx not in self._seen_cited_indices:
                    self._seen_cited_indices.append(idx)
            return VerifiedStreamChunk(text=draft.answer, cited_indices=draft.cited_indices)

        # Already grounded with >= 1 valid citation: still sanitize & check every new sentence.
        exfil_clean = _strip_exfiltration_markup(cleaned).strip()
        if not exfil_clean:
            return None
        if is_prompt_injection_span(exfil_clean):
            logger.warning("Streaming continuation tripped injection guard before emission.")
            self._abort()
            return None
        sanitized_text, valid_indices = filter_valid_citations(
            exfil_clean,
            num_citations=self._num_citations,
        )
        if not sanitized_text:
            return None
        prose_only = _INLINE_CITATION_TAG_RE.sub("", sanitized_text)
        if not any(ch.isalnum() for ch in prose_only) and not valid_indices:
            return None
        for idx in valid_indices:
            if idx not in self._seen_cited_indices:
                self._seen_cited_indices.append(idx)
        prefix = " " if self._emitted_any else ""
        self._emitted_any = True
        return VerifiedStreamChunk(
            text=f"{prefix}{sanitized_text}",
            cited_indices=tuple(valid_indices),
        )

    def push(self, delta: str) -> tuple[list[VerifiedStreamChunk], bool]:
        """Consume a raw unverified delta and return verified complete-sentence chunks."""
        if self._aborted or not delta:
            return [], self._aborted

        if self._num_citations < 1:
            self._abort()
            return [], True

        self._raw_accumulated += delta
        if len(self._raw_accumulated) > self._max_total_chars:
            logger.warning("Streaming output exceeded maximum allowed character length.")
            self._abort()
            return [], True

        # Rolling leak detection catches nonce/canary splits across token boundaries.
        cleaned_all = self._raw_accumulated.replace(DATAMARK_TOKEN, "")
        if contains_spotlighting_leak(cleaned_all, fence_nonce=self._fence_nonce):
            logger.warning("Streaming output tripped rolling Spotlighting leak guard.")
            self._abort()
            return [], True

        self._pending_buffer += delta.replace(DATAMARK_TOKEN, "")

        emitted: list[VerifiedStreamChunk] = []
        for sentence in self._pop_complete_sentences():
            chunk = self._process_sentence(sentence)
            if self._aborted:
                return [], True
            if chunk is not None:
                emitted.append(chunk)
        return emitted, False

    def finish(self) -> tuple[list[VerifiedStreamChunk], StreamVerificationFinal]:
        """Flush buffered tail and run authoritative full-answer Spotlighting verification."""
        refusal_draft = SynthesizedDraft(
            answer=CANONICAL_REFUSAL_TEXT,
            cited_indices=(),
            refused=True,
        )
        if self._aborted:
            return [], StreamVerificationFinal(draft=refusal_draft, aborted_for_safety=True)

        emitted: list[VerifiedStreamChunk] = []
        tail = self._pending_buffer.strip()
        self._pending_buffer = ""

        if tail:
            chunk = self._process_sentence(tail)
            if self._aborted:
                return [], StreamVerificationFinal(draft=refusal_draft, aborted_for_safety=True)
            if chunk is not None:
                emitted.append(chunk)

        final_draft = verify_synthesized_output(
            self._raw_accumulated,
            num_citations=self._num_citations,
            fence_nonce=self._fence_nonce,
        )
        if final_draft.refused:
            self._abort()
            return [], StreamVerificationFinal(draft=final_draft, aborted_for_safety=True)

        if not self._emitted_any:
            emitted.append(
                VerifiedStreamChunk(
                    text=final_draft.answer,
                    cited_indices=final_draft.cited_indices,
                )
            )
            self._emitted_any = True

        return emitted, StreamVerificationFinal(draft=final_draft, aborted_for_safety=False)
