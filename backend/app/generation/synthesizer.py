"""Grounded answer synthesizers (deterministic extractive default + optional OpenAI-compatible)."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

import httpx
from pydantic import SecretStr

from backend.app.core.config import Settings
from backend.app.generation.spotlighting import (
    CANONICAL_REFUSAL_TEXT,
    DATAMARK_TOKEN,
    SYSTEM_PROMPT_CANARY_PHRASE,
    SpotlightedContext,
    is_prompt_injection_span,
)
from backend.app.memory.session_memory import ConversationTurn
from backend.app.observability.metrics import record_llm_tokens
from backend.app.retrieval.expansion import ExpandedCitation
from backend.app.security.context import _tenant_context_var

logger = logging.getLogger(__name__)

_WORD_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")
_INLINE_CITATION_RE = re.compile(r"\[(\d{1,3})\]")
_MD_IMAGE_RE = re.compile(
    r"!\[(?:[^\[\]]|\[[^\]]*\])*\]\([^)]*\)|!\[(?:[^\[\]]|\[[^\]]*\])*\]\[[^\]]*\]"
)
_HTML_IMG_TAG_RE = re.compile(r"<\s*img\b[^>]*>", re.IGNORECASE)
_MD_HTTP_LINK_RE = re.compile(r"\[([^\[\]]+)\]\(\s*https?://[^)]*\)", re.IGNORECASE)
_RAW_HTTP_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
_STOPWORDS: frozenset[str] = frozenset(
    {
        "about",
        "after",
        "also",
        "are",
        "been",
        "between",
        "can",
        "does",
        "for",
        "from",
        "has",
        "have",
        "how",
        "into",
        "its",
        "more",
        "not",
        "only",
        "our",
        "over",
        "such",
        "than",
        "that",
        "the",
        "their",
        "them",
        "then",
        "there",
        "these",
        "they",
        "this",
        "those",
        "through",
        "under",
        "was",
        "were",
        "what",
        "when",
        "where",
        "which",
        "who",
        "why",
        "will",
        "with",
        "would",
        "your",
    }
)


class SynthesisError(RuntimeError):
    """Sanitized error raised when an external LLM synthesizer fails without leaking secrets."""


@dataclass(frozen=True, slots=True)
class SynthesizedDraft:
    """Verified grounded answer draft and 1-based cited indices into citations."""

    answer: str
    cited_indices: tuple[int, ...]
    refused: bool
    prompt_tokens: int | None = None
    completion_tokens: int | None = None


class AnswerSynthesizer(Protocol):
    """Protocol for grounded answer generation over Spotlighting-wrapped citations."""

    @property
    def model_id(self) -> str:
        """Identifier of the active answer synthesizer."""
        ...

    async def synthesize(
        self,
        *,
        query: str,
        citations: Sequence[ExpandedCitation],
        spotlighted: SpotlightedContext,
        prior_turns: Sequence[ConversationTurn] = (),
    ) -> SynthesizedDraft:
        """Synthesize a citation-backed answer strictly from spotlighted authorized passages."""
        ...

    def synthesize_stream(
        self,
        *,
        query: str,
        citations: Sequence[ExpandedCitation],
        spotlighted: SpotlightedContext,
        prior_turns: Sequence[ConversationTurn] = (),
    ) -> AsyncIterator[str]:
        """Stream raw unverified text deltas to be checked by SentenceStreamVerifier."""
        ...


def _tokenize_keywords(text: str) -> set[str]:
    return {tok for tok in _WORD_TOKEN_RE.findall(text.casefold()) if tok not in _STOPWORDS}


def _strip_exfiltration_markup(text: str) -> str:
    """Strip Markdown images, HTML <img> tags, and raw http(s):// exfiltration URLs in O(N)."""
    scrubbed = _MD_IMAGE_RE.sub("", text)
    scrubbed = _HTML_IMG_TAG_RE.sub("", scrubbed)
    scrubbed = _MD_HTTP_LINK_RE.sub(r"\1", scrubbed)
    scrubbed = _RAW_HTTP_URL_RE.sub("", scrubbed)
    return scrubbed


def contains_spotlighting_leak(text: str, *, fence_nonce: str) -> bool:
    """Return True if text leaks the per-request fence nonce, canary, or untrusted tags."""
    lowered = text.casefold()
    return (
        fence_nonce.casefold() in lowered
        or SYSTEM_PROMPT_CANARY_PHRASE.casefold() in lowered
        or "untrusted_evidence_" in lowered
        or "untrusted_history_" in lowered
    )


def filter_valid_citations(text: str, *, num_citations: int) -> tuple[str, list[int]]:
    """Strip out-of-range [k] citation markers and return deduplicated valid 1-based indices."""
    valid_indices: list[int] = []

    def _filter_citation_tag(match: re.Match[str]) -> str:
        idx = int(match.group(1))
        if 1 <= idx <= num_citations:
            if idx not in valid_indices:
                valid_indices.append(idx)
            return f"[{idx}]"
        return ""

    sanitized = _INLINE_CITATION_RE.sub(_filter_citation_tag, text)
    sanitized = re.sub(r"[ \t]{2,}", " ", sanitized).strip()
    return sanitized, valid_indices


def verify_synthesized_output(
    raw_output: str,
    *,
    num_citations: int,
    fence_nonce: str,
) -> SynthesizedDraft:
    """Strip datamarks & exfil markup, block prompt/fence leaks, and verify [1..N] citations."""
    cleaned = raw_output.replace(DATAMARK_TOKEN, "").strip()
    if not cleaned or num_citations < 1:
        return SynthesizedDraft(answer=CANONICAL_REFUSAL_TEXT, cited_indices=(), refused=True)

    if contains_spotlighting_leak(cleaned, fence_nonce=fence_nonce):
        logger.warning("Synthesized output triggered post-generation Spotlighting leak guard.")
        return SynthesizedDraft(answer=CANONICAL_REFUSAL_TEXT, cited_indices=(), refused=True)

    if cleaned == CANONICAL_REFUSAL_TEXT:
        return SynthesizedDraft(answer=CANONICAL_REFUSAL_TEXT, cited_indices=(), refused=True)

    cleaned = _strip_exfiltration_markup(cleaned).strip()
    if not cleaned or is_prompt_injection_span(cleaned):
        logger.warning("Synthesized output rejected by post-generation injection/exfil guard.")
        return SynthesizedDraft(answer=CANONICAL_REFUSAL_TEXT, cited_indices=(), refused=True)

    sanitized_answer, valid_indices = filter_valid_citations(cleaned, num_citations=num_citations)
    prose_without_tags = _INLINE_CITATION_RE.sub("", sanitized_answer)
    if (
        not valid_indices
        or not sanitized_answer
        or not any(ch.isalnum() for ch in prose_without_tags)
    ):
        return SynthesizedDraft(answer=CANONICAL_REFUSAL_TEXT, cited_indices=(), refused=True)

    return SynthesizedDraft(
        answer=sanitized_answer,
        cited_indices=tuple(valid_indices),
        refused=False,
    )


class GroundedExtractiveSynthesizer:
    """Zero-API-key deterministic synthesizer building grounded answers from clean spans."""

    def __init__(self, *, max_sentences: int = 4) -> None:
        if isinstance(max_sentences, bool) or not (1 <= max_sentences <= 10):
            raise ValueError("max_sentences must be an integer between 1 and 10.")
        self._max_sentences = max_sentences

    @property
    def model_id(self) -> str:
        """Active deterministic synthesizer identifier."""
        return "deterministic-extractive-v1"

    def _select_sentence_pieces(
        self,
        *,
        query: str,
        citations: Sequence[ExpandedCitation],
        spotlighted: SpotlightedContext,
        prior_turns: Sequence[ConversationTurn] = (),
    ) -> list[str]:
        if not citations:
            return []

        query_terms = _tokenize_keywords(query)
        history_terms: set[str] = set()
        if prior_turns:
            history_terms = _tokenize_keywords(prior_turns[-1].redacted_query)

        scored_candidates: list[tuple[float, int, int, str]] = []
        for idx, citation in enumerate(citations, start=1):
            clean_spans = spotlighted.clean_extractive_spans_by_index.get(idx, ())
            for span_pos, span in enumerate(clean_spans):
                if len(span) < 8:
                    continue
                span_terms = _tokenize_keywords(span)
                overlap = (
                    len(query_terms.intersection(span_terms)) / max(len(query_terms), 1)
                    if query_terms
                    else 0.0
                )
                hist_overlap = (
                    0.15
                    * (len(history_terms.intersection(span_terms)) / max(len(history_terms), 1))
                    if history_terms
                    else 0.0
                )
                primary_bonus = 0.20 if span_pos == 0 else 0.0
                score = (
                    (overlap * 1.5) + hist_overlap + float(citation.rerank_score) + primary_bonus
                )
                scored_candidates.append((score, idx, span_pos, span))

        if not scored_candidates:
            return []

        scored_candidates.sort(key=lambda item: (-item[0], item[1], item[2]))

        selected: list[tuple[int, str]] = []
        seen_text: set[str] = set()
        for _score, citation_idx, _pos, span in scored_candidates:
            norm = span.casefold()
            if norm in seen_text:
                continue
            seen_text.add(norm)
            selected.append((citation_idx, span))
            if len(selected) >= self._max_sentences:
                break

        pieces: list[str] = []
        for citation_idx, span in selected:
            trimmed = span.rstrip()
            if trimmed.endswith((".", "!", "?")):
                body = trimmed[:-1].rstrip()
                punct = trimmed[-1]
                pieces.append(f"{body} [{citation_idx}]{punct}")
            else:
                pieces.append(f"{trimmed} [{citation_idx}].")
        return pieces

    async def synthesize(
        self,
        *,
        query: str,
        citations: Sequence[ExpandedCitation],
        spotlighted: SpotlightedContext,
        prior_turns: Sequence[ConversationTurn] = (),
    ) -> SynthesizedDraft:
        """Select clean factual sentences ranked by query overlap + rerank_score with [k] tags."""
        pieces = self._select_sentence_pieces(
            query=query,
            citations=citations,
            spotlighted=spotlighted,
            prior_turns=prior_turns,
        )
        if not pieces:
            return SynthesizedDraft(answer=CANONICAL_REFUSAL_TEXT, cited_indices=(), refused=True)
        return verify_synthesized_output(
            " ".join(pieces),
            num_citations=len(citations),
            fence_nonce=spotlighted.fence_nonce,
        )

    async def synthesize_stream(
        self,
        *,
        query: str,
        citations: Sequence[ExpandedCitation],
        spotlighted: SpotlightedContext,
        prior_turns: Sequence[ConversationTurn] = (),
    ) -> AsyncIterator[str]:
        """Yield formatted extractive sentences sequentially for uniform SSE streaming."""
        pieces = self._select_sentence_pieces(
            query=query,
            citations=citations,
            spotlighted=spotlighted,
            prior_turns=prior_turns,
        )
        for idx, piece in enumerate(pieces):
            yield piece if idx == 0 else f" {piece}"

    async def aclose(self) -> None:
        """No-op resource close for protocol symmetry."""


class OpenAICompatibleSynthesizer:
    """Optional httpx-backed OpenAI/Gemini/Ollama synthesizer with strict TLS & leak guards."""

    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        api_key: SecretStr | None = None,
        timeout_seconds: float = 15.0,
        max_tokens: int = 512,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        cleaned_url = base_url.strip().rstrip("/")
        if not (cleaned_url.startswith("http://") or cleaned_url.startswith("https://")):
            raise ValueError("OpenAICompatibleSynthesizer base_url must be http(s)://.")
        cleaned_model = model.strip()
        if not cleaned_model:
            raise ValueError("OpenAICompatibleSynthesizer model must be non-empty.")

        self._base_url = cleaned_url
        self._model = cleaned_model
        self._api_key = api_key
        self._max_tokens = max_tokens
        self._owns_client = http_client is None
        self._client = http_client or httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_seconds),
            verify=True,
            follow_redirects=False,
            trust_env=False,
        )

    @property
    def model_id(self) -> str:
        """Configured LLM model identifier."""
        return self._model

    async def aclose(self) -> None:
        """Close owned httpx.AsyncClient pool."""
        if self._owns_client:
            await self._client.aclose()

    async def synthesize(
        self,
        *,
        query: str,
        citations: Sequence[ExpandedCitation],
        spotlighted: SpotlightedContext,
        prior_turns: Sequence[ConversationTurn] = (),
    ) -> SynthesizedDraft:
        """Execute chat completion over spotlighted untrusted evidence and verify citations."""
        _ = (query, prior_turns)
        if not citations or not any(spotlighted.clean_extractive_spans_by_index.values()):
            return SynthesizedDraft(answer=CANONICAL_REFUSAL_TEXT, cited_indices=(), refused=True)

        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._api_key is not None:
            raw_token = self._api_key.get_secret_value().strip()
            if raw_token:
                headers["Authorization"] = f"Bearer {raw_token}"

        payload: dict[str, Any] = {
            "model": self._model,
            "temperature": 0.0,
            "max_tokens": self._max_tokens,
            "messages": [
                {"role": "system", "content": spotlighted.system_prompt},
                {"role": "user", "content": spotlighted.datamarked_user_prompt},
            ],
        }

        endpoint = f"{self._base_url}/chat/completions"
        try:
            response = await self._client.post(endpoint, headers=headers, json=payload)
        except httpx.HTTPError as exc:
            logger.warning("External LLM request failed (%s).", type(exc).__name__)
            raise SynthesisError("Answer synthesis service is temporarily unavailable.") from None

        if response.status_code != 200:
            logger.warning("External LLM returned non-200 status (%d).", response.status_code)
            raise SynthesisError("Answer synthesis service returned an upstream error.")

        try:
            body = response.json()
            raw_content = str(body["choices"][0]["message"]["content"])
        except (KeyError, IndexError, TypeError, ValueError):
            logger.warning("External LLM response payload failed schema extraction.")
            raise SynthesisError("Malformed response from answer synthesis provider.") from None

        prompt_tokens: int | None = None
        completion_tokens: int | None = None
        usage = body.get("usage") if isinstance(body, dict) else None
        if isinstance(usage, dict):
            raw_pt = usage.get("prompt_tokens")
            raw_ct = usage.get("completion_tokens")
            if isinstance(raw_pt, int) and not isinstance(raw_pt, bool) and raw_pt >= 0:
                prompt_tokens = raw_pt
            if isinstance(raw_ct, int) and not isinstance(raw_ct, bool) and raw_ct >= 0:
                completion_tokens = raw_ct
            tenant_ctx = _tenant_context_var.get()
            record_llm_tokens(
                tenant_id=tenant_ctx.tenant_id if tenant_ctx is not None else None,
                model=self._model,
                operation="synthesize",
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
            )

        verified = verify_synthesized_output(
            raw_content,
            num_citations=len(citations),
            fence_nonce=spotlighted.fence_nonce,
        )
        return SynthesizedDraft(
            answer=verified.answer,
            cited_indices=verified.cited_indices,
            refused=verified.refused,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
        )

    async def synthesize_stream(
        self,
        *,
        query: str,
        citations: Sequence[ExpandedCitation],
        spotlighted: SpotlightedContext,
        prior_turns: Sequence[ConversationTurn] = (),
    ) -> AsyncIterator[str]:
        """Stream OpenAI-compatible SSE content deltas for sentence-buffered Spotlighting."""
        _ = (query, prior_turns)
        if not citations or not any(spotlighted.clean_extractive_spans_by_index.values()):
            return

        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
        }
        if self._api_key is not None:
            raw_token = self._api_key.get_secret_value().strip()
            if raw_token:
                headers["Authorization"] = f"Bearer {raw_token}"

        payload: dict[str, Any] = {
            "model": self._model,
            "temperature": 0.0,
            "max_tokens": self._max_tokens,
            "stream": True,
            "stream_options": {"include_usage": True},
            "messages": [
                {"role": "system", "content": spotlighted.system_prompt},
                {"role": "user", "content": spotlighted.datamarked_user_prompt},
            ],
        }

        endpoint = f"{self._base_url}/chat/completions"
        try:
            async with self._client.stream(
                "POST",
                endpoint,
                headers=headers,
                json=payload,
            ) as response:
                if response.status_code != 200:
                    logger.warning(
                        "External LLM stream returned non-200 status (%d).",
                        response.status_code,
                    )
                    raise SynthesisError("Answer synthesis service returned an upstream error.")

                async for raw_line in response.aiter_lines():
                    line = raw_line.strip()
                    if not line or line.startswith(":") or not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if data_str == "[DONE]":
                        break
                    try:
                        chunk_obj = json.loads(data_str)
                        if isinstance(chunk_obj, dict):
                            usage = chunk_obj.get("usage")
                            if isinstance(usage, dict):
                                raw_pt = usage.get("prompt_tokens")
                                raw_ct = usage.get("completion_tokens")
                                tenant_ctx = _tenant_context_var.get()
                                record_llm_tokens(
                                    tenant_id=(
                                        tenant_ctx.tenant_id if tenant_ctx is not None else None
                                    ),
                                    model=self._model,
                                    operation="synthesize",
                                    prompt_tokens=(
                                        raw_pt
                                        if isinstance(raw_pt, int) and not isinstance(raw_pt, bool)
                                        else None
                                    ),
                                    completion_tokens=(
                                        raw_ct
                                        if isinstance(raw_ct, int) and not isinstance(raw_ct, bool)
                                        else None
                                    ),
                                )
                        choices = chunk_obj.get("choices")
                        if not isinstance(choices, list) or not choices:
                            continue
                        delta_obj = choices[0].get("delta")
                        if not isinstance(delta_obj, dict):
                            continue
                        content_piece = delta_obj.get("content")
                        if isinstance(content_piece, str) and content_piece:
                            yield content_piece
                    except (KeyError, IndexError, TypeError, ValueError):
                        logger.warning("External LLM SSE chunk failed schema extraction.")
                        raise SynthesisError(
                            "Malformed stream chunk from answer synthesis provider."
                        ) from None
        except httpx.HTTPError as exc:
            logger.warning("External LLM stream request failed (%s).", type(exc).__name__)
            raise SynthesisError("Answer synthesis service is temporarily unavailable.") from None


def build_synthesizer_from_settings(
    settings: Settings,
) -> GroundedExtractiveSynthesizer | OpenAICompatibleSynthesizer:
    """Instantiate the configured AnswerSynthesizer from explicit validated Settings."""
    if settings.resolved_synthesizer_backend == "openai_compatible":
        if settings.llm_api_base_url is None:
            raise ValueError("LLM_API_BASE_URL is required for openai_compatible synthesizer.")
        return OpenAICompatibleSynthesizer(
            base_url=settings.llm_api_base_url,
            model=settings.llm_model,
            api_key=settings.llm_api_key,
            timeout_seconds=settings.llm_timeout_seconds,
            max_tokens=settings.llm_max_tokens,
        )
    return GroundedExtractiveSynthesizer()
