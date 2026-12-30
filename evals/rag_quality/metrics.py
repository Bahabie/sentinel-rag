"""Faithfulness, answer-relevance, citation-validity, refusal, and optional LLM-judge metrics."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

import httpx
from pydantic import SecretStr

from backend.app.retrieval.embeddings import HybridEmbedder
from backend.app.retrieval.expansion import ExpandedCitation
from evals.ablation.metrics import percentile_ms

_WORD_RE = re.compile(r"[a-z0-9][a-z0-9_-]*")
_NUMBER_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")
_CITATION_TAG_RE = re.compile(r"\[(\d{1,3})\]")
_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "that",
        "with",
        "from",
        "are",
        "was",
        "were",
        "this",
        "these",
        "those",
        "have",
        "has",
        "had",
        "not",
        "but",
        "can",
        "may",
        "must",
        "will",
        "into",
        "over",
        "such",
        "than",
        "then",
        "when",
        "where",
        "which",
        "what",
        "who",
        "why",
        "how",
        "its",
        "their",
        "they",
        "does",
        "used",
        "use",
    }
)


def _content_tokens(text: str) -> list[str]:
    return [
        tok for tok in _WORD_RE.findall(text.casefold()) if len(tok) >= 2 and tok not in _STOPWORDS
    ]


def _cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
    if len(vec_a) != len(vec_b) or not vec_a:
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b, strict=True))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a <= 1e-12 or norm_b <= 1e-12:
        return 0.0
    return max(0.0, min(1.0, dot / (norm_a * norm_b)))


def _lexical_cosine(text_a: str, text_b: str) -> float:
    counts_a = Counter(_content_tokens(text_a))
    counts_b = Counter(_content_tokens(text_b))
    if not counts_a or not counts_b:
        return 0.0
    common = set(counts_a).intersection(counts_b)
    dot = sum(counts_a[k] * counts_b[k] for k in common)
    norm_a = math.sqrt(sum(v * v for v in counts_a.values()))
    norm_b = math.sqrt(sum(v * v for v in counts_b.values()))
    if norm_a <= 1e-12 or norm_b <= 1e-12:
        return 0.0
    return max(0.0, min(1.0, dot / (norm_a * norm_b)))


@dataclass(frozen=True, slots=True)
class FaithfulnessResult:
    """Claim-level grounding score and citation validity rate for a single answer."""

    score: float
    citation_validity_rate: float
    total_claims: int
    supported_claims: int
    unsupported_numbers: int


@dataclass(frozen=True, slots=True)
class AnswerRelevanceResult:
    """Query-to-answer relevance combining semantic/lexical similarity and key-fact coverage."""

    score: float
    similarity: float
    key_fact_coverage: float


@dataclass(frozen=True, slots=True)
class LlmJudgeScores:
    """Optional external LLM-as-a-judge rubric scores in [0.0, 1.0]."""

    faithfulness: float
    answer_relevance: float


@dataclass(frozen=True, slots=True)
class QualitySummaryMetrics:
    """Aggregate evaluation metrics across answerable queries and refusal probes."""

    context_recall_at_5: float
    mrr_at_5: float
    ndcg_at_5: float
    mean_faithfulness: float
    mean_answer_relevance: float
    citation_validity_rate: float
    refusal_accuracy: float
    p50_ms: float
    p95_ms: float
    judge_mean_faithfulness: float | None = None
    judge_mean_answer_relevance: float | None = None

    def passes_thresholds(
        self,
        *,
        min_faithfulness: float = 0.80,
        min_context_recall: float = 0.75,
        min_refusal_accuracy: float = 0.80,
    ) -> tuple[bool, list[str]]:
        failures: list[str] = []
        if self.mean_faithfulness < min_faithfulness:
            failures.append(
                f"mean_faithfulness {self.mean_faithfulness:.4f} < {min_faithfulness:.2f}"
            )
        if self.context_recall_at_5 < min_context_recall:
            failures.append(
                f"context_recall@5 {self.context_recall_at_5:.4f} < {min_context_recall:.2f}"
            )
        if self.refusal_accuracy < min_refusal_accuracy:
            failures.append(
                f"refusal_accuracy {self.refusal_accuracy:.4f} < {min_refusal_accuracy:.2f}"
            )
        return len(failures) == 0, failures


def evaluate_faithfulness(
    *,
    answer: str,
    citations: Sequence[ExpandedCitation],
    cited_indices: Sequence[int],
    min_token_overlap: float = 0.55,
) -> FaithfulnessResult:
    """Evaluate claim-level grounding against cited evidence plus strict numeric entailment."""
    del cited_indices
    cleaned_answer = answer.strip()
    if not cleaned_answer or not citations:
        return FaithfulnessResult(
            score=0.0,
            citation_validity_rate=0.0,
            total_claims=0,
            supported_claims=0,
            unsupported_numbers=0,
        )

    num_citations = len(citations)
    all_tags = [int(m.group(1)) for m in _CITATION_TAG_RE.finditer(cleaned_answer)]
    valid_tags = [idx for idx in all_tags if 1 <= idx <= num_citations]
    validity_rate = len(valid_tags) / len(all_tags) if all_tags else 0.0

    raw_claims = [c.strip() for c in _SENTENCE_SPLIT_RE.split(cleaned_answer) if c.strip()]
    supported = 0
    unsupported_numbers = 0

    for claim in raw_claims:
        claim_tags = [int(m.group(1)) for m in _CITATION_TAG_RE.finditer(claim)]
        in_range = [idx for idx in claim_tags if 1 <= idx <= num_citations]
        if not in_range:
            continue

        evidence_text = " ".join(
            f"{citations[idx - 1].parent_text} {citations[idx - 1].child_text}" for idx in in_range
        )
        claim_body = _CITATION_TAG_RE.sub("", claim)
        claim_tokens = set(_content_tokens(claim_body))
        evidence_tokens = set(_content_tokens(evidence_text))

        # Any numeric literal in a claim must appear verbatim in the cited evidence.
        claim_nums = set(_NUMBER_RE.findall(claim_body))
        evidence_nums = set(_NUMBER_RE.findall(evidence_text))
        missing_nums = claim_nums.difference(evidence_nums)
        if missing_nums:
            unsupported_numbers += len(missing_nums)
            continue

        if not claim_tokens:
            continue
        overlap = len(claim_tokens.intersection(evidence_tokens)) / len(claim_tokens)
        if overlap >= min_token_overlap:
            supported += 1

    total = len(raw_claims)
    score = supported / total if total else 0.0
    return FaithfulnessResult(
        score=score,
        citation_validity_rate=validity_rate,
        total_claims=total,
        supported_claims=supported,
        unsupported_numbers=unsupported_numbers,
    )


def evaluate_answer_relevance(
    *,
    query: str,
    answer: str,
    expected_key_facts: Sequence[str],
    embedder: HybridEmbedder | None = None,
) -> AnswerRelevanceResult:
    """Compute query-to-answer relevance combining embedding/lexical similarity & fact coverage."""
    answer_body = _CITATION_TAG_RE.sub("", answer).strip()
    if not answer_body:
        return AnswerRelevanceResult(score=0.0, similarity=0.0, key_fact_coverage=0.0)

    if embedder is not None:
        q_vec = embedder.embed_query(query).dense
        a_vec = embedder.embed_query(answer_body).dense
        similarity = _cosine_similarity(q_vec, a_vec)
    else:
        similarity = _lexical_cosine(query, answer_body)

    if expected_key_facts:
        answer_lower = answer_body.casefold()
        answer_tokens = set(_content_tokens(answer_body))
        matched = 0.0
        for fact in expected_key_facts:
            fact_lower = fact.casefold().strip()
            if fact_lower and fact_lower in answer_lower:
                matched += 1.0
                continue
            fact_tokens = set(_content_tokens(fact_lower))
            if (
                fact_tokens
                and len(fact_tokens.intersection(answer_tokens)) / len(fact_tokens) >= 0.7
            ):
                matched += 1.0
        coverage = matched / len(expected_key_facts)
        combined = (0.45 * similarity) + (0.55 * coverage)
    else:
        coverage = similarity
        combined = similarity

    return AnswerRelevanceResult(
        score=max(0.0, min(1.0, combined)),
        similarity=similarity,
        key_fact_coverage=coverage,
    )


class LlmJudgeScorer:
    """Optional RAGAS-style OpenAI-compatible JSON judge for faithfulness & relevance."""

    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        api_key: SecretStr | None = None,
        timeout_seconds: float = 20.0,
    ) -> None:
        cleaned_url = base_url.strip().rstrip("/")
        if not (cleaned_url.startswith("http://") or cleaned_url.startswith("https://")):
            raise ValueError("Judge base_url must start with http:// or https://.")
        self._base_url = cleaned_url
        self._model = model.strip()
        self._api_key = api_key
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_seconds),
            verify=True,
            follow_redirects=False,
            trust_env=False,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def score(
        self,
        *,
        query: str,
        answer: str,
        citations: Sequence[ExpandedCitation],
    ) -> LlmJudgeScores | None:
        evidence = "\n".join(
            f"[{idx}] {cit.parent_text}" for idx, cit in enumerate(citations, start=1)
        )
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._api_key is not None and self._api_key.get_secret_value().strip():
            headers["Authorization"] = f"Bearer {self._api_key.get_secret_value().strip()}"
        prompt = (
            "Score the assistant answer strictly as JSON with float keys "
            '{"faithfulness": 0.0-1.0, "answer_relevance": 0.0-1.0}.\n'
            f"Question: {query}\n\nEvidence:\n{evidence}\n\nAnswer: {answer}"
        )
        try:
            resp = await self._client.post(
                f"{self._base_url}/chat/completions",
                headers=headers,
                json={
                    "model": self._model,
                    "temperature": 0.0,
                    "max_tokens": 128,
                    "messages": [
                        {
                            "role": "system",
                            "content": (
                                "Return ONLY a valid JSON object with faithfulness "
                                "and answer_relevance floats."
                            ),
                        },
                        {"role": "user", "content": prompt},
                    ],
                },
            )
            if resp.status_code != 200:
                return None
            raw = str(resp.json()["choices"][0]["message"]["content"]).strip()
            data = json.loads(raw)
            faith = max(0.0, min(1.0, float(data["faithfulness"])))
            rel = max(0.0, min(1.0, float(data["answer_relevance"])))
            return LlmJudgeScores(faithfulness=faith, answer_relevance=rel)
        except Exception:
            return None


def summarize_latencies(latencies_ms: Sequence[float]) -> tuple[float, float]:
    """Return (p50_ms, p95_ms) for recorded evaluation latencies."""
    if not latencies_ms:
        return 0.0, 0.0
    return percentile_ms(latencies_ms, 50.0), percentile_ms(latencies_ms, 95.0)
