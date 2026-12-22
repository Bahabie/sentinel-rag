"""Information retrieval evaluation metrics (Recall@k, MRR@k, NDCG@k, latency percentiles)."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class QueryEvaluationScore:
    """Per-query ranking metrics and measured wall-clock execution latency."""

    query_id: str
    category: str
    retrieved_ids: tuple[str, ...]
    recall_at_5: float
    mrr_at_5: float
    ndcg_at_5: float
    mrr_at_3: float
    hit_at_1: float
    latency_ms: float


@dataclass(frozen=True, slots=True)
class ConfigSummaryMetrics:
    """Aggregated retrieval quality and latency summary for one ablation configuration."""

    config_name: str
    query_count: int
    recall_at_5: float
    mrr_at_5: float
    ndcg_at_5: float
    mrr_at_3: float
    hit_at_1: float
    p50_latency_ms: float
    p95_latency_ms: float
    mean_latency_ms: float
    category_breakdown: Mapping[str, Mapping[str, float]]


def _validate_k(k: int) -> int:
    if isinstance(k, bool) or not isinstance(k, int) or k < 1:
        raise ValueError("k must be an integer >= 1.")
    return k


def _deduplicate_preserving_order(retrieved_ids: Sequence[str], *, limit: int) -> list[str]:
    """Keep first-seen rank of each passage ID so duplicate results never inflate IR scores."""
    seen: set[str] = set()
    unique: list[str] = []
    for raw_id in retrieved_ids:
        if raw_id not in seen:
            seen.add(raw_id)
            unique.append(raw_id)
            if len(unique) >= limit:
                break
    return unique


def recall_at_k(
    retrieved_ids: Sequence[str],
    relevant_ids: AbstractSet[str],
    k: int = 5,
) -> float:
    """Compute fraction of relevant passages retrieved within top-k unique results."""
    checked_k = _validate_k(k)
    if not relevant_ids:
        raise ValueError("relevant_ids must be non-empty.")
    top_k = _deduplicate_preserving_order(retrieved_ids, limit=checked_k)
    hits = sum(1 for pid in top_k if pid in relevant_ids)
    return hits / len(relevant_ids)


def mrr_at_k(
    retrieved_ids: Sequence[str],
    relevant_ids: AbstractSet[str],
    k: int = 5,
) -> float:
    """Compute reciprocal rank (1 / rank) of the highest-ranked relevant passage within top-k."""
    checked_k = _validate_k(k)
    if not relevant_ids:
        raise ValueError("relevant_ids must be non-empty.")
    top_k = _deduplicate_preserving_order(retrieved_ids, limit=checked_k)
    for rank_idx, pid in enumerate(top_k, start=1):
        if pid in relevant_ids:
            return 1.0 / float(rank_idx)
    return 0.0


def ndcg_at_k(
    retrieved_ids: Sequence[str],
    relevance_grades: Mapping[str, int | float],
    k: int = 5,
) -> float:
    """Compute exponential-gain Normalized Discounted Cumulative Gain (NDCG@k)."""
    checked_k = _validate_k(k)
    positive_grades: list[float] = []
    for pid, raw_grade in relevance_grades.items():
        if isinstance(raw_grade, bool) or not isinstance(raw_grade, (int, float)):
            msg = f"Relevance grade for {pid!r} must be numeric."
            raise TypeError(msg)
        grade = float(raw_grade)
        if not math.isfinite(grade) or grade < 0.0:
            msg = f"Relevance grade for {pid!r} must be finite and >= 0.0, got {grade}."
            raise ValueError(msg)
        if grade > 0.0:
            positive_grades.append(grade)

    if not positive_grades:
        raise ValueError("relevance_grades must contain at least one positive grade > 0.")

    positive_grades.sort(reverse=True)
    idcg = sum(
        (math.pow(2.0, grade) - 1.0) / math.log2(rank_idx + 1.0)
        for rank_idx, grade in enumerate(positive_grades[:checked_k], start=1)
    )
    if idcg <= 0.0:
        raise ValueError("Computed IDCG must be strictly positive.")

    top_k = _deduplicate_preserving_order(retrieved_ids, limit=checked_k)
    dcg = 0.0
    for rank_idx, pid in enumerate(top_k, start=1):
        rel = float(relevance_grades.get(pid, 0.0))
        if rel > 0.0:
            dcg += (math.pow(2.0, rel) - 1.0) / math.log2(rank_idx + 1.0)

    return min(1.0, max(0.0, dcg / idcg))


def percentile_ms(samples_ms: Sequence[float], percentile: float) -> float:
    """Compute linear-interpolated latency percentile in milliseconds over [0.0, 100.0]."""
    if not samples_ms:
        raise ValueError("samples_ms must be non-empty.")
    if (
        isinstance(percentile, bool)
        or not isinstance(percentile, (int, float))
        or not math.isfinite(float(percentile))
        or not (0.0 <= float(percentile) <= 100.0)
    ):
        raise ValueError("percentile must be a finite float in [0.0, 100.0].")

    cleaned: list[float] = []
    for raw_val in samples_ms:
        if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
            raise TypeError("Latency sample must be numeric.")
        val = float(raw_val)
        if not math.isfinite(val) or val < 0.0:
            raise ValueError("Latency sample must be finite and >= 0.0.")
        cleaned.append(val)

    cleaned.sort()
    if len(cleaned) == 1:
        return cleaned[0]

    pos = (float(percentile) / 100.0) * float(len(cleaned) - 1)
    lower_idx = math.floor(pos)
    upper_idx = math.ceil(pos)
    if lower_idx == upper_idx:
        return cleaned[lower_idx]
    weight = pos - float(lower_idx)
    return (cleaned[lower_idx] * (1.0 - weight)) + (cleaned[upper_idx] * weight)


def evaluate_query_ranking(
    *,
    query_id: str,
    category: str,
    retrieved_ids: Sequence[str],
    relevance_grades: Mapping[str, int | float],
    latency_ms: float,
) -> QueryEvaluationScore:
    """Compute Recall@5, MRR@5, NDCG@5, MRR@3, and Hit@1 for a single evaluated query."""
    if not math.isfinite(latency_ms) or latency_ms < 0.0:
        raise ValueError("latency_ms must be finite and >= 0.0.")
    relevant_ids = frozenset(pid for pid, grade in relevance_grades.items() if float(grade) > 0.0)
    dedup_top5 = tuple(_deduplicate_preserving_order(retrieved_ids, limit=5))
    return QueryEvaluationScore(
        query_id=query_id,
        category=category,
        retrieved_ids=dedup_top5,
        recall_at_5=recall_at_k(dedup_top5, relevant_ids, k=5),
        mrr_at_5=mrr_at_k(dedup_top5, relevant_ids, k=5),
        ndcg_at_5=ndcg_at_k(dedup_top5, relevance_grades, k=5),
        mrr_at_3=mrr_at_k(dedup_top5, relevant_ids, k=3),
        hit_at_1=recall_at_k(dedup_top5, relevant_ids, k=1),
        latency_ms=float(latency_ms),
    )


def summarize_config_scores(
    *,
    config_name: str,
    scores: Sequence[QueryEvaluationScore],
) -> ConfigSummaryMetrics:
    """Aggregate per-query evaluation scores and per-category breakdowns for one configuration."""
    if not scores:
        raise ValueError("scores must be non-empty.")

    n = float(len(scores))
    latencies = [s.latency_ms for s in scores]

    by_category: dict[str, list[QueryEvaluationScore]] = {}
    for item in scores:
        by_category.setdefault(item.category, []).append(item)

    category_breakdown: dict[str, dict[str, float]] = {}
    for cat_name in sorted(by_category):
        cat_items = by_category[cat_name]
        cat_n = float(len(cat_items))
        category_breakdown[cat_name] = {
            "query_count": float(len(cat_items)),
            "recall_at_5": sum(s.recall_at_5 for s in cat_items) / cat_n,
            "mrr_at_5": sum(s.mrr_at_5 for s in cat_items) / cat_n,
            "ndcg_at_5": sum(s.ndcg_at_5 for s in cat_items) / cat_n,
            "hit_at_1": sum(s.hit_at_1 for s in cat_items) / cat_n,
        }

    return ConfigSummaryMetrics(
        config_name=config_name,
        query_count=len(scores),
        recall_at_5=sum(s.recall_at_5 for s in scores) / n,
        mrr_at_5=sum(s.mrr_at_5 for s in scores) / n,
        ndcg_at_5=sum(s.ndcg_at_5 for s in scores) / n,
        mrr_at_3=sum(s.mrr_at_3 for s in scores) / n,
        hit_at_1=sum(s.hit_at_1 for s in scores) / n,
        p50_latency_ms=percentile_ms(latencies, 50.0),
        p95_latency_ms=percentile_ms(latencies, 95.0),
        mean_latency_ms=sum(latencies) / n,
        category_breakdown=category_breakdown,
    )
