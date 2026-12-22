"""Fast zero-Docker unit tests for ablation IR metrics and offline deterministic runner."""

from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from evals.ablation.corpus import load_ablation_corpus, load_ablation_queries
from evals.ablation.metrics import (
    mrr_at_k,
    ndcg_at_k,
    percentile_ms,
    recall_at_k,
)
from evals.ablation.run_ablation import (
    ALL_CONFIG_NAMES,
    CONFIG_BM25_ONLY,
    CONFIG_HYBRID_RERANKED,
    CONFIG_HYBRID_RRF,
    run_offline_ablation,
    write_report_artifacts,
)


def test_recall_mrr_and_ndcg_exact_math_and_duplicate_deduplication() -> None:
    """Verify Recall@k, MRR@k, NDCG@k exact values, duplicate guards, and boundary checks."""
    relevant = {"P1", "P2"}

    # Rank 1 hit + Rank 4 hit -> Recall@5 = 2/2 = 1.0, MRR@5 = 1.0
    ranked = ["P1", "X1", "X2", "P2", "X3"]
    assert recall_at_k(ranked, relevant, k=5) == pytest.approx(1.0)
    assert recall_at_k(ranked, relevant, k=3) == pytest.approx(0.5)
    assert mrr_at_k(ranked, relevant, k=5) == pytest.approx(1.0)

    # First hit at rank 3 -> MRR@5 = 1/3, MRR@2 = 0.0
    ranked_late = ["X1", "X2", "P2", "P1", "X3"]
    assert mrr_at_k(ranked_late, relevant, k=5) == pytest.approx(1.0 / 3.0)
    assert mrr_at_k(ranked_late, relevant, k=2) == pytest.approx(0.0)

    # Duplicate retrieved IDs must never inflate Recall@k > 0.5 when only P1 is present
    assert recall_at_k(["P1", "P1", "P1"], relevant, k=3) == pytest.approx(0.5)

    # Graded NDCG@3: primary P1 (grade=2 -> gain=3) at rank 2, P2 (grade=1 -> gain=1) at rank 1
    grades = {"P1": 2, "P2": 1}
    # Ideal order [P1, P2]: IDCG = 3/log2(2) + 1/log2(3) = 3.0 + 1/log2(3)
    expected_idcg = 3.0 + (1.0 / math.log2(3.0))
    # Observed [P2, P1]: DCG = 1/log2(2) + 3/log2(3) = 1.0 + 3/log2(3)
    expected_dcg = 1.0 + (3.0 / math.log2(3.0))
    assert ndcg_at_k(["P2", "P1", "X1"], grades, k=3) == pytest.approx(expected_dcg / expected_idcg)
    assert ndcg_at_k(["P1", "P2", "X1"], grades, k=3) == pytest.approx(1.0)
    assert ndcg_at_k(["X1", "X2", "X3"], grades, k=3) == pytest.approx(0.0)

    with pytest.raises(ValueError, match="k must be an integer"):
        recall_at_k(["P1"], relevant, k=0)
    with pytest.raises(ValueError, match="relevant_ids must be non-empty"):
        mrr_at_k(["P1"], set(), k=5)
    with pytest.raises(ValueError, match="positive grade"):
        ndcg_at_k(["P1"], {"P1": 0}, k=5)


def test_latency_percentile_interpolation_and_validation() -> None:
    """Verify linear-interpolated p50/p95 latency calculations and input guards."""
    samples = [10.0, 20.0, 30.0, 40.0, 50.0]
    assert percentile_ms(samples, 0.0) == pytest.approx(10.0)
    assert percentile_ms(samples, 50.0) == pytest.approx(30.0)
    assert percentile_ms(samples, 95.0) == pytest.approx(48.0)
    assert percentile_ms([12.5], 95.0) == pytest.approx(12.5)

    with pytest.raises(ValueError, match="non-empty"):
        percentile_ms([], 50.0)
    with pytest.raises(ValueError, match=r"\[0\.0, 100\.0\]"):
        percentile_ms(samples, 105.0)
    with pytest.raises(ValueError, match=">= 0.0"):
        percentile_ms([-1.0, 5.0], 50.0)


def test_corpus_integrity_and_offline_ablation_runner_invariants(tmp_path: Path) -> None:
    """Verify golden corpus balance, offline determinism, and report artifact generation."""
    corpus = load_ablation_corpus()
    queries = load_ablation_queries()
    assert len(corpus) == 48
    assert len(queries) == 24

    counts_by_cat: dict[str, int] = {}
    for q in queries:
        counts_by_cat[q.category] = counts_by_cat.get(q.category, 0) + 1
    assert counts_by_cat == {
        "exact_identifier": 8,
        "conceptual_paraphrase": 8,
        "adversarial_distractor": 8,
    }

    report_a = run_offline_ablation()
    report_b = run_offline_ablation()
    assert report_a.mode == "offline"
    assert tuple(s.config_name for s in report_a.summaries) == ALL_CONFIG_NAMES

    by_name_a = {s.config_name: s for s in report_a.summaries}
    by_name_b = {s.config_name: s for s in report_b.summaries}

    # Offline runner must be 100% deterministic across repeated runs
    for cfg in ALL_CONFIG_NAMES:
        sa = by_name_a[cfg]
        sb = by_name_b[cfg]
        assert sa.query_count == 24
        assert sa.recall_at_5 == pytest.approx(sb.recall_at_5)
        assert sa.mrr_at_5 == pytest.approx(sb.mrr_at_5)
        assert sa.ndcg_at_5 == pytest.approx(sb.ndcg_at_5)
        assert 0.0 <= sa.recall_at_5 <= 1.0
        assert 0.0 <= sa.mrr_at_5 <= 1.0
        assert 0.0 <= sa.ndcg_at_5 <= 1.0
        assert sa.p95_latency_ms >= sa.p50_latency_ms >= 0.0

    # Exact identifier queries must achieve perfect Recall@5 under lexical BM25 IDF & Hybrid RRF
    assert by_name_a[CONFIG_BM25_ONLY].category_breakdown["exact_identifier"][
        "recall_at_5"
    ] == pytest.approx(1.0)
    assert by_name_a[CONFIG_HYBRID_RRF].category_breakdown["exact_identifier"][
        "recall_at_5"
    ] == pytest.approx(1.0)
    assert by_name_a[CONFIG_HYBRID_RERANKED].mrr_at_5 >= by_name_a[CONFIG_HYBRID_RRF].mrr_at_5

    md_path, json_path = write_report_artifacts(report_a, output_dir=tmp_path)
    assert md_path.is_file()
    assert json_path.is_file()
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["mode"] == "offline"
    assert len(payload["configurations"]) == 4
