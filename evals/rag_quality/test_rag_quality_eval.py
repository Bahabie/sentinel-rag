"""Offline unit & smoke tests for the public-standards RAG quality evaluation suite."""

from __future__ import annotations

from uuid import uuid4

from backend.app.retrieval.expansion import ExpandedCitation
from evals.rag_quality.corpus import load_quality_corpus, load_quality_queries
from evals.rag_quality.metrics import (
    QualitySummaryMetrics,
    evaluate_answer_relevance,
    evaluate_faithfulness,
)
from evals.rag_quality.run_eval import render_markdown_report, run_quality_evaluation


def _citation(text: str) -> ExpandedCitation:
    return ExpandedCitation(
        tenant_id=uuid4(),
        document_id=uuid4(),
        document_title="Test Standard",
        version_id=uuid4(),
        version_num=1,
        child_chunk_id=uuid4(),
        parent_chunk_id=uuid4(),
        section_path=("1. Section",),
        page_no=None,
        bboxes=(),
        child_text=text,
        parent_text=text,
        rerank_score=0.9,
        supporting_spans=(),
    )


def test_quality_corpus_provenance_and_query_references() -> None:
    corpus = load_quality_corpus()
    queries = load_quality_queries()

    assert len(corpus) == 64
    passage_ids = {p.passage_id for p in corpus}
    assert len(passage_ids) == 64
    sources = {p.source_id for p in corpus}
    assert sources == {"NIST-SP-800-207", "RFC-7519", "RFC-7636", "RFC-9110"}
    assert all(p.source_url.startswith("https://") and p.license and p.text for p in corpus)

    answerable = [q for q in queries if not q.expect_refusal]
    refusals = [q for q in queries if q.expect_refusal]
    assert len(answerable) == 24
    assert len(refusals) == 6
    assert len({q.query_id for q in queries}) == 30
    for q in answerable:
        assert q.relevant_passage_ids
        assert set(q.relevant_passage_ids).issubset(passage_ids)
        assert q.expected_key_facts
    for q in refusals:
        assert not q.relevant_passage_ids


def test_faithfulness_penalizes_hallucinated_numbers_and_invalid_citations() -> None:
    cit = _citation(
        "The code_verifier must have a minimum length of 43 characters "
        "and a maximum length of 128 characters."
    )
    grounded = evaluate_faithfulness(
        answer="The code_verifier must have a minimum length of 43 characters [1].",
        citations=(cit,),
        cited_indices=(1,),
    )
    assert grounded.score == 1.0
    assert grounded.citation_validity_rate == 1.0
    assert grounded.unsupported_numbers == 0

    hallucinated_num = evaluate_faithfulness(
        answer="The code_verifier must have a minimum length of 99 characters [1].",
        citations=(cit,),
        cited_indices=(1,),
    )
    assert hallucinated_num.score == 0.0
    assert hallucinated_num.unsupported_numbers == 1

    bad_tag = evaluate_faithfulness(
        answer="The code_verifier must have a minimum length of 43 characters [99].",
        citations=(cit,),
        cited_indices=(99,),
    )
    assert bad_tag.score == 0.0
    assert bad_tag.citation_validity_rate == 0.0


def test_answer_relevance_and_threshold_gates() -> None:
    on_topic = evaluate_answer_relevance(
        query="What are the min and max lengths of a PKCE code_verifier?",
        answer=(
            "A PKCE code_verifier has a minimum length of 43 characters "
            "and maximum of 128 characters."
        ),
        expected_key_facts=("43 characters", "128 characters"),
    )
    off_topic = evaluate_answer_relevance(
        query="What are the min and max lengths of a PKCE code_verifier?",
        answer="The weather in coastal regions is mild during autumn months.",
        expected_key_facts=("43 characters", "128 characters"),
    )
    assert on_topic.score > 0.7
    assert off_topic.score < 0.15

    good = QualitySummaryMetrics(
        context_recall_at_5=0.90,
        mrr_at_5=0.82,
        ndcg_at_5=0.85,
        mean_faithfulness=0.95,
        mean_answer_relevance=0.80,
        citation_validity_rate=1.0,
        refusal_accuracy=1.0,
        p50_ms=10.0,
        p95_ms=20.0,
    )
    assert good.passes_thresholds() == (True, [])

    bad = QualitySummaryMetrics(
        context_recall_at_5=0.50,
        mrr_at_5=0.40,
        ndcg_at_5=0.45,
        mean_faithfulness=0.70,
        mean_answer_relevance=0.50,
        citation_validity_rate=0.9,
        refusal_accuracy=0.50,
        p50_ms=10.0,
        p95_ms=20.0,
    )
    ok, failures = bad.passes_thresholds()
    assert ok is False
    assert len(failures) == 3


async def test_offline_quality_evaluation_smoke() -> None:
    report = await run_quality_evaluation(mode="offline")
    assert report.mode == "offline"
    assert report.passage_count == 64
    assert report.answerable_query_count == 24
    assert report.refusal_probe_count == 6
    assert 0.0 <= report.summary.context_recall_at_5 <= 1.0
    assert 0.0 <= report.summary.mean_faithfulness <= 1.0
    md = render_markdown_report(report)
    assert "Corpus Provenance" in md
    assert "Out-of-Corpus Refusal Probes" in md
