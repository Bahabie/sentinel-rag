---
name: rag-ablation
description: Run the retrieval ablation matrix across Dense, BM25, Hybrid RRF, Contextual Hybrid, and Reranker configurations against the golden dataset.
---

<objective>
Benchmark retrieval configurations on `evals/datasets/` and report Recall@5, MRR@3, RAGAS Faithfulness, P95 TTFT, and estimated cost per 1K queries.
</objective>

<protocol>
1. Run each retrieval configuration against the versioned golden dataset without altering evaluation fixtures.
2. Record reproducible before/after metrics in a Markdown comparison table.
3. Verify DeepEval merge thresholds (`faithfulness >= 0.80`, `context_recall >= 0.75`) are met before approving retrieval changes.
</protocol>
