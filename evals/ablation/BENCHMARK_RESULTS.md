# Sentinel RAG — Retrieval Ablation Benchmark Results

- **Mode**: `live`
- **Corpus Version**: `sentinel-ablation-v1.0` (`48` passages across 4 technical domains, `24` evaluation queries)
- **Vector Engine**: Qdrant `v1.20.3` (`m=0`, `payload_m=16`, `is_tenant=True`)
- **Dense Model**: `BAAI/bge-small-en-v1.5`
- **Sparse Model**: `Qdrant/bm25 (Modifier.IDF)`
- **Cross-Encoder Reranker**: `Xenova/ms-marco-MiniLM-L-6-v2` (reranking top-20 RRF candidates → top-5)
- **Temporary Collection Cleaned Up**: `True`
- **Generated (UTC)**: `2026-12-22T08:57:30Z`

## Overall Retrieval Quality & Query Latency (`k = 5`)

| Configuration | Recall@5 | MRR@5 | NDCG@5 | Hit@1 | p50 Latency (ms) | p95 Latency (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Dense-Only** | `1.0000` | `0.7604` | `0.8225` | `0.5417` | `12.39` | `15.60` |
| **BM25 Sparse-Only** | `0.9583` | `0.7639` | `0.8145` | `0.5833` | `11.88` | `15.28` |
| **Hybrid RRF** | `0.9583` | `0.7708` | `0.8199` | `0.5833` | `12.35` | `15.30` |
| **Hybrid RRF + Cross-Encoder Reranker** | `0.9583` | `0.8056` | `0.8452` | `0.6667` | `343.41` | `386.44` |

## Diagnostic Category Breakdown (`MRR@5` / `Recall@5`)

| Configuration | Exact Identifier (`n=8`) | Conceptual Paraphrase (`n=8`) | Adversarial Distractor (`n=8`) |
| :--- | :---: | :---: | :---: |
| **Dense-Only** | `0.8125` / `1.0000` | `0.9062` / `1.0000` | `0.5625` / `1.0000` |
| **BM25 Sparse-Only** | `0.9375` / `1.0000` | `0.7917` / `0.8750` | `0.5625` / `1.0000` |
| **Hybrid RRF** | `0.9375` / `1.0000` | `0.8125` / `0.8750` | `0.5625` / `1.0000` |
| **Hybrid RRF + Cross-Encoder Reranker** | `0.9375` / `1.0000` | `0.8750` / `0.8750` | `0.6042` / `1.0000` |

## Reproduction Commands

```bash
# Live Qdrant (>= 1.20.0) + local CPU/ONNX FastEmbed & Cross-Encoder benchmark:
uv run python -m evals.ablation.run_ablation --mode live

# Zero-network, zero-Docker deterministic CI verification:
uv run python -m evals.ablation.run_ablation --mode offline
```
