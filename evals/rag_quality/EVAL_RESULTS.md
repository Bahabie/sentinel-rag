# Sentinel RAG — Public-Standards Quality Evaluation

- **Corpus Version:** `sentinel-public-standards-v1.0` (64 passages, 24 answerable queries, 6 refusal probes)
- **Mode:** `live`
- **Embedder:** `BAAI/bge-small-en-v1.5+Qdrant/bm25`
- **Reranker:** `Xenova/ms-marco-MiniLM-L-6-v2` (`min_score=0.25`)
- **Synthesizer:** `deterministic-extractive-v1`
- **Generated:** `2026-12-29T13:35:11.423071Z`
- **Gate Status:** **PASS**

## Corpus Provenance

| Standard | Passages | License | Source |
| :--- | ---: | :--- | :--- |
| NIST SP 800-207 Zero Trust Architecture (`NIST-SP-800-207`) | 16 | US Government Public Domain (17 U.S.C. 105) | https://csrc.nist.gov/publications/detail/sp/800-207/final |
| RFC 7519 JSON Web Token (JWT) (`RFC-7519`) | 16 | IETF Trust Legal Provisions (Open Standard) | https://www.rfc-editor.org/rfc/rfc7519 |
| RFC 7636 OAuth 2.0 PKCE (`RFC-7636`) | 16 | IETF Trust Legal Provisions (Open Standard) | https://www.rfc-editor.org/rfc/rfc7636 |
| RFC 9110 HTTP Semantics (`RFC-9110`) | 16 | IETF Trust Legal Provisions (Open Standard) | https://www.rfc-editor.org/rfc/rfc9110 |

## Summary Metrics

| Metric | Value | Gate |
| :--- | ---: | :--- |
| Context Recall@5 | 1.0000 | >= 0.75 |
| MRR@5 | 1.0000 | — |
| NDCG@5 | 1.0000 | — |
| Mean Faithfulness | 1.0000 | >= 0.80 |
| Mean Answer Relevance | 0.8523 | — |
| Citation Validity Rate | 1.0000 | — |
| Refusal Accuracy | 1.0000 | >= 0.80 |
| Latency p50 / p95 | 355.06 / 387.78 ms | — |

## Per-Standard Breakdown

| Category | Queries | Recall@5 | Faithfulness | Answer Relevance |
| :--- | ---: | ---: | ---: | ---: |
| `nist_800_207` | 6 | 1.0000 | 1.0000 | 0.8319 |
| `rfc_7519` | 6 | 1.0000 | 1.0000 | 0.8371 |
| `rfc_7636` | 6 | 1.0000 | 1.0000 | 0.8439 |
| `rfc_9110` | 6 | 1.0000 | 1.0000 | 0.8962 |

## Out-of-Corpus Refusal Probes

| Query ID | Expected Refusal | Actual Refused | Latency (ms) |
| :--- | :---: | :---: | ---: |
| `q-refuse-1` | ✅ | ✅ | 318.48 |
| `q-refuse-2` | ✅ | ✅ | 330.43 |
| `q-refuse-3` | ✅ | ✅ | 316.96 |
| `q-refuse-4` | ✅ | ✅ | 323.38 |
| `q-refuse-5` | ✅ | ✅ | 340.26 |
| `q-refuse-6` | ✅ | ✅ | 339.88 |
