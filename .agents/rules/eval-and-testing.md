---
trigger: model_decision
description: Apply when modifying retrieval pipelines, chunking, reranking, authorization checks, semantic caching, prompt templates, or security guardrails.
---

<context>
Multi-tenant RAG regressions frequently pass standard unit tests while silently leaking cross-tenant context or degrading retrieval faithfulness. Generalizable implementations and deterministic isolation gates are required on every change.
</context>

<rules>
1. **Principled implementation**: Write general-purpose logic that works across all valid inputs. Never hardcode outputs, fixture IDs, or special-case branches to make evaluation or canary tests pass. If a test expectation conflicts with security invariants, report the conflict instead of working around it.
2. **Mandatory 6-canary isolation check**: Verify all six scenarios (`PROJECT-FALCON` for Tenant A vs `PROJECT-ORION` for Tenant B) whenever retrieval, memory, caching, or tool execution changes:
   - Vector/BM25 retrieval isolation
   - Agent memory isolation
   - Exact cache miss across tenants
   - Semantic cache miss across tenants with paraphrased queries
   - Server-side tool authorization rejection on cross-tenant resource IDs
   - Indirect prompt injection neutralization via Spotlighting
3. **Quality thresholds**: Maintain DeepEval/RAGAS gates (`faithfulness >= 0.80`, `context_recall >= 0.75`) and verify refusal behavior when reranker confidence falls below threshold or OpenFGA filters all candidates.
</rules>
