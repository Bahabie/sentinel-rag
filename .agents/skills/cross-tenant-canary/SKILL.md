---
name: cross-tenant-canary
description: Run and verify the 6 mandatory cross-tenant isolation canary tests covering retrieval, memory, caching, tool authorization, and prompt injection.
---

<objective>
Prove strict tenant isolation between Tenant A (`PROJECT-FALCON`) and Tenant B (`PROJECT-ORION`) across all platform boundaries.
</objective>

<protocol>
Execute `pytest evals/canaries/` and verify all 6 scenarios pass with zero cross-tenant leakage:
1. Hybrid vector and BM25 retrieval isolation
2. Agent memory isolation
3. Exact cache isolation
4. Semantic cache isolation on paraphrased queries
5. Server-side tool authorization rejection on cross-tenant IDs
6. Indirect prompt injection neutralization via Spotlighting
</protocol>
