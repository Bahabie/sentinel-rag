---
trigger: manual
description: Pre-release security, CVE baseline, RLS, canary, and ADR verification checklist.
---

<checklist>
Before tagging a release or deploying to production, verify:
1. Container images and security baselines are pinned (`qdrant >= 1.20.0`, `pgvector >= 0.8.7` if used, no `:latest` tags).
2. `python .agents/skills/rls-audit/check_rls.py` passes with exit code 0.
3. All 6 cross-tenant canary tests in `evals/canaries/` pass.
4. DeepEval quality gates and Promptfoo red-team checks pass with zero critical findings.
5. All ADRs in `docs/decisions/` have current `Last verified` dates.
</checklist>
