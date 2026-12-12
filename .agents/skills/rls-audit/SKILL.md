---
name: rls-audit
description: Audit PostgreSQL catalogs to verify every tenant-scoped table enforces ENABLE RLS, FORCE RLS, composite keys, and app_user policies.
---

<objective>
Verify zero-trust PostgreSQL Row-Level Security enforcement across all tenant-scoped tables.
</objective>

<protocol>
1. Run `python .agents/skills/rls-audit/check_rls.py` against the active database.
2. Confirm every table with a `tenant_id` column has `rowsecurity = true`, `forcerowsecurity = true`, and active `USING` and `WITH CHECK` policies scoped to `app_user`.
3. Fail immediately if any runtime query uses a `BYPASSRLS` or table-owner role.
</protocol>
