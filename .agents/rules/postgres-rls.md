---
trigger: glob
globs:
  - "**/*.sql"
  - "backend/alembic/**/*.py"
  - "backend/app/db/**/*.py"
---

<context>
This platform relies on PostgreSQL Row-Level Security (RLS) as a hard defense-in-depth boundary behind PgBouncer transaction pooling. Misconfigured RLS fails silently, either returning cross-tenant data or leaking record existence through constraint errors.
</context>

<rules>
1. **Role separation**: Runtime queries execute exclusively as `app_user` (`NOSUPERUSER NOBYPASSRLS`). Never run application queries with the migration owner role.
2. **Composite keys and indexes**: Every tenant-scoped table must define `tenant_id UUID NOT NULL`, `PRIMARY KEY (tenant_id, id)`, composite `UNIQUE (tenant_id, ...)`, and composite `FOREIGN KEY (tenant_id, ref_id)`. Lead multi-column indexes with `tenant_id`.
3. **Mandatory RLS clauses**: Every migration creating a tenant-scoped table must include all four statements:
   - `ALTER TABLE <tbl> ENABLE ROW LEVEL SECURITY;`
   - `ALTER TABLE <tbl> FORCE ROW LEVEL SECURITY;`
   - `USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)`
   - `WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)`
4. **Transaction-scoped binding**: Always bind `app.tenant_id` inside an explicit transaction using `SELECT set_config('app.tenant_id', $1, true)` and verify the active setting before executing queries. Never interpolate tenant IDs into SQL strings.
5. **Fail-closed verification**: Every new tenant table requires an integration test running as `app_user` verifying CRUD isolation across two tenants and confirming that an unset `app.tenant_id` returns zero rows.
</rules>
