#!/usr/bin/env python3
"""Zero-trust PostgreSQL Row-Level Security and privilege catalog audit script.

Queries pg_class, pg_policies, pg_constraint, pg_index, pg_proc, pg_roles, and privilege
functions to prove:
  1. Every non-allowlisted relation is present in the exact 13-table tenant privilege matrix
     and enforces tenant_id UUID NOT NULL, ENABLE RLS, and FORCE RLS.
  2. Every PRIMARY KEY, UNIQUE constraint, unique/partial-unique index, multi-column index,
     and non-anchor FOREIGN KEY is composite and leads with tenant_id.
  3. Every RLS policy uses exact canonical fail-closed predicates (zero OR widenings, zero
     PUBLIC grants) and matches the table's exact least-privilege command set.
  4. Table-level and column-level DML grants for app_user match the exact expected matrix
     (SELECT-only tenants; CRUD documents; append-only audit_logs, document_versions,
     document_chunks, pii_vault_entries, and document_tombstones; zero grants on metadata).
  5. Every SECURITY DEFINER function is explicitly allowlisted, non-runtime-owned, locks
     search_path in proconfig, revokes PUBLIC EXECUTE, and grants EXECUTE to app_user.
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

import asyncpg
from dotenv import load_dotenv

ALLOWED_NON_TENANT_RELATIONS: frozenset[str] = frozenset({"public.alembic_version"})

EXPECTED_TENANT_PRIVILEGES: dict[str, frozenset[str]] = {
    "public.tenants": frozenset({"SELECT"}),
    "public.documents": frozenset({"SELECT", "INSERT", "UPDATE", "DELETE"}),
    "public.audit_logs": frozenset({"SELECT", "INSERT"}),
    "public.document_versions": frozenset({"SELECT", "INSERT"}),
    "public.document_chunks": frozenset({"SELECT", "INSERT"}),
    "public.pii_vault_entries": frozenset({"SELECT", "INSERT"}),
    "public.document_tombstones": frozenset({"SELECT", "INSERT"}),
    "public.tenant_members": frozenset({"SELECT", "INSERT", "UPDATE", "DELETE"}),
    "public.tenant_groups": frozenset({"SELECT", "INSERT", "UPDATE", "DELETE"}),
    "public.tenant_group_members": frozenset({"SELECT", "INSERT", "DELETE"}),
    "public.conversations": frozenset({"SELECT", "INSERT", "UPDATE", "DELETE"}),
    "public.conversation_turns": frozenset({"SELECT", "INSERT", "DELETE"}),
    "public.turn_feedback": frozenset({"SELECT", "INSERT", "UPDATE", "DELETE"}),
}

ALLOWED_SECURITY_DEFINER_FUNCTIONS: frozenset[str] = frozenset(
    {
        "public.erase_pii_vault_entries(p_document_id uuid, p_value_hmac_sha256 character, "
        "p_actor_id character varying, p_reason character varying)",
    }
)

CANONICAL_FAIL_CLOSED_PREDICATES: frozenset[str] = frozenset(
    {
        "(tenant_id = (nullif(current_setting('app.tenant_id'::text, true), ''::text))::uuid)",
        "(tenant_id = nullif(current_setting('app.tenant_id'::text, true), ''::text)::uuid)",
        "(tenant_id = (nullif(current_setting('app.tenant_id', true), ''))::uuid)",
        "(tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)",
    }
)

_DML_PRIVILEGES: tuple[str, ...] = ("SELECT", "INSERT", "UPDATE", "DELETE")
_COLUMN_PRIVILEGES: tuple[str, ...] = ("SELECT", "INSERT", "UPDATE", "REFERENCES")


def _normalize_pg_dsn(url: str) -> str:
    """Convert SQLAlchemy asyncpg URL format into standard libpq/asyncpg DSN."""
    if url.startswith("postgresql+asyncpg://"):
        return "postgresql://" + url.removeprefix("postgresql+asyncpg://")
    return url


def _normalize_sql_expr(expr: str) -> str:
    """Collapse whitespace and lowercase a decompiled PostgreSQL policy expression."""
    return " ".join(expr.strip().lower().split())


async def _audit_runtime_role(runtime_dsn: str, expected_app_user: str) -> list[str]:
    """Verify runtime DATABASE_URL role is least-privilege, non-owner, and timeout-bounded."""
    errors: list[str] = []
    conn = await asyncpg.connect(dsn=runtime_dsn, statement_cache_size=0)
    try:
        role_row = await conn.fetchrow(
            """
            SELECT
                current_user AS active_user,
                r.rolsuper,
                r.rolbypassrls,
                r.rolcreatedb,
                r.rolcreaterole,
                current_setting('statement_timeout') AS statement_timeout,
                current_setting('idle_in_transaction_session_timeout') AS idle_tx_timeout
            FROM pg_roles r
            WHERE r.rolname = current_user
            """
        )
        if role_row is None:
            errors.append("Runtime connection role could not be resolved in pg_roles.")
            return errors

        active_user = str(role_row["active_user"])
        if active_user != expected_app_user:
            errors.append(
                f"Runtime DATABASE_URL connected as {active_user!r}, "
                f"expected {expected_app_user!r}."
            )
        if bool(role_row["rolsuper"]):
            errors.append(f"Runtime role {active_user!r} has forbidden SUPERUSER privilege.")
        if bool(role_row["rolbypassrls"]):
            errors.append(f"Runtime role {active_user!r} has forbidden BYPASSRLS privilege.")
        if str(role_row["statement_timeout"]) in ("0", "0ms", ""):
            errors.append(f"Runtime role {active_user!r} lacks non-zero statement_timeout.")
        if str(role_row["idle_tx_timeout"]) in ("0", "0ms", ""):
            errors.append(
                f"Runtime role {active_user!r} lacks non-zero idle_in_transaction_session_timeout."
            )

        owned_tables = await conn.fetch(
            """
            SELECT schemaname, tablename
            FROM pg_tables
            WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
              AND schemaname NOT LIKE 'pg_toast%'
              AND tableowner = current_user
            """
        )
        for tbl in owned_tables:
            errors.append(
                f"Runtime role {active_user!r} owns table "
                f"{tbl['schemaname']}.{tbl['tablename']} (violates role separation)."
            )
    finally:
        await conn.close()
    return errors


async def _audit_table_privileges(
    conn: asyncpg.Connection,
    *,
    schema: str,
    table: str,
    fqtn: str,
    table_oid: int,
    expected_app_user: str,
) -> list[str]:
    """Verify PUBLIC holds zero grants and expected_app_user holds exact expected DML grants."""
    errors: list[str] = []

    public_grants = await conn.fetch(
        """
        SELECT privilege_type
        FROM information_schema.role_table_grants
        WHERE table_schema = $1
          AND table_name = $2
          AND grantee = 'PUBLIC'
        """,
        schema,
        table,
    )
    if public_grants:
        privs = sorted({str(row["privilege_type"]) for row in public_grants})
        errors.append(f"[{fqtn}] PUBLIC holds forbidden table privileges: {privs}.")

    priv_row = await conn.fetchrow(
        """
        SELECT
            has_table_privilege($1, $2::oid, 'SELECT') AS can_select,
            has_table_privilege($1, $2::oid, 'INSERT') AS can_insert,
            has_table_privilege($1, $2::oid, 'UPDATE') AS can_update,
            has_table_privilege($1, $2::oid, 'DELETE') AS can_delete,
            has_table_privilege($1, $2::oid, 'TRUNCATE') AS can_truncate,
            has_table_privilege($1, $2::oid, 'TRIGGER') AS can_trigger,
            has_table_privilege($1, $2::oid, 'REFERENCES') AS can_references,
            has_any_column_privilege($1, $2::oid, 'SELECT') AS col_select,
            has_any_column_privilege($1, $2::oid, 'INSERT') AS col_insert,
            has_any_column_privilege($1, $2::oid, 'UPDATE') AS col_update,
            has_any_column_privilege($1, $2::oid, 'REFERENCES') AS col_references
        """,
        expected_app_user,
        table_oid,
    )
    if priv_row is None:
        errors.append(f"[{fqtn}] Failed to evaluate table privileges for {expected_app_user!r}.")
        return errors

    for forbidden_col, label in (
        ("can_truncate", "TRUNCATE"),
        ("can_trigger", "TRIGGER"),
        ("can_references", "REFERENCES"),
    ):
        if bool(priv_row[forbidden_col]):
            errors.append(f"[{fqtn}] {expected_app_user!r} holds forbidden {label} privilege.")

    expected_privs = EXPECTED_TENANT_PRIVILEGES.get(fqtn)
    if expected_privs is None:
        errors.append(
            f"[{fqtn}] Unclassified tenant table missing from EXPECTED_TENANT_PRIVILEGES matrix."
        )
        return errors

    actual_privs = frozenset(
        priv for priv in _DML_PRIVILEGES if bool(priv_row[f"can_{priv.lower()}"])
    )
    if actual_privs != expected_privs:
        missing = sorted(expected_privs - actual_privs)
        extra = sorted(actual_privs - expected_privs)
        errors.append(
            f"[{fqtn}] {expected_app_user!r} DML grants mismatch: expected "
            f"{sorted(expected_privs)}, found {sorted(actual_privs)} "
            f"(missing={missing}, extra={extra})."
        )

    for col_priv in _COLUMN_PRIVILEGES:
        if col_priv not in expected_privs and bool(priv_row[f"col_{col_priv.lower()}"]):
            errors.append(
                f"[{fqtn}] {expected_app_user!r} holds forbidden column-level {col_priv} grant."
            )

    return errors


def _parse_search_path_tokens(proconfig_entry: str) -> list[str] | None:
    """Parse normalized schema tokens from a pg_proc proconfig search_path setting."""
    key, sep, raw_val = proconfig_entry.partition("=")
    if not sep or key.strip().lower() != "search_path":
        return None
    return [tok.strip().strip('"').lower() for tok in raw_val.split(",") if tok.strip()]


async def _audit_database_and_schema_privileges(
    conn: asyncpg.Connection,
    *,
    expected_app_user: str,
) -> list[str]:
    """Verify PUBLIC and app_user hold zero TEMP or CREATE privileges on the Sentinel database."""
    errors: list[str] = []
    row = await conn.fetchrow(
        """
        SELECT
            pg_catalog.current_database() AS db_name,
            EXISTS (
                SELECT 1
                FROM pg_catalog.pg_database d
                CROSS JOIN LATERAL pg_catalog.aclexplode(
                    COALESCE(d.datacl, pg_catalog.acldefault('d', d.datdba))
                ) acl
                WHERE d.datname = pg_catalog.current_database()
                  AND acl.grantee = 0
                  AND acl.privilege_type IN ('TEMPORARY', 'TEMP')
            ) AS public_has_temp,
            EXISTS (
                SELECT 1
                FROM pg_catalog.pg_database d
                CROSS JOIN LATERAL pg_catalog.aclexplode(
                    COALESCE(d.datacl, pg_catalog.acldefault('d', d.datdba))
                ) acl
                WHERE d.datname = pg_catalog.current_database()
                  AND acl.grantee = 0
                  AND acl.privilege_type = 'CREATE'
            ) AS public_has_create,
            pg_catalog.has_database_privilege(
                $1, pg_catalog.current_database(), 'TEMP'
            ) AS app_has_temp,
            pg_catalog.has_database_privilege(
                $1, pg_catalog.current_database(), 'CREATE'
            ) AS app_has_create,
            pg_catalog.has_schema_privilege($1, 'public', 'CREATE') AS app_has_public_create
        """,
        expected_app_user,
    )
    if row is None:
        errors.append("Failed to evaluate database-level TEMP/CREATE privileges.")
        return errors

    db_name = str(row["db_name"])
    if bool(row["public_has_temp"]):
        errors.append(f"[database:{db_name}] PUBLIC holds forbidden TEMP privilege.")
    if bool(row["public_has_create"]):
        errors.append(f"[database:{db_name}] PUBLIC holds forbidden CREATE privilege.")
    if bool(row["app_has_temp"]):
        errors.append(f"[database:{db_name}] {expected_app_user!r} holds forbidden TEMP privilege.")
    if bool(row["app_has_create"]):
        errors.append(
            f"[database:{db_name}] {expected_app_user!r} holds forbidden CREATE privilege."
        )
    if bool(row["app_has_public_create"]):
        errors.append(f"[schema:public] {expected_app_user!r} holds forbidden CREATE privilege.")
    return errors


async def _audit_security_definer_functions(
    conn: asyncpg.Connection,
    *,
    expected_app_user: str,
) -> list[str]:
    """Audit all SECURITY DEFINER functions for allowlisting, search_path, and EXECUTE grants."""
    errors: list[str] = []
    rows = await conn.fetch(
        """
        SELECT
            p.oid AS func_oid,
            n.nspname || '.' || p.proname || '(' ||
                pg_catalog.pg_get_function_identity_arguments(p.oid) || ')' AS identity_sig,
            pg_catalog.pg_get_userbyid(p.proowner) AS func_owner,
            COALESCE(p.proconfig, ARRAY[]::text[]) AS proconfig,
            EXISTS (
                SELECT 1
                FROM pg_catalog.aclexplode(
                    COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
                ) acl
                WHERE acl.grantee = 0
                  AND acl.privilege_type = 'EXECUTE'
            ) AS public_can_execute,
            pg_catalog.has_function_privilege($1, p.oid, 'EXECUTE') AS app_can_execute
        FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_namespace n
          ON n.oid = p.pronamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_toast%'
          AND n.nspname NOT LIKE 'pg_temp%'
          AND p.prosecdef = true
        ORDER BY 2
        """,
        expected_app_user,
    )

    discovered_sigs: set[str] = set()
    for row in rows:
        sig = str(row["identity_sig"])
        discovered_sigs.add(sig)
        owner = str(row["func_owner"])
        proconfig = [str(item) for item in (row["proconfig"] or [])]

        if sig not in ALLOWED_SECURITY_DEFINER_FUNCTIONS:
            errors.append(f"[SECURITY DEFINER] Non-allowlisted function detected: {sig!r}.")
            continue

        if owner == expected_app_user:
            errors.append(
                f"[SECURITY DEFINER] {sig!r} is owned by runtime role {expected_app_user!r}."
            )

        has_locked_search_path = any(
            _parse_search_path_tokens(cfg) == ["pg_catalog", "public", "pg_temp"]
            for cfg in proconfig
        )
        if not has_locked_search_path:
            errors.append(
                f"[SECURITY DEFINER] {sig!r} must pin exact "
                f"search_path = pg_catalog, public, pg_temp in proconfig (found {proconfig})."
            )

        if bool(row["public_can_execute"]):
            errors.append(f"[SECURITY DEFINER] {sig!r} grants forbidden EXECUTE to PUBLIC.")

        if not bool(row["app_can_execute"]):
            errors.append(
                f"[SECURITY DEFINER] {sig!r} is missing EXECUTE grant for {expected_app_user!r}."
            )

    missing_secdef = sorted(ALLOWED_SECURITY_DEFINER_FUNCTIONS - discovered_sigs)
    for missing_sig in missing_secdef:
        errors.append(
            f"[SECURITY DEFINER] Expected allowlisted function not found: {missing_sig!r}."
        )

    return errors


async def _audit_catalog_rls(catalog_dsn: str, expected_app_user: str) -> tuple[list[str], int]:
    """Inspect all non-system relations, grants, constraints, indexes, policies, and functions."""
    errors: list[str] = []
    conn = await asyncpg.connect(dsn=catalog_dsn, statement_cache_size=0)
    try:
        errors.extend(
            await _audit_database_and_schema_privileges(
                conn,
                expected_app_user=expected_app_user,
            )
        )
        relations = await conn.fetch(
            """
            SELECT
                n.nspname AS schemaname,
                c.relname AS tablename,
                c.relkind::text AS relkind,
                c.oid AS table_oid,
                pg_catalog.pg_get_userbyid(c.relowner) AS tableowner,
                c.relrowsecurity AS rowsecurity,
                c.relforcerowsecurity,
                a.attname AS tenant_col_name,
                CASE
                    WHEN a.attnum IS NOT NULL
                    THEN pg_catalog.format_type(a.atttypid, a.atttypmod)
                    ELSE NULL
                END AS tenant_col_type,
                COALESCE(a.attnotnull, false) AS tenant_col_notnull
            FROM pg_class c
            JOIN pg_namespace n
              ON n.oid = c.relnamespace
            LEFT JOIN pg_attribute a
              ON a.attrelid = c.oid
             AND a.attname = 'tenant_id'
             AND NOT a.attisdropped
             AND a.attnum > 0
            WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
              AND n.nspname NOT LIKE 'pg_toast%'
              AND n.nspname NOT LIKE 'pg_temp%'
              AND c.relkind IN ('r', 'p', 'v', 'm')
            ORDER BY n.nspname, c.relname
            """
        )

        discovered_tenant_tables: set[str] = set()

        for rel in relations:
            schema = str(rel["schemaname"])
            table = str(rel["tablename"])
            fqtn = f"{schema}.{table}"
            relkind = str(rel["relkind"])
            table_oid = int(rel["table_oid"])
            table_owner = str(rel["tableowner"])

            if fqtn in ALLOWED_NON_TENANT_RELATIONS:
                any_app_priv = await conn.fetchval(
                    """
                    SELECT has_table_privilege(
                        $1,
                        $2::oid,
                        'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER'
                    )
                    """,
                    expected_app_user,
                    table_oid,
                )
                if bool(any_app_priv):
                    errors.append(
                        f"[{fqtn}] Allowlisted non-tenant relation grants privileges to "
                        f"{expected_app_user!r}."
                    )
                public_grants = await conn.fetchval(
                    """
                    SELECT EXISTS (
                        SELECT 1
                        FROM information_schema.role_table_grants
                        WHERE table_schema = $1
                          AND table_name = $2
                          AND grantee = 'PUBLIC'
                    )
                    """,
                    schema,
                    table,
                )
                if bool(public_grants):
                    errors.append(
                        f"[{fqtn}] Allowlisted non-tenant relation grants privileges to PUBLIC."
                    )
                continue

            if relkind in ("v", "m"):
                errors.append(
                    f"[{fqtn}] Non-allowlisted view/materialized view (relkind={relkind!r}) "
                    "is forbidden without explicit tenant isolation review."
                )
                continue

            if rel["tenant_col_name"] is None:
                errors.append(
                    f"[{fqtn}] Non-allowlisted table is missing mandatory 'tenant_id' column."
                )
                continue

            discovered_tenant_tables.add(fqtn)

            if rel["tenant_col_type"] != "uuid":
                errors.append(
                    f"[{fqtn}] tenant_id type is {rel['tenant_col_type']!r}, expected 'uuid'."
                )
            if not bool(rel["tenant_col_notnull"]):
                errors.append(f"[{fqtn}] tenant_id must be NOT NULL.")
            if not bool(rel["rowsecurity"]):
                errors.append(f"[{fqtn}] ENABLE ROW LEVEL SECURITY is NOT active.")
            if not bool(rel["relforcerowsecurity"]):
                errors.append(f"[{fqtn}] FORCE ROW LEVEL SECURITY is NOT active.")
            if table_owner == expected_app_user:
                errors.append(f"[{fqtn}] Table is owned by runtime role {expected_app_user!r}.")

            errors.extend(
                await _audit_table_privileges(
                    conn,
                    schema=schema,
                    table=table,
                    fqtn=fqtn,
                    table_oid=table_oid,
                    expected_app_user=expected_app_user,
                )
            )

            # Audit PRIMARY KEY, UNIQUE, and FOREIGN KEY constraints
            constraints = await conn.fetch(
                """
                SELECT
                    con.conname,
                    con.contype::text AS contype,
                    (
                        SELECT ref_ns.nspname || '.' || ref_cls.relname
                        FROM pg_class ref_cls
                        JOIN pg_namespace ref_ns
                          ON ref_ns.oid = ref_cls.relnamespace
                        WHERE ref_cls.oid = con.confrelid
                    ) AS referenced_fqtn,
                    ARRAY(
                        SELECT att.attname
                        FROM unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                        JOIN pg_attribute att
                          ON att.attrelid = con.conrelid
                         AND att.attnum = k.attnum
                        ORDER BY k.ord
                    ) AS local_cols,
                    ARRAY(
                        SELECT att.attname
                        FROM unnest(con.confkey) WITH ORDINALITY AS k(attnum, ord)
                        JOIN pg_attribute att
                          ON att.attrelid = con.confrelid
                         AND att.attnum = k.attnum
                        ORDER BY k.ord
                    ) AS referenced_cols
                FROM pg_constraint con
                WHERE con.conrelid = $1
                  AND con.contype IN ('p', 'u', 'f')
                ORDER BY con.conname
                """,
                table_oid,
            )

            pk_constraints = [c for c in constraints if c["contype"] == "p"]
            if not pk_constraints:
                errors.append(f"[{fqtn}] Missing composite PRIMARY KEY (tenant_id, id).")
            for pk in pk_constraints:
                cols = list(pk["local_cols"])
                if len(cols) < 2 or cols[0] != "tenant_id":
                    errors.append(
                        f"[{fqtn}] PRIMARY KEY {pk['conname']!r} columns {cols} "
                        "must be composite and lead with 'tenant_id'."
                    )

            for uq in (c for c in constraints if c["contype"] == "u"):
                cols = list(uq["local_cols"])
                is_tenants_anchor = fqtn == "public.tenants" and cols == ["tenant_id"]
                if not is_tenants_anchor and (len(cols) < 2 or cols[0] != "tenant_id"):
                    errors.append(
                        f"[{fqtn}] UNIQUE constraint {uq['conname']!r} columns {cols} "
                        "must be composite and lead with 'tenant_id'."
                    )

            for fk in (c for c in constraints if c["contype"] == "f"):
                local_cols = list(fk["local_cols"])
                ref_cols = list(fk["referenced_cols"])
                ref_fqtn = str(fk["referenced_fqtn"] or "")
                is_parent_tenant_fk = (
                    ref_fqtn == "public.tenants"
                    and local_cols == ["tenant_id"]
                    and ref_cols == ["tenant_id"]
                )
                if is_parent_tenant_fk:
                    continue
                if len(local_cols) < 2 or local_cols[0] != "tenant_id":
                    errors.append(
                        f"[{fqtn}] FOREIGN KEY {fk['conname']!r} local columns {local_cols} "
                        "must be composite and lead with 'tenant_id'."
                    )
                if len(ref_cols) < 2 or ref_cols[0] != "tenant_id":
                    errors.append(
                        f"[{fqtn}] FOREIGN KEY {fk['conname']!r} referenced columns {ref_cols} "
                        "must be composite and lead with 'tenant_id'."
                    )

            # Audit ALL unique indexes (including partial unique indexes) and multi-column indexes
            indexes = await conn.fetch(
                """
                SELECT
                    idx_cls.relname AS index_name,
                    idx.indisunique AS is_unique,
                    idx.indnkeyatts AS key_col_count,
                    ARRAY(
                        SELECT att.attname
                        FROM unnest(idx.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                        LEFT JOIN pg_attribute att
                          ON att.attrelid = idx.indrelid
                         AND att.attnum = k.attnum
                        WHERE k.ord <= idx.indnkeyatts
                        ORDER BY k.ord
                    ) AS key_cols
                FROM pg_index idx
                JOIN pg_class idx_cls
                  ON idx_cls.oid = idx.indexrelid
                WHERE idx.indrelid = $1
                ORDER BY idx_cls.relname
                """,
                table_oid,
            )
            for idx in indexes:
                key_cols = list(idx["key_cols"])
                is_unique = bool(idx["is_unique"])
                key_col_count = int(idx["key_col_count"])
                is_tenants_anchor_idx = fqtn == "public.tenants" and key_cols == ["tenant_id"]

                if (
                    is_unique
                    and not is_tenants_anchor_idx
                    and (len(key_cols) < 2 or key_cols[0] != "tenant_id")
                ):
                    errors.append(
                        f"[{fqtn}] UNIQUE index {idx['index_name']!r} ({key_cols}) "
                        "must be composite and lead with 'tenant_id'."
                    )
                elif key_col_count >= 2 and (not key_cols or key_cols[0] != "tenant_id"):
                    errors.append(
                        f"[{fqtn}] Multi-column index {idx['index_name']!r} ({key_cols}) "
                        "must lead with 'tenant_id'."
                    )

            # Audit pg_policies for exact canonical predicates and strict role/command scoping
            policies = await conn.fetch(
                """
                SELECT
                    policyname,
                    permissive,
                    roles::text[] AS roles,
                    cmd,
                    qual,
                    with_check
                FROM pg_policies
                WHERE schemaname = $1
                  AND tablename = $2
                ORDER BY policyname
                """,
                schema,
                table,
            )

            if not policies:
                errors.append(f"[{fqtn}] No RLS policies found in pg_policies.")
                continue

            allowed_policy_roles = {expected_app_user, table_owner}
            app_user_cmds: set[str] = set()

            for pol in policies:
                pol_name = str(pol["policyname"])
                roles = [str(r) for r in (pol["roles"] or [])]
                cmd = str(pol["cmd"])
                qual_raw = str(pol["qual"] or "")
                check_raw = str(pol["with_check"] or "")
                is_permissive = str(pol["permissive"]) == "PERMISSIVE"

                if any(r.lower() == "public" for r in roles):
                    errors.append(
                        f"[{fqtn}] Policy {pol_name!r} grants access to PUBLIC (forbidden)."
                    )

                unexpected_roles = set(roles) - allowed_policy_roles
                if unexpected_roles:
                    errors.append(
                        f"[{fqtn}] Policy {pol_name!r} targets unexpected role(s): "
                        f"{sorted(unexpected_roles)}."
                    )

                qual_ok = _normalize_sql_expr(qual_raw) in CANONICAL_FAIL_CLOSED_PREDICATES
                check_ok = _normalize_sql_expr(check_raw) in CANONICAL_FAIL_CLOSED_PREDICATES

                if cmd in ("SELECT", "DELETE"):
                    pred_valid = qual_ok and not check_raw.strip()
                elif cmd == "INSERT":
                    pred_valid = check_ok and not qual_raw.strip()
                elif cmd in ("ALL", "UPDATE"):
                    pred_valid = qual_ok and check_ok
                else:
                    pred_valid = False

                if not pred_valid:
                    errors.append(
                        f"[{fqtn}] Policy {pol_name!r} (cmd={cmd}) lacks exact canonical "
                        "fail-closed predicate (OR disjunctions and side predicates are forbidden)."
                    )

                if is_permissive and pred_valid and expected_app_user in roles:
                    app_user_cmds.add(cmd)

            expected_priv_set = EXPECTED_TENANT_PRIVILEGES.get(fqtn)
            if expected_priv_set is not None:
                if expected_priv_set == frozenset(_DML_PRIVILEGES):
                    valid_cmd_sets = ({"ALL"}, set(_DML_PRIVILEGES))
                    if app_user_cmds not in valid_cmd_sets:
                        errors.append(
                            f"[{fqtn}] {expected_app_user!r} policies on CRUD table must be "
                            f"strictly {{'ALL'}} or {sorted(_DML_PRIVILEGES)}, "
                            f"found {sorted(app_user_cmds)}."
                        )
                elif app_user_cmds != set(expected_priv_set):
                    errors.append(
                        f"[{fqtn}] {expected_app_user!r} policies on {table} must be strictly "
                        f"{sorted(expected_priv_set)}, found {sorted(app_user_cmds)}."
                    )

        expected_tables = set(EXPECTED_TENANT_PRIVILEGES.keys())
        if discovered_tenant_tables != expected_tables:
            missing_tables = sorted(expected_tables - discovered_tenant_tables)
            unexpected_tables = sorted(discovered_tenant_tables - expected_tables)
            errors.append(
                f"Tenant table catalog mismatch: expected {len(expected_tables)} tables, "
                f"found {len(discovered_tenant_tables)} "
                f"(missing={missing_tables}, unexpected={unexpected_tables})."
            )

        errors.extend(
            await _audit_security_definer_functions(
                conn,
                expected_app_user=expected_app_user,
            )
        )

        return errors, len(discovered_tenant_tables)
    finally:
        await conn.close()


async def run_audit() -> int:
    """Execute runtime role and PostgreSQL catalog RLS audit."""
    runtime_url = os.environ.get("DATABASE_URL")
    migration_url = os.environ.get("MIGRATION_DATABASE_URL")
    expected_app_user = os.environ.get("EXPECTED_APP_DB_USER", "app_user")

    if not runtime_url or not migration_url:
        print(
            "RLS AUDIT FAILED: Both DATABASE_URL and MIGRATION_DATABASE_URL "
            "must be explicitly set.",
            file=sys.stderr,
        )
        return 1

    violations: list[str] = []
    try:
        violations.extend(
            await _audit_runtime_role(_normalize_pg_dsn(runtime_url), expected_app_user)
        )
        catalog_errors, audited_count = await _audit_catalog_rls(
            _normalize_pg_dsn(migration_url),
            expected_app_user,
        )
        violations.extend(catalog_errors)
    except Exception as exc:  # noqa: BLE001
        print(f"RLS AUDIT ERROR: Database connection or query failed: {exc}", file=sys.stderr)
        return 1

    if violations:
        print("RLS AUDIT FAILED — Zero-trust isolation violations detected:", file=sys.stderr)
        for item in violations:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(
        f"RLS AUDIT PASSED: Verified {audited_count} tenant-scoped table(s) "
        f"({len(EXPECTED_TENANT_PRIVILEGES)}-table privilege matrix, ENABLE+FORCE RLS, "
        f"composite keys/unique indexes, SECURITY DEFINER lockdown, and canonical "
        f"{expected_app_user} policies)."
    )
    return 0


def main() -> int:
    """Load environment configuration synchronously and run async RLS audit."""
    repo_root = Path(__file__).resolve().parents[3]
    load_dotenv(repo_root / ".env")
    return asyncio.run(run_audit())


if __name__ == "__main__":
    raise SystemExit(main())
