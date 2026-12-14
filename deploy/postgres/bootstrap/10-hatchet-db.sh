#!/bin/sh
set -eu

# Idempotently provision isolated 'hatchet_user' (NOSUPERUSER NOBYPASSRLS) and 'hatchet'
# database on both fresh and pre-existing PostgreSQL data volumes.
# 'hatchet_user' receives zero privileges on the 'sentinel' RLS database.

psql -v ON_ERROR_STOP=1 \
  --host "${PGHOST}" \
  --username "${PGUSER}" \
  --dbname "${PGDATABASE}" \
  -v hatchet_user="${HATCHET_DB_USER}" \
  -v hatchet_pw="${HATCHET_DB_PASSWORD}" <<'EOSQL'
SELECT format(
    'CREATE ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
    :'hatchet_user',
    :'hatchet_pw'
)
WHERE NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = :'hatchet_user'
) \gexec

SELECT format(
    'ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
    :'hatchet_user',
    :'hatchet_pw'
)
WHERE EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = :'hatchet_user'
) \gexec

SELECT format(
    'CREATE DATABASE hatchet OWNER %I',
    :'hatchet_user'
)
WHERE NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_database WHERE datname = 'hatchet'
) \gexec

REVOKE ALL ON DATABASE hatchet FROM PUBLIC;
GRANT CONNECT, TEMP, CREATE ON DATABASE hatchet TO :"hatchet_user";

SELECT format(
    'REVOKE ALL ON DATABASE %I FROM PUBLIC, %I',
    datname,
    :'hatchet_user'
)
FROM pg_catalog.pg_database
WHERE datname IN ('sentinel', current_database()) \gexec
EOSQL

psql -v ON_ERROR_STOP=1 \
  --host "${PGHOST}" \
  --username "${PGUSER}" \
  --dbname "hatchet" \
  -v hatchet_user="${HATCHET_DB_USER}" <<'EOSQL'
ALTER SCHEMA public OWNER TO :"hatchet_user";
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT ALL ON SCHEMA public TO :"hatchet_user";
EOSQL
