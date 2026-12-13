#!/bin/sh
set -eu

# Provision strictly separated least-privilege roles and isolated databases:
# 1. migration_owner: owns Sentinel schema and runs Alembic migrations (NOSUPERUSER NOBYPASSRLS)
# 2. app_user: runtime DML-only role routed through PgBouncer (NOSUPERUSER NOBYPASSRLS)
# 3. openfga_user: isolated role owning dedicated 'openfga' database (NOSUPERUSER NOBYPASSRLS)
# 4. hatchet_user: isolated role owning dedicated 'hatchet' database (NOSUPERUSER NOBYPASSRLS)

psql -v ON_ERROR_STOP=1 \
  --username "${POSTGRES_USER}" \
  --dbname "${POSTGRES_DB}" \
  -v migration_user="${MIGRATION_DB_USER}" \
  -v migration_pw="${MIGRATION_DB_PASSWORD}" \
  -v app_user="${APP_DB_USER}" \
  -v app_pw="${APP_DB_PASSWORD}" \
  -v openfga_user="${OPENFGA_DB_USER}" \
  -v openfga_pw="${OPENFGA_DB_PASSWORD}" \
  -v hatchet_user="${HATCHET_DB_USER}" \
  -v hatchet_pw="${HATCHET_DB_PASSWORD}" \
  -v sentinel_db="${POSTGRES_DB}" <<'EOSQL'
CREATE ROLE :"migration_user" WITH
    LOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOREPLICATION
    NOBYPASSRLS
    PASSWORD :'migration_pw';

CREATE ROLE :"app_user" WITH
    LOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOREPLICATION
    NOBYPASSRLS
    PASSWORD :'app_pw';

CREATE ROLE :"openfga_user" WITH
    LOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOREPLICATION
    NOBYPASSRLS
    PASSWORD :'openfga_pw';

CREATE ROLE :"hatchet_user" WITH
    LOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOREPLICATION
    NOBYPASSRLS
    PASSWORD :'hatchet_pw';

CREATE DATABASE openfga OWNER :"openfga_user";
REVOKE ALL ON DATABASE openfga FROM PUBLIC;
GRANT CONNECT, TEMP, CREATE ON DATABASE openfga TO :"openfga_user";

CREATE DATABASE hatchet OWNER :"hatchet_user";
REVOKE ALL ON DATABASE hatchet FROM PUBLIC;
GRANT CONNECT, TEMP, CREATE ON DATABASE hatchet TO :"hatchet_user";

ALTER DATABASE :"sentinel_db" OWNER TO :"migration_user";
REVOKE ALL ON DATABASE :"sentinel_db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"sentinel_db" TO :"migration_user", :"app_user";

ALTER SCHEMA public OWNER TO :"migration_user";
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO :"migration_user";
GRANT USAGE ON SCHEMA public TO :"app_user";

-- Fail-closed least privilege: no ALTER DEFAULT PRIVILEGES grants to app_user.
-- Every table created in Alembic migrations must explicitly enable FORCE RLS and
-- grant table-specific minimum DML privileges.
ALTER ROLE :"app_user" SET statement_timeout = '15s';
ALTER ROLE :"app_user" SET idle_in_transaction_session_timeout = '15s';
EOSQL

psql -v ON_ERROR_STOP=1 \
  --username "${POSTGRES_USER}" \
  --dbname "openfga" \
  -v openfga_user="${OPENFGA_DB_USER}" <<'EOSQL'
ALTER SCHEMA public OWNER TO :"openfga_user";
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT ALL ON SCHEMA public TO :"openfga_user";
EOSQL

psql -v ON_ERROR_STOP=1 \
  --username "${POSTGRES_USER}" \
  --dbname "hatchet" \
  -v hatchet_user="${HATCHET_DB_USER}" <<'EOSQL'
ALTER SCHEMA public OWNER TO :"hatchet_user";
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT ALL ON SCHEMA public TO :"hatchet_user";
EOSQL
