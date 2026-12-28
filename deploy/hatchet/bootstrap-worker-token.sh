#!/bin/sh
set -eu

TOKEN_FILE="${TOKEN_FILE:-/run/hatchet/worker.token}"
TOKEN_DIR="$(dirname "$TOKEN_FILE")"
mkdir -p "$TOKEN_DIR"

# If caller explicitly supplied HATCHET_CLIENT_TOKEN, persist it atomically and return.
if [ -n "${HATCHET_CLIENT_TOKEN:-}" ]; then
    umask 077
    TMP_FILE="${TOKEN_FILE}.tmp.$$"
    printf '%s' "$HATCHET_CLIENT_TOKEN" > "$TMP_FILE"
    chmod 0600 "$TMP_FILE"
    chown 10001:10001 "$TMP_FILE"
    mv "$TMP_FILE" "$TOKEN_FILE"
    echo "Hatchet worker token synced from HATCHET_CLIENT_TOKEN."
    exit 0
fi

# Idempotent reuse when a non-empty token file already exists.
if [ -s "$TOKEN_FILE" ]; then
    chmod 0600 "$TOKEN_FILE"
    chown 10001:10001 "$TOKEN_FILE"
    echo "Hatchet worker token already present; reusing existing token file."
    exit 0
fi

HATCHET_DB_USER="${HATCHET_DB_USER:-hatchet_user}"
HATCHET_TENANT_ID=""
i=0
while [ "$i" -lt 15 ]; do
    HATCHET_TENANT_ID="$(psql -h postgres -U "$HATCHET_DB_USER" -d hatchet -tAq \
        -c 'SELECT id FROM "Tenant" WHERE "schedulerPartitionId" IS NOT NULL LIMIT 1' 2>/dev/null || true)"
    if [ -n "$HATCHET_TENANT_ID" ]; then
        break
    fi
    i=$((i + 1))
    sleep 1
done

if [ -z "$HATCHET_TENANT_ID" ]; then
    echo "ERROR: Could not resolve Hatchet tenant ID for worker token bootstrap." >&2
    exit 1
fi

RAW_OUT="$(/hatchet-admin token create --config /config --tenant-id "$HATCHET_TENANT_ID" --name sentinel-compose-worker)"
WORKER_JWT="$(printf '%s\n' "$RAW_OUT" | tr -d '\r' | grep -E '^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$' | tail -n 1 || true)"

if [ -z "$WORKER_JWT" ]; then
    echo "ERROR: hatchet-admin did not return a valid JWT token." >&2
    exit 1
fi

umask 077
TMP_FILE="${TOKEN_FILE}.tmp.$$"
printf '%s' "$WORKER_JWT" > "$TMP_FILE"
chmod 0600 "$TMP_FILE"
chown 10001:10001 "$TMP_FILE"
mv "$TMP_FILE" "$TOKEN_FILE"

echo "Hatchet worker token bootstrapped successfully."
