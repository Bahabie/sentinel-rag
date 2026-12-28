#!/bin/sh
set -eu

ENV_LOWER="$(printf '%s' "${ENVIRONMENT:-}" | tr '[:upper:]' '[:lower:]')"
DEMO_LOWER="$(printf '%s' "${ENABLE_LOCAL_DEMO_ROUTES:-false}" | tr '[:upper:]' '[:lower:]')"

case "$DEMO_LOWER" in
    true|1|yes|on) DEMO_ENABLED="true" ;;
    *) DEMO_ENABLED="false" ;;
esac

if [ "$ENV_LOWER" != "local" ] || [ "$DEMO_ENABLED" != "true" ]; then
    echo "[demo-seed] Skipping demo seeding (requires ENVIRONMENT=local and ENABLE_LOCAL_DEMO_ROUTES=true)."
    exit 0
fi

exec python /app/scripts/seed_demo.py --require-demo-routes-enabled
