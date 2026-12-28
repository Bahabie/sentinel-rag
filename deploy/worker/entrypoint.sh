#!/bin/sh
set -eu

TOKEN_FILE="${HATCHET_TOKEN_FILE:-/run/hatchet/worker.token}"

if [ -z "${HATCHET_CLIENT_TOKEN:-}" ] && [ -r "$TOKEN_FILE" ]; then
    LOADED_TOKEN="$(tr -d '\r\n' < "$TOKEN_FILE")"
    if [ -n "$LOADED_TOKEN" ]; then
        export HATCHET_CLIENT_TOKEN="$LOADED_TOKEN"
    fi
fi

exec python -m worker.app.workflows.worker_main
