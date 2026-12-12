#!/usr/bin/env bash
set -euo pipefail

PAYLOAD="$(cat)"

if echo "$PAYLOAD" | grep -Eqi '(git\s+push\s+.*--force|git\s+reset\s+--hard|--no-verify|rm\s+-rf\s+/|DROP\s+DATABASE|DISABLE\s+ROW\s+LEVEL\s+SECURITY|BYPASSRLS)'; then
  echo "BLOCKED: Destructive command or RLS bypass detected. Request explicit user confirmation." >&2
  exit 2
fi

if echo "$PAYLOAD" | grep -E '(sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36})'; then
  echo "BLOCKED: Potential hardcoded secret detected in command payload." >&2
  exit 2
fi

exit 0
