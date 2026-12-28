#!/usr/bin/env python3
"""Generate a .env file from .env.example with fresh CSPRNG secrets (stdlib only).

Never prints secret values to stdout or stderr. Sets output permissions to 0600.
"""

from __future__ import annotations

import argparse
import base64
import os
import secrets
from pathlib import Path
from urllib.parse import quote


def _generate_secrets() -> dict[str, str]:
    pg_super_pw = secrets.token_urlsafe(24)
    migration_pw = secrets.token_urlsafe(24)
    app_pw = secrets.token_urlsafe(24)
    openfga_db_pw = secrets.token_urlsafe(24)
    hatchet_db_pw = secrets.token_urlsafe(24)
    redis_pw = secrets.token_urlsafe(24)
    hatchet_admin_pw = f"Sntl!{secrets.token_urlsafe(18)}"

    # Gorilla securecookie requires two space-separated secrets of exact 16, 24, or 32 ASCII bytes.
    cookie_a = secrets.token_hex(16)
    cookie_b = secrets.token_hex(16)

    return {
        "POSTGRES_SUPERUSER_PASSWORD": pg_super_pw,
        "MIGRATION_DB_PASSWORD": migration_pw,
        "MIGRATION_DATABASE_URL": (
            f"postgresql+asyncpg://migration_owner:{quote(migration_pw, safe='')}"
            "@127.0.0.1:5432/sentinel"
        ),
        "APP_DB_PASSWORD": app_pw,
        "DATABASE_URL": (
            f"postgresql+asyncpg://app_user:{quote(app_pw, safe='')}@127.0.0.1:6432/sentinel"
        ),
        "OPENFGA_DB_PASSWORD": openfga_db_pw,
        "OPENFGA_API_TOKEN": secrets.token_urlsafe(32),
        "QDRANT_API_KEY": secrets.token_urlsafe(32),
        "REDIS_PASSWORD": redis_pw,
        "REDIS_URL": f"redis://:{quote(redis_pw, safe='')}@127.0.0.1:6379/0",
        "JWT_SECRET_KEY": secrets.token_urlsafe(48),
        "PII_VAULT_ENCRYPTION_KEY": base64.urlsafe_b64encode(os.urandom(32)).decode("ascii"),
        "HATCHET_DB_PASSWORD": hatchet_db_pw,
        "HATCHET_COOKIE_SECRETS": f'"{cookie_a} {cookie_b}"',
        "HATCHET_ADMIN_PASSWORD": hatchet_admin_pw,
    }


def render_env(template_text: str, replacements: dict[str, str]) -> str:
    """Replace placeholder assignments in .env.example while preserving comments and layout."""
    output_lines: list[str] = []
    seen_keys: set[str] = set()
    for line in template_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in line:
            output_lines.append(line)
            continue
        key, _sep, _val = line.partition("=")
        clean_key = key.strip()
        if clean_key in replacements:
            output_lines.append(f"{clean_key}={replacements[clean_key]}")
            seen_keys.add(clean_key)
        else:
            output_lines.append(line)
    for key, value in replacements.items():
        if key not in seen_keys:
            output_lines.append(f"{key}={value}")
    return "\n".join(output_lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Create a .env file from .env.example populated with fresh CSPRNG secrets."
    )
    parser.add_argument(
        "--template",
        type=Path,
        default=Path(".env.example"),
        help="Path to template env file (default: .env.example).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(".env"),
        help="Destination env file path (default: .env).",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite the output file if it already exists.",
    )
    args = parser.parse_args()

    if not args.template.is_file():
        print(f"ERROR: Template file not found: {args.template}")
        return 1
    if args.output.exists() and not args.force:
        print(f"ERROR: Refusing to overwrite existing {args.output}. Pass --force to replace it.")
        return 1

    replacements = _generate_secrets()
    rendered = render_env(args.template.read_text(encoding="utf-8"), replacements)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, rendered.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(args.output, 0o600)

    print(
        f"Generated {args.output} (mode 0600) with {len(replacements)} CSPRNG-rotated entries. "
        "No secret values were printed."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
