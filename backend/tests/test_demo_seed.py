"""Offline unit tests for deterministic, fail-closed demo seeding."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
from pydantic import SecretStr

from backend.app.core.config import Settings
from scripts.seed_demo import (
    build_falcon_orbital_safety_pdf,
    build_falcon_restricted_ma_pdf,
    build_falcon_vendor_injection_pdf,
    build_orion_propulsion_pdf,
    seed_local_demo,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SEED_WRAPPER = REPO_ROOT / "deploy" / "demo" / "seed-if-enabled.sh"


def _make_settings(*, environment: str, enable_local_demo_routes: bool) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        environment=environment,  # type: ignore[arg-type]
        cors_allowed_origins=(
            ("https://app.example.com",)
            if environment == "production"
            else ("http://localhost:3000",)
        ),
        database_url="postgresql+asyncpg://app_user:test-db-password-16b@127.0.0.1:6432/sentinel",
        migration_database_url=(
            "postgresql+asyncpg://migration_owner:test-db-password-16b@127.0.0.1:5432/sentinel"
        ),
        jwt_secret_key="test-only-hs256-signing-key-minimum-32-bytes-long",
        qdrant_url=(
            "https://qdrant.example.com" if environment == "production" else "http://127.0.0.1:6333"
        ),
        qdrant_api_key=SecretStr("test-only-qdrant-api-key-minimum-32-bytes-long"),
        openfga_api_url=(
            "https://openfga.example.com"
            if environment == "production"
            else "http://127.0.0.1:8080"
        ),
        openfga_api_token=SecretStr("test-only-openfga-token-minimum-32-bytes-long"),
        openfga_store_id="01MA90G7QQT303X8PYDRQ7VP63" if environment == "production" else None,
        openfga_model_id="01MA90G8DK4DCWVT19P2W5FN2E" if environment == "production" else None,
        redis_url=SecretStr(
            "rediss://:test-redis-secret-pw-minimum-32-bytes-long@redis.example.com:6380/0"
            if environment == "production"
            else "redis://:test-redis-secret-pw-minimum-32-bytes-long@127.0.0.1:6379/0"
        ),
        embedding_local_files_only=environment == "production",
        enable_local_demo_routes=enable_local_demo_routes,
    )


@pytest.mark.parametrize(
    "builder",
    [
        build_falcon_orbital_safety_pdf,
        build_falcon_restricted_ma_pdf,
        build_falcon_vendor_injection_pdf,
        build_orion_propulsion_pdf,
    ],
)
def test_demo_pdf_builders_are_deterministic(builder: object) -> None:
    assert callable(builder)
    first = builder()
    second = builder()
    assert isinstance(first, bytes)
    assert first.startswith(b"%PDF-")
    assert first == second


@pytest.mark.parametrize(
    ("environment", "enable_local_demo_routes"),
    [
        ("local", False),
        ("production", False),
    ],
)
async def test_seed_local_demo_skips_when_demo_routes_required_but_disabled(
    environment: str,
    enable_local_demo_routes: bool,
) -> None:
    cfg = _make_settings(
        environment=environment,
        enable_local_demo_routes=enable_local_demo_routes,
    )
    with (
        patch("scripts.seed_demo.get_settings", return_value=cfg),
        patch("scripts.seed_demo._ensure_demo_tenant") as ensure_tenant,
    ):
        ran = await seed_local_demo(require_demo_routes_enabled=True)
    assert ran is False
    ensure_tenant.assert_not_called()


@pytest.mark.parametrize(
    ("environment", "enable_local_demo_routes"),
    [
        ("local", "false"),
        ("local", ""),
        ("production", "true"),
        ("staging", "true"),
        ("test", "true"),
    ],
)
def test_seed_wrapper_skips_cleanly_unless_local_and_enabled(
    environment: str,
    enable_local_demo_routes: str,
) -> None:
    env = {
        **os.environ,
        "ENVIRONMENT": environment,
        "ENABLE_LOCAL_DEMO_ROUTES": enable_local_demo_routes,
    }
    proc = subprocess.run(  # noqa: S603
        ["/bin/sh", str(SEED_WRAPPER)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "Skipping demo seeding" in proc.stdout
