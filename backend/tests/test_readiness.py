"""Offline unit tests for GET /readyz and local demo Docker bridge client-host guard."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr

from backend.app.api.demo_routes import _is_allowed_local_demo_client_host
from backend.app.api.readiness import (
    ReadinessChecks,
    ReadinessResponse,
    check_readiness,
)
from backend.app.core.config import Settings
from backend.app.main import create_app


def _make_settings(
    *, redis_url: str | None = "redis://:test-redis-secret-pw-16bytes@127.0.0.1:6379/0"
) -> Settings:
    return Settings(
        environment="local",
        database_url="postgresql+asyncpg://app_user:secretpw@127.0.0.1:6432/sentinel",
        migration_database_url="postgresql+asyncpg://migration_owner:secretpw@127.0.0.1:5432/sentinel",
        jwt_secret_key="test-only-hs256-signing-key-minimum-32-bytes-long",
        qdrant_url="http://127.0.0.1:6333",
        qdrant_api_key=SecretStr("test-only-qdrant-api-key-minimum-32-bytes-long"),
        openfga_api_url="http://127.0.0.1:8080",
        openfga_api_token=SecretStr("test-only-openfga-token-minimum-32-bytes-long"),
        redis_url=SecretStr(redis_url) if redis_url is not None else None,
        enable_local_demo_routes=False,
    )


async def test_readyz_is_public_while_protected_routes_remain_401() -> None:
    settings = _make_settings()

    async def _all_ok(_cfg: Settings) -> ReadinessResponse:
        return ReadinessResponse(
            status="ready",
            checks=ReadinessChecks(
                postgres="ok",
                qdrant="ok",
                openfga="ok",
                redis="ok",
            ),
        )

    app = create_app(settings, readiness_checker=_all_ok)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://127.0.0.1") as client:
        ready_resp = await client.get("/readyz")
        assert ready_resp.status_code == 200
        assert ready_resp.json() == {
            "status": "ready",
            "checks": {
                "postgres": "ok",
                "qdrant": "ok",
                "openfga": "ok",
                "redis": "ok",
            },
        }

        ctx_resp = await client.get("/api/v1/context")
        assert ctx_resp.status_code == 401


async def test_readyz_returns_503_with_sanitized_payload_on_failure_and_timeout() -> None:
    settings = _make_settings()

    async def _slow_qdrant(_settings: Settings, *, timeout_seconds: float) -> str:
        del timeout_seconds
        await asyncio.sleep(5.0)
        return "ok"

    secret_msg = "postgresql://app_user:secretpw@127.0.0.1:6432/sentinel boom"
    with (
        patch(
            "backend.app.api.readiness._probe_postgres",
            new=AsyncMock(side_effect=RuntimeError(secret_msg)),
        ),
        patch(
            "backend.app.api.readiness._probe_qdrant",
            new=_slow_qdrant,
        ),
        patch(
            "backend.app.api.readiness._probe_openfga",
            new=AsyncMock(return_value="ok"),
        ),
        patch(
            "backend.app.api.readiness._probe_redis",
            new=AsyncMock(return_value="ok"),
        ),
    ):
        result = await check_readiness(settings, timeout_seconds=0.05)

    assert result.status == "not_ready"
    assert result.checks.postgres == "unavailable"
    assert result.checks.qdrant == "unavailable"
    assert result.checks.openfga == "ok"
    assert result.checks.redis == "ok"

    app = create_app(settings, readiness_checker=AsyncMock(return_value=result))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://127.0.0.1") as client:
        resp = await client.get("/readyz")

    assert resp.status_code == 503
    raw_text = resp.text.lower()
    assert "secretpw" not in raw_text
    assert "postgresql://" not in raw_text
    assert "traceback" not in raw_text
    assert resp.json()["status"] == "not_ready"


async def test_readyz_skips_redis_in_local_when_unset_and_stays_ready() -> None:
    settings = _make_settings(redis_url=None)
    with (
        patch(
            "backend.app.api.readiness._probe_postgres",
            new=AsyncMock(return_value="ok"),
        ),
        patch(
            "backend.app.api.readiness._probe_qdrant",
            new=AsyncMock(return_value="ok"),
        ),
        patch(
            "backend.app.api.readiness._probe_openfga",
            new=AsyncMock(return_value="ok"),
        ),
    ):
        result = await check_readiness(settings, timeout_seconds=0.2)

    assert result.status == "ready"
    assert result.checks.redis == "skipped"


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1",
        "::1",
        "localhost",
        "LOCALHOST",
        "testclient",
        "172.18.0.1",
        "10.0.0.2",
        "192.168.65.1",
        "::ffff:172.18.0.1",
        "::ffff:127.0.0.1",
    ],
)
def test_local_demo_guard_allows_loopback_and_rfc1918_bridge(host: str) -> None:
    assert _is_allowed_local_demo_client_host(host) is True


@pytest.mark.parametrize(
    "host",
    [
        "169.254.169.254",
        "fe80::1",
        "8.8.8.8",
        "203.0.113.10",
        "0.0.0.0",  # noqa: S104
        "::",
        "172.32.0.1",
        "",
        "evil.example.com",
    ],
)
def test_local_demo_guard_rejects_non_local_hosts(host: str) -> None:
    assert _is_allowed_local_demo_client_host(host) is False
