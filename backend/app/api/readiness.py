"""Unauthenticated dependency readiness probe (/readyz) without ONNX model initialization."""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Literal

import httpx
from pydantic import BaseModel, ConfigDict
from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from backend.app.authz.openfga import OpenFgaClient
from backend.app.core.config import Settings, get_settings
from backend.app.db.session import create_runtime_engine, get_runtime_engine

logger = logging.getLogger(__name__)

DependencyStatus = Literal["ok", "unavailable", "skipped"]

DEFAULT_READINESS_TIMEOUT_SECONDS = 2.0


class ReadinessChecks(BaseModel):
    """Per-dependency readiness status using sanitized enum tokens only."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    postgres: DependencyStatus
    qdrant: DependencyStatus
    openfga: DependencyStatus
    redis: DependencyStatus


class ReadinessResponse(BaseModel):
    """Readiness probe payload returned by GET /readyz."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal["ready", "not_ready"]
    checks: ReadinessChecks


def _resolve_postgres_engine(settings: Settings) -> tuple[AsyncEngine, bool]:
    """Reuse the shared runtime engine when DATABASE_URL matches active global settings."""
    try:
        global_settings = get_settings()
    except Exception:
        return create_runtime_engine(settings), True
    if settings.database_url == global_settings.database_url:
        return get_runtime_engine(), False
    return create_runtime_engine(settings), True


async def _probe_postgres(settings: Settings) -> DependencyStatus:
    """Verify PgBouncer + app_user connectivity with SELECT 1 (no tenant table access)."""
    engine, owns_engine = _resolve_postgres_engine(settings)
    try:
        async with engine.connect() as conn:
            result = await conn.execute(text("SELECT 1"))
            return "ok" if result.scalar_one() == 1 else "unavailable"
    finally:
        if owns_engine:
            await engine.dispose()


async def _probe_qdrant(settings: Settings, *, timeout_seconds: float) -> DependencyStatus:
    """Probe Qdrant HTTP /readyz using the configured API key."""
    headers: dict[str, str] = {}
    if settings.qdrant_api_key is not None:
        headers["api-key"] = settings.qdrant_api_key.get_secret_value()
    ready_url = f"{settings.qdrant_url.rstrip('/')}/readyz"
    async with httpx.AsyncClient(timeout=timeout_seconds) as client:
        response = await client.get(ready_url, headers=headers)
        return "ok" if response.status_code == 200 else "unavailable"


async def _probe_openfga(settings: Settings) -> DependencyStatus:
    """Probe OpenFGA API reachability and pinned store metadata when configured."""
    fga_settings = settings.to_openfga_settings()
    async with OpenFgaClient.from_settings(fga_settings) as client:
        if fga_settings.openfga_store_id is not None:
            store_meta = await client.get_store(fga_settings.openfga_store_id)
            return "ok" if store_meta.get("id") == fga_settings.openfga_store_id else "unavailable"
        await client.list_stores()
        return "ok"


async def _probe_redis(settings: Settings, *, timeout_seconds: float) -> DependencyStatus:
    """Ping Redis Stack enforcing strict TLS hostname verification on rediss:// URLs."""
    if settings.redis_url is None:
        return "skipped"
    raw_url = settings.redis_url.get_secret_value()
    tls_kwargs: dict[str, Any] = {}
    if raw_url.startswith("rediss://"):
        # redis-py 5.x may default ssl_check_hostname=False; always pin verification on.
        tls_kwargs = {"ssl_cert_reqs": "required", "ssl_check_hostname": True}
    client = Redis.from_url(
        raw_url,
        decode_responses=False,
        socket_timeout=timeout_seconds,
        socket_connect_timeout=timeout_seconds,
        **tls_kwargs,
    )
    try:
        pong = await client.ping()
        return "ok" if bool(pong) else "unavailable"
    finally:
        await client.aclose()


async def _run_bounded_probe(name: str, coro: Any, *, timeout_seconds: float) -> DependencyStatus:
    """Run one dependency probe under a strict timeout, logging exception type only."""
    try:
        status: DependencyStatus = await asyncio.wait_for(coro, timeout=timeout_seconds)
        return status
    except Exception as exc:
        logger.warning("Readiness probe %s failed (%s).", name, type(exc).__name__)
        return "unavailable"


async def check_readiness(
    settings: Settings,
    *,
    timeout_seconds: float = DEFAULT_READINESS_TIMEOUT_SECONDS,
) -> ReadinessResponse:
    """Execute concurrent bounded-timeout readiness probes across runtime dependencies."""
    postgres, qdrant, openfga, redis = await asyncio.gather(
        _run_bounded_probe(
            "postgres",
            _probe_postgres(settings),
            timeout_seconds=timeout_seconds,
        ),
        _run_bounded_probe(
            "qdrant",
            _probe_qdrant(settings, timeout_seconds=timeout_seconds),
            timeout_seconds=timeout_seconds,
        ),
        _run_bounded_probe(
            "openfga",
            _probe_openfga(settings),
            timeout_seconds=timeout_seconds,
        ),
        _run_bounded_probe(
            "redis",
            _probe_redis(settings, timeout_seconds=timeout_seconds),
            timeout_seconds=timeout_seconds,
        ),
    )
    checks = ReadinessChecks(
        postgres=postgres,
        qdrant=qdrant,
        openfga=openfga,
        redis=redis,
    )
    all_ready = all(value in ("ok", "skipped") for value in (postgres, qdrant, openfga, redis))
    return ReadinessResponse(
        status="ready" if all_ready else "not_ready",
        checks=checks,
    )
