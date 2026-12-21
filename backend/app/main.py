"""Sentinel RAG FastAPI application entrypoint with zero-trust JWT middleware."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse

from backend.app.api.query_routes import QueryServiceRuntime, query_router
from backend.app.api.routes import router
from backend.app.core.config import Settings, get_settings
from backend.app.db.session import InactiveTenantError, dispose_runtime_engine
from backend.app.retrieval.query_service import GroundedQueryService
from backend.app.security.auth import ZeroTrustJWTMiddleware


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    """Manage clean disposal of runtime database and external retrieval clients on shutdown."""
    yield
    runtime = getattr(application.state, "query_runtime", None)
    if isinstance(runtime, QueryServiceRuntime):
        await runtime.aclose()
    await dispose_runtime_engine()


def create_app(
    settings: Settings | None = None,
    *,
    query_service: GroundedQueryService | None = None,
) -> FastAPI:
    """Construct FastAPI application wrapped with ZeroTrustJWTMiddleware."""
    active_settings = settings or get_settings()
    is_production = active_settings.environment == "production"

    application = FastAPI(
        title="Sentinel RAG API",
        version="0.1.0",
        lifespan=lifespan,
        docs_url=None if is_production else "/docs",
        redoc_url=None if is_production else "/redoc",
        openapi_url=None if is_production else "/openapi.json",
    )
    application.state.query_runtime = QueryServiceRuntime(
        settings=active_settings,
        override_service=query_service,
    )

    @application.exception_handler(InactiveTenantError)
    async def _handle_inactive_tenant(
        _request: Request,
        _exc: InactiveTenantError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={"detail": "Tenant is inactive or not provisioned."},
        )

    provider = (lambda: active_settings) if settings is not None else get_settings
    application.add_middleware(ZeroTrustJWTMiddleware, settings_provider=provider)
    application.include_router(router)
    application.include_router(query_router)
    return application


app = create_app()
