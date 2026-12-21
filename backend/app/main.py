"""Sentinel RAG FastAPI application entrypoint with zero-trust JWT and strict CORS middleware."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.app.api.demo_routes import demo_router
from backend.app.api.document_routes import document_router
from backend.app.api.query_routes import QueryServiceRuntime, query_router
from backend.app.api.routes import router
from backend.app.authz.service import OpenFgaAuthorizer
from backend.app.core.config import Settings, get_settings
from backend.app.db.session import InactiveTenantError, dispose_runtime_engine
from backend.app.documents.artifact_store import EncryptedDocumentArtifactStore
from backend.app.documents.pdf_renderer import BoundedPdfPageRenderer
from backend.app.generation.service import AnswerService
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
    answer_service: AnswerService | None = None,
    authorizer: OpenFgaAuthorizer | None = None,
    artifact_store: EncryptedDocumentArtifactStore | None = None,
    pdf_renderer: BoundedPdfPageRenderer | None = None,
) -> FastAPI:
    """Construct FastAPI application wrapped with ZeroTrustJWTMiddleware and outermost CORS."""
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
        override_answer_service=answer_service,
        override_authorizer=authorizer,
        override_artifact_store=artifact_store,
        override_pdf_renderer=pdf_renderer,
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

    # Added after ZeroTrustJWTMiddleware so CORSMiddleware is outermost in Starlette's ASGI stack:
    # handles preflight OPTIONS without JWT bypass and attaches CORS headers on 401/403/429/503.
    cors_origins = active_settings.resolved_cors_origins
    if cors_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=list(cors_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "Accept"],
            expose_headers=["Retry-After"],
        )

    application.include_router(router)
    application.include_router(query_router)
    application.include_router(document_router)
    if active_settings.environment == "local" and active_settings.enable_local_demo_routes:
        application.include_router(demo_router)
    return application


app = create_app()
