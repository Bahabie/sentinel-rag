"""Sentinel RAG FastAPI application entrypoint with zero-trust JWT and strict CORS middleware."""

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse

from backend.app.api.audit_routes import audit_router
from backend.app.api.conversation_routes import conversation_router
from backend.app.api.demo_routes import demo_router
from backend.app.api.document_routes import document_router
from backend.app.api.query_routes import QueryServiceRuntime, query_router
from backend.app.api.readiness import ReadinessResponse, check_readiness
from backend.app.api.routes import router
from backend.app.api.tenant_routes import tenant_router
from backend.app.authz.service import OpenFgaAuthorizer
from backend.app.core.config import Settings, get_settings
from backend.app.db.session import InactiveTenantError, dispose_runtime_engine
from backend.app.documents.artifact_store import EncryptedDocumentArtifactStore
from backend.app.documents.deletion import DocumentDeletionService
from backend.app.documents.ingestion_trigger import IngestionTrigger
from backend.app.documents.pdf_renderer import BoundedPdfPageRenderer
from backend.app.documents.staging import EncryptedStagingStore
from backend.app.generation.service import AnswerService
from backend.app.memory.conversation_store import ConversationStore
from backend.app.observability.logging import configure_logging
from backend.app.observability.metrics import PrometheusMetricsMiddleware
from backend.app.observability.tracing import (
    instrument_fastapi_app,
    setup_tracing,
    shutdown_tracing,
)
from backend.app.retrieval.query_service import GroundedQueryService
from backend.app.security.auth import ZeroTrustJWTMiddleware
from backend.app.security.oidc import OidcTokenVerifier


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    """Manage clean disposal of runtime database, OIDC, and external retrieval clients."""
    yield
    runtime = getattr(application.state, "query_runtime", None)
    if isinstance(runtime, QueryServiceRuntime):
        await runtime.aclose()
    if getattr(application.state, "owns_oidc_verifier", False):
        verifier = getattr(application.state, "oidc_verifier", None)
        if isinstance(verifier, OidcTokenVerifier):
            await verifier.aclose()
    await dispose_runtime_engine()
    if getattr(application.state, "owns_tracer_provider", False):
        shutdown_tracing(getattr(application.state, "tracer_provider", None))


def create_app(
    settings: Settings | None = None,
    *,
    query_service: GroundedQueryService | None = None,
    answer_service: AnswerService | None = None,
    authorizer: OpenFgaAuthorizer | None = None,
    artifact_store: EncryptedDocumentArtifactStore | None = None,
    pdf_renderer: BoundedPdfPageRenderer | None = None,
    staging_store: EncryptedStagingStore | None = None,
    ingestion_trigger: IngestionTrigger | None = None,
    deletion_service: DocumentDeletionService | None = None,
    conversation_store: ConversationStore | None = None,
    oidc_verifier: OidcTokenVerifier | None = None,
    readiness_checker: Callable[[Settings], Awaitable[ReadinessResponse]] | None = None,
) -> FastAPI:
    """Construct FastAPI application wrapped with ZeroTrustJWTMiddleware and outermost CORS."""
    active_settings = settings or get_settings()
    configure_logging(
        service_name=active_settings.otel_service_name,
        environment=active_settings.environment,
        log_format=active_settings.log_format,
        log_level=active_settings.log_level,
    )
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
        override_staging_store=staging_store,
        override_ingestion_trigger=ingestion_trigger,
        override_deletion_service=deletion_service,
        override_conversation_store=conversation_store,
    )
    application.state.readiness_checker = readiness_checker or check_readiness
    resolved_oidc_verifier: OidcTokenVerifier | None = oidc_verifier
    owns_oidc_verifier = False
    if resolved_oidc_verifier is None and active_settings.auth_mode == "oidc":
        resolved_oidc_verifier = OidcTokenVerifier(active_settings)
        owns_oidc_verifier = True
    application.state.oidc_verifier = resolved_oidc_verifier
    application.state.owns_oidc_verifier = owns_oidc_verifier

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
    application.add_middleware(
        ZeroTrustJWTMiddleware,
        settings_provider=provider,
        oidc_verifier=resolved_oidc_verifier,
    )

    is_local_demo = (
        active_settings.environment == "local"
        and active_settings.enable_local_demo_routes
        and active_settings.auth_mode == "static"
    )
    if is_local_demo:
        application.add_middleware(
            TrustedHostMiddleware,
            allowed_hosts=["localhost", "127.0.0.1", "[::1]", "testserver"],
        )

    # Added after ZeroTrustJWTMiddleware so CORSMiddleware is outermost in Starlette's ASGI stack:
    # handles preflight OPTIONS without JWT bypass and attaches CORS headers on 401/403/429/503.
    cors_origins = active_settings.resolved_cors_origins
    if cors_origins:
        allow_headers = ["Authorization", "Content-Type", "Accept"]
        if is_local_demo:
            allow_headers.append("X-Sentinel-Demo")
        application.add_middleware(
            CORSMiddleware,
            allow_origins=list(cors_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=allow_headers,
            expose_headers=["Retry-After"],
        )

    application.include_router(router)
    application.include_router(query_router)
    application.include_router(conversation_router)
    application.include_router(document_router)
    application.include_router(tenant_router)
    application.include_router(audit_router)
    if is_local_demo:
        application.include_router(demo_router)

    if active_settings.metrics_enabled:
        application.add_middleware(PrometheusMetricsMiddleware)

    application.state.tracer_provider = None
    application.state.owns_tracer_provider = False
    if active_settings.otel_enabled:
        tracer_provider = setup_tracing(
            service_name=active_settings.otel_service_name,
            environment=active_settings.environment,
            otlp_endpoint=active_settings.otel_exporter_otlp_endpoint,
            sampler_ratio=active_settings.otel_traces_sampler_ratio,
        )
        instrument_fastapi_app(application, tracer_provider=tracer_provider)
        application.state.tracer_provider = tracer_provider
        application.state.owns_tracer_provider = True

    return application


app = create_app()
