"""Offline unit & API tests for JSON logging, Prometheus /metrics, and PII-safe OTel tracing."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
from typing import Any
from uuid import UUID, uuid4

import httpx
import jwt
import pytest
from httpx import ASGITransport, AsyncClient
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from pydantic import SecretStr

from backend.app.core.config import Settings
from backend.app.generation.condenser import OpenAICompatibleQueryCondenser
from backend.app.generation.spotlighting import SpotlightingEngine
from backend.app.generation.synthesizer import OpenAICompatibleSynthesizer
from backend.app.main import create_app
from backend.app.memory.session_memory import ConversationTurn
from backend.app.observability.logging import (
    PiiSafeJsonFormatter,
    SecretRedactionFilter,
    redact_sensitive_log_text,
)
from backend.app.observability.metrics import (
    GATE_SATURATION_TOTAL,
    LLM_TOKENS_TOTAL,
    SEMANTIC_CACHE_REQUESTS_TOTAL,
    render_metrics_payload,
)
from backend.app.observability.tracing import (
    sanitize_redis_statement,
    setup_tracing,
    shutdown_tracing,
)
from backend.app.retrieval.expansion import ExpandedCitation
from backend.app.retrieval.query_service import QuerySaturatedError
from backend.app.security.context import (
    TenantContext,
    reset_tenant_context,
    set_tenant_context,
)


def _settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "environment": "test",
        "database_url": "postgresql+asyncpg://app_user:pw@127.0.0.1:6432/sentinel",
        "migration_database_url": "postgresql+asyncpg://migration_owner:pw@127.0.0.1:5432/sentinel",
        "jwt_secret_key": "test-only-hs256-signing-key-with-sufficient-entropy-0123456789",
        "enable_local_demo_routes": False,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _mint_jwt(
    settings: Settings,
    *,
    tenant_id: UUID,
    user_id: str = "alice@example.com",
    roles: tuple[str, ...] = ("reader",),
) -> str:
    return str(
        jwt.encode(
            {
                "iat": 1_700_000_000,
                "exp": 4_102_444_800,
                "iss": settings.jwt_issuer,
                "aud": settings.jwt_audience,
                "tenant_id": str(tenant_id),
                "user_id": user_id,
                "roles": list(roles),
            },
            settings.require_jwt_secret_key(),
            algorithm=settings.jwt_algorithm,
        )
    )


def _make_citation(doc_id: UUID | None = None) -> ExpandedCitation:
    return ExpandedCitation(
        tenant_id=uuid4(),
        document_id=doc_id or uuid4(),
        document_title="NIST SP 800-207",
        version_id=uuid4(),
        version_num=1,
        child_chunk_id=uuid4(),
        parent_chunk_id=uuid4(),
        section_path=("Zero Trust", "Components"),
        page_no=None,
        bboxes=(),
        child_text="The Policy Engine decides access per request.",
        parent_text="The Policy Engine decides access per request.",
        rerank_score=0.92,
        supporting_spans=(),
    )


def test_json_logging_redacts_secrets_includes_trace_and_hides_prod_tracebacks() -> None:
    redacted = redact_sensitive_log_text(
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig x-api-key=supersecret12345"
    )
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
    assert "supersecret12345" not in redacted
    assert "Bearer [REDACTED]" in redacted

    exporter = InMemorySpanExporter()
    provider = setup_tracing(
        service_name="test-svc",
        environment="test",
        span_exporter=exporter,
        instrument_libraries=False,
        set_global_provider=False,
    )
    tracer = provider.get_tracer("test")
    tid = uuid4()
    tok = set_tenant_context(
        TenantContext(tenant_id=tid, user_id="secret-user@example.com", roles=("reader",))
    )
    try:
        formatter_prod = PiiSafeJsonFormatter(
            service_name="sentinel-backend", environment="production"
        )
        try:
            raise RuntimeError("raw prompt leak should not dump traceback in prod")
        except RuntimeError:
            import sys

            exc_info = sys.exc_info()
            record = logging.LogRecord(
                name="sentinel.test",
                level=logging.ERROR,
                pathname=__file__,
                lineno=1,
                msg="failed with Bearer secret_token_value_123456",
                args=(),
                exc_info=exc_info,
            )
            with tracer.start_as_current_span("unit.span"):
                line = formatter_prod.format(record)
        parsed = json.loads(line)
        assert parsed["service"] == "sentinel-backend"
        assert parsed["environment"] == "production"
        assert parsed["tenant_id"] == str(tid)
        assert len(parsed["trace_id"]) == 32
        assert len(parsed["span_id"]) == 16
        assert "secret-user@example.com" not in line
        assert "secret_token_value_123456" not in line
        assert "traceback" not in parsed
        assert parsed["exception_type"] == "RuntimeError"

        # SecretRedactionFilter mutates raw record messages before emission
        rec2 = logging.LogRecord(
            name="t",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="Header Bearer abcdefgh12345678",
            args=(),
            exc_info=None,
        )
        assert SecretRedactionFilter().filter(rec2) is True
        assert "abcdefgh12345678" not in rec2.getMessage()
    finally:
        reset_tenant_context(tok)
        shutdown_tracing(provider)


async def test_metrics_endpoint_auth_matrix_and_disabled_mode() -> None:
    tid = uuid4()
    scrape_token = "metrics-scrape-token-0123456789-abcdef-ghij"

    # Local/test without token -> 200 open
    local_app = create_app(_settings(environment="test", metrics_enabled=True))
    async with AsyncClient(
        transport=ASGITransport(app=local_app), base_url="http://test"
    ) as client:
        r_health = await client.get("/healthz")
        assert r_health.status_code == 200
        r_metrics = await client.get("/metrics")
        assert r_metrics.status_code == 200
        assert "sentinel_http_requests_total" in r_metrics.text

    # Disabled -> 404
    disabled_app = create_app(_settings(environment="test", metrics_enabled=False))
    async with AsyncClient(
        transport=ASGITransport(app=disabled_app), base_url="http://test"
    ) as client:
        r_off = await client.get("/metrics")
        assert r_off.status_code in {401, 404}

    # Production without METRICS_AUTH_TOKEN -> 401 unauth, 403 reader, 200 admin
    fresh_pii_key = SecretStr(base64.b64encode(os.urandom(32)).decode("ascii"))
    prod_settings = _settings(
        environment="production",
        qdrant_url="https://qdrant.example.com",
        qdrant_api_key=SecretStr("prod-qdrant-api-key-0123456789-abcdef-xyz"),
        openfga_api_url="https://openfga.example.com",
        openfga_api_token=SecretStr("prod-openfga-api-token-0123456789-abcdef"),
        openfga_store_id="01ARZ3NDEKTSV4RRFFQ69G5FAV",
        openfga_model_id="01ARZ3NDEKTSV4RRFFQ69G5FAW",
        embedding_local_files_only=True,
        redis_url=SecretStr(
            "rediss://:prod-redis-password-0123456789-abcdef@redis.example.com:6379/0"
        ),
        jwt_secret_key="prod-hs256-jwt-signing-key-with-high-entropy-0123456789",
        cors_allowed_origins=("https://app.example.com",),
        pii_vault_encryption_key=fresh_pii_key,
        metrics_enabled=True,
    )
    prod_app = create_app(prod_settings)
    reader_tok = _mint_jwt(prod_settings, tenant_id=tid, roles=("reader",))
    admin_tok = _mint_jwt(prod_settings, tenant_id=tid, roles=("admin",))
    async with AsyncClient(transport=ASGITransport(app=prod_app), base_url="http://test") as client:
        assert (await client.get("/metrics")).status_code == 401
        assert (
            await client.get("/metrics", headers={"Authorization": f"Bearer {reader_tok}"})
        ).status_code == 403
        assert (
            await client.get("/metrics", headers={"Authorization": f"Bearer {admin_tok}"})
        ).status_code == 200

    # Production WITH METRICS_AUTH_TOKEN -> valid scrape token passes, bad token rejected
    prod_tok_settings = _settings(
        environment="production",
        qdrant_url="https://qdrant.example.com",
        qdrant_api_key=SecretStr("prod-qdrant-api-key-0123456789-abcdef-xyz"),
        openfga_api_url="https://openfga.example.com",
        openfga_api_token=SecretStr("prod-openfga-api-token-0123456789-abcdef"),
        openfga_store_id="01ARZ3NDEKTSV4RRFFQ69G5FAV",
        openfga_model_id="01ARZ3NDEKTSV4RRFFQ69G5FAW",
        embedding_local_files_only=True,
        redis_url=SecretStr(
            "rediss://:prod-redis-password-0123456789-abcdef@redis.example.com:6379/0"
        ),
        jwt_secret_key="prod-hs256-jwt-signing-key-with-high-entropy-0123456789",
        cors_allowed_origins=("https://app.example.com",),
        pii_vault_encryption_key=fresh_pii_key,
        metrics_enabled=True,
        metrics_auth_token=SecretStr(scrape_token),
    )
    prod_tok_app = create_app(prod_tok_settings)
    async with AsyncClient(
        transport=ASGITransport(app=prod_tok_app), base_url="http://test"
    ) as client:
        assert (
            await client.get("/metrics", headers={"Authorization": "Bearer wrong-token"})
        ).status_code == 401
        assert (
            await client.get("/metrics", headers={"Authorization": f"Bearer {scrape_token}"})
        ).status_code == 200


async def test_llm_token_counters_and_gate_saturation_metrics() -> None:
    tid = uuid4()
    tok = set_tenant_context(
        TenantContext(tenant_id=tid, user_id="analyst@example.com", roles=("analyst",))
    )
    try:
        # Mock OpenAI-compatible non-streaming, streaming, and condenser responses with usage
        def _handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            if body.get("stream"):
                sse = (
                    'data: {"choices":[{"delta":{"content":'
                    '"Policy Engine evaluates access [1]."}}]}\n\n'
                    'data: {"choices":[],"usage":{"prompt_tokens":42,"completion_tokens":9}}\n\n'
                    "data: [DONE]\n\n"
                )
                return httpx.Response(200, text=sse, headers={"content-type": "text/event-stream"})
            if body.get("max_tokens") == 128:
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"content": "policy engine access"}}],
                        "usage": {"prompt_tokens": 18, "completion_tokens": 5},
                    },
                )
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": "Policy Engine evaluates access [1]."}}],
                    "usage": {"prompt_tokens": 30, "completion_tokens": 7},
                },
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:
            synth = OpenAICompatibleSynthesizer(
                base_url="https://llm.example.com/v1",
                model="test-model-obs",
                http_client=http_client,
            )
            condenser = OpenAICompatibleQueryCondenser(
                base_url="https://llm.example.com/v1",
                model="test-model-obs",
                http_client=http_client,
            )
            cit = _make_citation()
            spotlighted = SpotlightingEngine().build_context(
                query="What does the Policy Engine do?",
                citations=(cit,),
            )

            draft = await synth.synthesize(
                query="What does the Policy Engine do?",
                citations=(cit,),
                spotlighted=spotlighted,
            )
            assert draft.prompt_tokens == 30
            assert draft.completion_tokens == 7

            pieces = [
                p
                async for p in synth.synthesize_stream(
                    query="What does the Policy Engine do?",
                    citations=(cit,),
                    spotlighted=spotlighted,
                )
            ]
            assert pieces

            turn = ConversationTurn(
                turn_index=1,
                redacted_query="What is the Policy Engine?",
                scrubbed_answer="It evaluates access.",
                cited_document_ids=(cit.document_id,),
                created_at="2026-12-29T00:00:00Z",
            )
            rewritten = await condenser.condense(
                current_query="How does it decide?",
                prior_turns=(turn,),
            )
            assert rewritten == "policy engine access"

        synth_prompt = LLM_TOKENS_TOTAL.labels(
            tenant_id=str(tid),
            model="test-model-obs",
            operation="synthesize",
            token_type="prompt",
        )._value.get()
        synth_comp = LLM_TOKENS_TOTAL.labels(
            tenant_id=str(tid),
            model="test-model-obs",
            operation="synthesize",
            token_type="completion",
        )._value.get()
        cond_prompt = LLM_TOKENS_TOTAL.labels(
            tenant_id=str(tid),
            model="test-model-obs",
            operation="condense",
            token_type="prompt",
        )._value.get()
        assert synth_prompt == 72.0  # 30 + 42
        assert synth_comp == 16.0  # 7 + 9
        assert cond_prompt == 18.0

        # Ensure metrics payload renders cleanly without exposing raw text
        payload_bytes, _ctype = render_metrics_payload()
        text = payload_bytes.decode("utf-8")
        assert "sentinel_llm_tokens_total" in text
        assert "Policy Engine" not in text
        assert GATE_SATURATION_TOTAL._name == "sentinel_gate_saturation"
        assert SEMANTIC_CACHE_REQUESTS_TOTAL._name == "sentinel_semantic_cache_requests"
    finally:
        reset_tenant_context(tok)


def test_otel_tracing_sanitizes_redis_and_blocks_sensitive_attributes() -> None:
    assert (
        sanitize_redis_statement(["FT.SEARCH", "sentinel_idx", "@tenant_id:{abcd}"]) == "FT.SEARCH"
    )
    assert (
        sanitize_redis_statement([b"hset", b"sentinel:sessmem:secret-user", b"payload"]) == "HSET"
    )
    assert sanitize_redis_statement([]) == "UNKNOWN"

    exporter = InMemorySpanExporter()
    provider = setup_tracing(
        service_name="sentinel-test",
        environment="test",
        span_exporter=exporter,
        instrument_libraries=False,
        set_global_provider=False,
    )
    tid = uuid4()
    secret_query = "CONFIDENTIAL SSN 123-45-6789 PROJECT-FALCON"
    tok = set_tenant_context(
        TenantContext(tenant_id=tid, user_id="secret-user-id", roles=("reader",))
    )
    try:
        tracer = provider.get_tracer("test")
        with tracer.start_as_current_span("db.redis") as span:
            span.set_attribute("db.system", "redis")
            span.set_attribute("db.statement", f"SET sentinel:sessmem:user '{secret_query}'")
            span.set_attribute("db.statement.parameters", f"('{secret_query}',)")
            span.set_attribute("http.request.header.authorization", "Bearer super-secret-jwt")
            span.set_attribute("url.query", f"q={secret_query}")
        spans = exporter.get_finished_spans()
        assert len(spans) == 1
        attrs = dict(spans[0].attributes or {})
        assert attrs.get("sentinel.tenant_id") == str(tid)
        assert attrs.get("db.statement") == "SET"
        assert "db.statement.parameters" not in attrs
        assert "http.request.header.authorization" not in attrs
        assert "url.query" not in attrs
        for value in attrs.values():
            assert secret_query not in str(value)
            assert "super-secret-jwt" not in str(value)
            assert "secret-user-id" not in str(value)
    finally:
        reset_tenant_context(tok)
        shutdown_tracing(provider)


async def test_route_template_cardinality_and_pdf_render_saturation_metric() -> None:
    from backend.app.documents.pdf_renderer import BoundedPdfPageRenderer, PdfRenderSaturatedError

    before = GATE_SATURATION_TOTAL.labels(gate="pdf_render", scope="tenant")._value.get()
    renderer = BoundedPdfPageRenderer(
        max_concurrency=2,
        tenant_max_concurrency=1,
        acquire_timeout_seconds=0.05,
        render_timeout_seconds=2.0,
    )
    tid = uuid4()
    gate = asyncio.Event()

    def _block() -> bytes:
        import time

        time.sleep(0.25)
        gate.set()
        return b"ok"

    try:
        t1 = asyncio.create_task(renderer._run_gated_job(tenant_id=tid, job=_block))
        await asyncio.sleep(0.02)
        with pytest.raises(PdfRenderSaturatedError):
            await renderer._run_gated_job(tenant_id=tid, job=_block)
        await t1
    finally:
        await renderer.aclose()

    after = GATE_SATURATION_TOTAL.labels(gate="pdf_render", scope="tenant")._value.get()
    assert after == before + 1.0

    # Ensure QuerySaturatedError remains importable and HTTP /unmatched collapses raw UUID paths
    assert QuerySaturatedError(tenant_scoped=True).tenant_scoped is True
    app = create_app(_settings(environment="test", metrics_enabled=True))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        random_id = uuid4()
        await client.get(f"/api/v1/does-not-exist/{random_id}")
        metrics_txt = (await client.get("/metrics")).text
        assert str(random_id) not in metrics_txt
        assert 'route="/unmatched"' in metrics_txt
