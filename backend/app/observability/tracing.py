"""PII-safe OpenTelemetry tracing bootstrap with sanitized Redis/AsyncPG/HTTPX/FastAPI spans."""

from __future__ import annotations

import logging
import threading
from collections.abc import Sequence
from contextlib import suppress
from typing import Any

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, SpanProcessor, TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    SimpleSpanProcessor,
    SpanExporter,
    SpanExportResult,
)
from opentelemetry.sdk.trace.sampling import TraceIdRatioBased
from opentelemetry.trace import Tracer

from backend.app.security.context import _tenant_context_var

logger = logging.getLogger(__name__)

_INSTRUMENTATION_LOCK = threading.Lock()
_LIBRARIES_INSTRUMENTED = False

_FORBIDDEN_SPAN_ATTRS: frozenset[str] = frozenset(
    {
        "db.statement.parameters",
        "db.query.text",
        "db.redis.args",
        "url.query",
        "http.target",
        "http.request.header.authorization",
        "http.request.header.api-key",
        "http.request.header.x-api-key",
        "http.request.body",
        "http.response.body",
    }
)


def get_tracer(name: str = "sentinel-rag") -> Tracer:
    """Return an OpenTelemetry tracer (no-op when tracing is disabled)."""
    return trace.get_tracer(name)


def sanitize_redis_statement(args: Sequence[object]) -> str:
    """Return ONLY the uppercase Redis command name, stripping keys, vectors, and session data."""
    if not args:
        return "UNKNOWN"
    first = args[0]
    if isinstance(first, (bytes, bytearray)):
        cmd = first.decode("ascii", errors="ignore").strip().upper()
    else:
        cmd = str(first).strip().upper()
    # Keep strictly command-name token (letters, digits, dot, hyphen, underscore)
    cleaned = "".join(ch for ch in cmd.split(maxsplit=1)[0] if ch.isalnum() or ch in "._-")
    return cleaned[:32] or "UNKNOWN"


def sanitize_span_attributes(raw_attrs: dict[str, Any] | None) -> dict[str, Any]:
    """Return a copy of span attributes stripped of forbidden/PII fields and raw Redis args."""
    if not raw_attrs:
        return {}
    is_redis = raw_attrs.get("db.system") == "redis"
    cleaned: dict[str, Any] = {}
    for key, val in raw_attrs.items():
        if key in _FORBIDDEN_SPAN_ATTRS or key.startswith("http.request.header."):
            continue
        if is_redis and key in {"db.statement", "db.query.text"} and isinstance(val, str):
            cleaned[key] = sanitize_redis_statement((val,))
        else:
            cleaned[key] = val
    return cleaned


class _SanitizingSpanExporter(SpanExporter):
    """Wraps any SpanExporter to strip forbidden attributes and raw Redis args before export."""

    def __init__(self, inner: SpanExporter) -> None:
        self._inner = inner

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        sanitized: list[ReadableSpan] = []
        for span in spans:
            safe_attrs = sanitize_span_attributes(dict(span.attributes or {}))
            sanitized.append(
                ReadableSpan(
                    name=span.name,
                    context=span.context,
                    parent=span.parent,
                    resource=span.resource,
                    attributes=safe_attrs,
                    events=span.events,
                    links=span.links,
                    kind=span.kind,
                    instrumentation_scope=span.instrumentation_scope,
                    status=span.status,
                    start_time=span.start_time,
                    end_time=span.end_time,
                )
            )
        return self._inner.export(sanitized)

    def shutdown(self) -> None:
        self._inner.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return self._inner.force_flush(timeout_millis)


class _PiiSafeSanitizingSpanProcessor(SpanProcessor):
    """Attaches non-PII tenant_id UUID attribute on span start."""

    def on_start(self, span: Any, parent_context: Any = None) -> None:
        tenant_ctx = _tenant_context_var.get()
        if (
            tenant_ctx is not None
            and span is not None
            and getattr(span, "is_recording", lambda: False)()
        ):
            with suppress(Exception):
                span.set_attribute("sentinel.tenant_id", str(tenant_ctx.tenant_id))

    def on_end(self, span: ReadableSpan) -> None:
        _ = span

    def shutdown(self) -> None:
        return None

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        _ = timeout_millis
        return True


def _redis_request_hook(span: Any, _instance: Any, args: Sequence[object], _kwargs: Any) -> None:
    if span is None or not getattr(span, "is_recording", lambda: False)():
        return
    cmd = sanitize_redis_statement(args)
    with suppress(Exception):
        span.update_name(cmd)
        span.set_attribute("db.statement", cmd)
        span.set_attribute("db.operation", cmd)


def _fastapi_server_request_hook(span: Any, _scope: dict[str, Any]) -> None:
    if span is None or not getattr(span, "is_recording", lambda: False)():
        return
    tenant_ctx = _tenant_context_var.get()
    if tenant_ctx is not None:
        with suppress(Exception):
            span.set_attribute("sentinel.tenant_id", str(tenant_ctx.tenant_id))


def setup_tracing(
    *,
    service_name: str,
    environment: str,
    otlp_endpoint: str | None = None,
    sampler_ratio: float = 1.0,
    span_exporter: SpanExporter | None = None,
    instrument_libraries: bool = True,
    set_global_provider: bool = True,
) -> TracerProvider:
    """Initialize a PII-safe OTel TracerProvider and optionally instrument httpx/asyncpg/redis."""
    resource = Resource.create(
        {
            "service.name": service_name,
            "deployment.environment": environment,
        }
    )
    provider = TracerProvider(
        resource=resource,
        sampler=TraceIdRatioBased(max(0.0, min(1.0, sampler_ratio))),
    )
    provider.add_span_processor(_PiiSafeSanitizingSpanProcessor())

    if span_exporter is not None:
        provider.add_span_processor(SimpleSpanProcessor(_SanitizingSpanExporter(span_exporter)))
    elif otlp_endpoint is not None and otlp_endpoint.strip():
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        provider.add_span_processor(
            BatchSpanProcessor(
                _SanitizingSpanExporter(OTLPSpanExporter(endpoint=otlp_endpoint.strip()))
            )
        )

    if set_global_provider:
        trace.set_tracer_provider(provider)

    if instrument_libraries:
        _instrument_outbound_libraries_once(provider)

    return provider


def _instrument_outbound_libraries_once(provider: TracerProvider) -> None:
    global _LIBRARIES_INSTRUMENTED
    with _INSTRUMENTATION_LOCK:
        if _LIBRARIES_INSTRUMENTED:
            return
        try:
            from opentelemetry.instrumentation.asyncpg import AsyncPGInstrumentor
            from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
            from opentelemetry.instrumentation.redis import RedisInstrumentor

            HTTPXClientInstrumentor().instrument(tracer_provider=provider)  # type: ignore[no-untyped-call]
            AsyncPGInstrumentor(capture_parameters=False).instrument(tracer_provider=provider)  # type: ignore[no-untyped-call]
            RedisInstrumentor().instrument(  # type: ignore[no-untyped-call]
                tracer_provider=provider,
                request_hook=_redis_request_hook,
            )
            _LIBRARIES_INSTRUMENTED = True
        except Exception as exc:
            logger.warning("OTel library auto-instrumentation incomplete (%s).", type(exc).__name__)


def instrument_fastapi_app(
    app: Any,
    *,
    tracer_provider: TracerProvider | None = None,
) -> None:
    """Instrument FastAPI routes excluding health/readiness/metrics probes."""
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

    FastAPIInstrumentor.instrument_app(
        app,
        tracer_provider=tracer_provider,
        excluded_urls="healthz,readyz,metrics",
        server_request_hook=_fastapi_server_request_hook,
    )


def shutdown_tracing(provider: TracerProvider | None) -> None:
    """Flush and shut down a TracerProvider cleanly."""
    if provider is None:
        return
    with suppress(Exception):
        provider.shutdown()
