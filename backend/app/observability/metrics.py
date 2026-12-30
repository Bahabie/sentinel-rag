"""Prometheus metrics registry, bounded-cardinality HTTP middleware, and RAG instrumentation."""

from __future__ import annotations

import time
from collections.abc import Generator
from contextlib import contextmanager
from typing import Literal
from uuid import UUID

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)
from starlette.types import ASGIApp, Message, Receive, Scope, Send

SENTINEL_METRICS_REGISTRY = CollectorRegistry()

_STAGE_LATENCY_BUCKETS: tuple[float, ...] = (
    0.002,
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
    30.0,
)
_HTTP_LATENCY_BUCKETS: tuple[float, ...] = (
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    15.0,
    30.0,
)

HTTP_REQUESTS_TOTAL = Counter(
    "sentinel_http_requests_total",
    "Total HTTP requests grouped by method, matched route template, and status class.",
    labelnames=("method", "route", "status_class"),
    registry=SENTINEL_METRICS_REGISTRY,
)

HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "sentinel_http_request_duration_seconds",
    "HTTP request duration in seconds by method and matched route template.",
    labelnames=("method", "route"),
    buckets=_HTTP_LATENCY_BUCKETS,
    registry=SENTINEL_METRICS_REGISTRY,
)

GATE_SATURATION_TOTAL = Counter(
    "sentinel_gate_saturation_total",
    "Total concurrency gate saturation timeouts (429 tenant / 503 global).",
    labelnames=("gate", "scope"),
    registry=SENTINEL_METRICS_REGISTRY,
)

GATE_IN_FLIGHT = Gauge(
    "sentinel_gate_in_flight",
    "Current in-flight operations holding bounded executor gates.",
    labelnames=("gate",),
    registry=SENTINEL_METRICS_REGISTRY,
)

SEMANTIC_CACHE_REQUESTS_TOTAL = Counter(
    "sentinel_semantic_cache_requests_total",
    "Semantic cache lookups by outcome (hit, miss, bypass, error).",
    labelnames=("outcome",),
    registry=SENTINEL_METRICS_REGISTRY,
)

RAG_STAGE_DURATION_SECONDS = Histogram(
    "sentinel_rag_stage_duration_seconds",
    "Latency distribution of individual RAG pipeline stages in seconds.",
    labelnames=("stage",),
    buckets=_STAGE_LATENCY_BUCKETS,
    registry=SENTINEL_METRICS_REGISTRY,
)

ANSWER_OUTCOMES_TOTAL = Counter(
    "sentinel_answer_outcomes_total",
    "Completed grounded answer outcomes across /answer and /answer/stream.",
    labelnames=("endpoint", "refused", "spotlighting_applied", "cache_hit"),
    registry=SENTINEL_METRICS_REGISTRY,
)

LLM_TOKENS_TOTAL = Counter(
    "sentinel_llm_tokens_total",
    "LLM prompt and completion tokens reported by external OpenAI-compatible providers.",
    labelnames=("tenant_id", "model", "operation", "token_type"),
    registry=SENTINEL_METRICS_REGISTRY,
)

GateName = Literal["query_embed", "query_rerank", "pdf_render"]
GateScope = Literal["tenant", "global"]
CacheOutcome = Literal["hit", "miss", "bypass", "error"]
RagStage = Literal[
    "embed",
    "acl_scope",
    "cache_lookup",
    "qdrant_rrf",
    "openfga_batch_check",
    "rls_hydrate",
    "rerank",
    "parent_expand",
    "condense",
    "synthesize",
    "pdf_render",
]
LlmOperation = Literal["synthesize", "condense"]


def record_http_request(
    *,
    method: str,
    route: str,
    status_code: int,
    duration_seconds: float,
) -> None:
    """Record bounded-cardinality HTTP counter and latency histogram."""
    status_class = f"{status_code // 100}xx" if 100 <= status_code <= 599 else "other"
    HTTP_REQUESTS_TOTAL.labels(
        method=method.upper(),
        route=route,
        status_class=status_class,
    ).inc()
    HTTP_REQUEST_DURATION_SECONDS.labels(
        method=method.upper(),
        route=route,
    ).observe(max(0.0, duration_seconds))


def record_gate_saturation(*, gate: GateName, tenant_scoped: bool) -> None:
    """Increment gate saturation counter when acquire timeout trips."""
    scope: GateScope = "tenant" if tenant_scoped else "global"
    GATE_SATURATION_TOTAL.labels(gate=gate, scope=scope).inc()


@contextmanager
def track_gate_in_flight(gate: GateName) -> Generator[None, None, None]:
    """Increment and reliably decrement in-flight gate gauge."""
    GATE_IN_FLIGHT.labels(gate=gate).inc()
    try:
        yield
    finally:
        GATE_IN_FLIGHT.labels(gate=gate).dec()


def inc_gate_in_flight(gate: GateName) -> None:
    """Increment in-flight gauge for callback-managed worker execution."""
    GATE_IN_FLIGHT.labels(gate=gate).inc()


def dec_gate_in_flight(gate: GateName) -> None:
    """Decrement in-flight gauge for callback-managed worker execution."""
    GATE_IN_FLIGHT.labels(gate=gate).dec()


def record_cache_outcome(outcome: CacheOutcome) -> None:
    """Record semantic cache lookup outcome."""
    SEMANTIC_CACHE_REQUESTS_TOTAL.labels(outcome=outcome).inc()


def observe_rag_stage(*, stage: RagStage, duration_seconds: float) -> None:
    """Record RAG pipeline stage latency observation in seconds."""
    RAG_STAGE_DURATION_SECONDS.labels(stage=stage).observe(max(0.0, duration_seconds))


def record_answer_outcome(
    *,
    endpoint: Literal["answer", "answer_stream"],
    refused: bool,
    spotlighting_applied: bool,
    cache_hit: bool,
) -> None:
    """Record grounded answer synthesis outcome."""
    ANSWER_OUTCOMES_TOTAL.labels(
        endpoint=endpoint,
        refused="true" if refused else "false",
        spotlighting_applied="true" if spotlighting_applied else "false",
        cache_hit="true" if cache_hit else "false",
    ).inc()


def record_llm_tokens(
    *,
    tenant_id: UUID | None,
    model: str,
    operation: LlmOperation,
    prompt_tokens: int | None,
    completion_tokens: int | None,
) -> None:
    """Record real LLM usage token counts per tenant UUID (never prompts or PII)."""
    tenant_label = str(tenant_id) if tenant_id is not None else "unknown"
    model_label = model.strip()[:128] or "unknown"
    if isinstance(prompt_tokens, int) and not isinstance(prompt_tokens, bool) and prompt_tokens > 0:
        LLM_TOKENS_TOTAL.labels(
            tenant_id=tenant_label,
            model=model_label,
            operation=operation,
            token_type="prompt",  # noqa: S106 - Prometheus label, not a credential
        ).inc(prompt_tokens)
    if (
        isinstance(completion_tokens, int)
        and not isinstance(completion_tokens, bool)
        and completion_tokens > 0
    ):
        LLM_TOKENS_TOTAL.labels(
            tenant_id=tenant_label,
            model=model_label,
            operation=operation,
            token_type="completion",  # noqa: S106 - Prometheus label, not a credential
        ).inc(completion_tokens)


def render_metrics_payload() -> tuple[bytes, str]:
    """Serialize Prometheus exposition format bytes and content-type header."""
    return generate_latest(SENTINEL_METRICS_REGISTRY), CONTENT_TYPE_LATEST


def _resolve_route_template(scope: Scope) -> str:
    route_obj = scope.get("route")
    path_tmpl = getattr(route_obj, "path", None)
    if isinstance(path_tmpl, str) and path_tmpl:
        return path_tmpl
    raw_path = scope.get("path", "")
    # Avoid high-cardinality raw UUID paths for unmatched 404/401 requests.
    if raw_path in {"/healthz", "/readyz", "/api/v1/auth/config", "/api/v1/context"}:
        return str(raw_path)
    return "/unmatched"


class PrometheusMetricsMiddleware:
    """Pure-ASGI middleware collecting bounded-cardinality HTTP metrics (excluding /metrics)."""

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        raw_path = scope.get("path", "")
        if raw_path == "/metrics":
            await self._app(scope, receive, send)
            return

        method = str(scope.get("method", "GET"))
        status_code = 500
        start = time.perf_counter()

        async def _send_wrapper(message: Message) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                raw_status = message.get("status", 500)
                if isinstance(raw_status, int):
                    status_code = raw_status
            await send(message)

        try:
            await self._app(scope, receive, _send_wrapper)
        finally:
            duration = time.perf_counter() - start
            record_http_request(
                method=method,
                route=_resolve_route_template(scope),
                status_code=status_code,
                duration_seconds=duration,
            )
