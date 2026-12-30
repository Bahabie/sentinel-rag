"""Structured PII-safe JSON logging with optional OTel trace correlation and secret redaction."""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime
from typing import Any, Literal

from backend.app.security.context import _tenant_context_var

_BEARER_TOKEN_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")
_API_KEY_HEADER_RE = re.compile(
    r"(?i)\b(x-api-key|api-key|authorization)\s*([:=])\s*['\"]?[A-Za-z0-9._~+/=-]{8,}['\"]?"
)
_NOISY_LOGGERS: tuple[str, ...] = (
    "docling",
    "docling.backend",
    "docling_core",
    "httpx",
    "httpcore",
)
_DEPLOYED_ENVS: frozenset[str] = frozenset({"staging", "production"})


def redact_sensitive_log_text(text: str) -> str:
    """Scrub accidental Bearer tokens and API key values from log messages."""
    redacted = _BEARER_TOKEN_RE.sub("Bearer [REDACTED]", text)
    return _API_KEY_HEADER_RE.sub(r"\1\2[REDACTED]", redacted)


class SecretRedactionFilter(logging.Filter):
    """Logging filter sanitizing accidental auth credentials before emission."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        cleaned = redact_sensitive_log_text(rendered)
        if cleaned != rendered:
            record.msg = cleaned
            record.args = ()
        return True


def _active_trace_fields() -> tuple[str | None, str | None]:
    try:
        from opentelemetry import trace

        span_ctx = trace.get_current_span().get_span_context()
        if span_ctx.is_valid:
            return f"{span_ctx.trace_id:032x}", f"{span_ctx.span_id:016x}"
    except Exception:
        return None, None
    return None, None


class PiiSafeJsonFormatter(logging.Formatter):
    """Single-line JSON log formatter emitting correlation IDs without raw PII or prompts."""

    def __init__(self, *, service_name: str, environment: str) -> None:
        super().__init__()
        self._service_name = service_name
        self._environment = environment.strip().lower()

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created, tz=UTC).isoformat().replace("+00:00", "Z")
        payload: dict[str, Any] = {
            "timestamp": ts,
            "level": record.levelname,
            "logger": record.name,
            "service": self._service_name,
            "environment": self._environment,
            "message": redact_sensitive_log_text(record.getMessage()),
        }

        trace_id, span_id = _active_trace_fields()
        if trace_id is not None and span_id is not None:
            payload["trace_id"] = trace_id
            payload["span_id"] = span_id

        tenant_ctx = _tenant_context_var.get()
        if tenant_ctx is not None:
            payload["tenant_id"] = str(tenant_ctx.tenant_id)

        if record.exc_info and record.exc_info[0] is not None:
            exc_type = record.exc_info[0]
            payload["exception_type"] = exc_type.__name__
            if self._environment not in _DEPLOYED_ENVS:
                payload["traceback"] = redact_sensitive_log_text(
                    self.formatException(record.exc_info)
                )

        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def configure_logging(
    *,
    service_name: str,
    environment: str,
    log_format: Literal["json", "text"] = "json",
    log_level: str = "INFO",
) -> None:
    """Idempotently configure structured PII-safe logging while preserving pytest capture."""
    level_num = getattr(logging, log_level.strip().upper(), logging.INFO)
    root = logging.getLogger()
    root.setLevel(level_num)

    redaction_filter = SecretRedactionFilter()
    formatter: logging.Formatter
    if log_format == "json":
        formatter = PiiSafeJsonFormatter(service_name=service_name, environment=environment)
    else:
        formatter = logging.Formatter(
            fmt="%(asctime)s %(levelname)s [%(name)s] %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
        )

    # Preserve pytest LogCaptureHandler when running under pytest; only manage our own handler.
    sentinel_handlers = [h for h in root.handlers if getattr(h, "_sentinel_managed", False) is True]
    if sentinel_handlers:
        for handler in sentinel_handlers:
            handler.setFormatter(formatter)
            handler.setLevel(level_num)
    elif not root.handlers:
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(formatter)
        stream_handler.setLevel(level_num)
        stream_handler.addFilter(redaction_filter)
        stream_handler._sentinel_managed = True  # type: ignore[attr-defined]
        root.addHandler(stream_handler)
    else:
        # Avoid replacing pytest caplog handlers; attach redaction filter only to non-capture
        # stream handlers owned by uvicorn/runtime when no managed handler exists.
        for handler in root.handlers:
            if type(handler).__name__ == "LogCaptureHandler":
                continue
            handler.setFormatter(formatter)
            if not any(isinstance(f, SecretRedactionFilter) for f in handler.filters):
                handler.addFilter(redaction_filter)

    for logger_name in _NOISY_LOGGERS:
        logging.getLogger(logger_name).setLevel(logging.WARNING)
