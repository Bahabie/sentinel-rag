# syntax=docker/dockerfile:1.7

FROM ghcr.io/astral-sh/uv:0.13.15 AS uv_bin

FROM python:3.12.10-slim-bookworm AS builder

COPY --from=uv_bin /uv /uvx /bin/

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_HTTP_TIMEOUT=180

COPY pyproject.toml uv.lock ./
COPY backend/pyproject.toml backend/pyproject.toml
COPY worker/pyproject.toml worker/pyproject.toml

RUN uv sync --frozen --no-dev --no-install-project --package sentinel-backend

COPY backend/ backend/
RUN uv sync --frozen --no-dev --package sentinel-backend

# Enforce sentinel-backend zero-bloat dependency guard inside the image.
RUN /app/.venv/bin/python -c "\
import importlib.metadata as m, re, sys; \
bad = sorted({d.metadata['Name'] for d in m.distributions() \
    if d.metadata['Name'] and re.match(r'^(torch|nvidia-|triton|scipy|nltk)$', d.metadata['Name'], re.I) \
    or (d.metadata['Name'] and d.metadata['Name'].lower().startswith('nvidia-'))}); \
sys.exit(f'Forbidden bloat packages in sentinel-backend: {bad}') if bad else print('Zero-bloat guard OK')"

FROM python:3.12.10-slim-bookworm AS runtime

ARG PREWARM_MODELS=false

WORKDIR /app
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONPATH="/app" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN groupadd --gid 10001 sentinel \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin sentinel \
    && mkdir -p /app/.data/documents /app/.data/staging /app/.data/models/fastembed \
    && chown -R 10001:10001 /app/.data

COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv
COPY --chown=10001:10001 backend /app/backend
COPY --chown=10001:10001 .agents/skills/rls-audit/check_rls.py /app/.agents/skills/rls-audit/check_rls.py

USER sentinel

RUN if [ "$PREWARM_MODELS" = "true" ]; then \
        python -c "\
from pathlib import Path; \
from backend.app.retrieval.embeddings import FastEmbedHybridEmbedder; \
from backend.app.retrieval.reranker import FastEmbedCrossEncoderReranker; \
cache = Path('/app/.data/models/fastembed'); \
FastEmbedHybridEmbedder(cache_dir=cache, local_files_only=False).warm_models(); \
FastEmbedCrossEncoderReranker(cache_dir=cache, local_files_only=False, environment='local').warm_model(); \
print('Pre-warmed FastEmbed ONNX models')"; \
    fi

EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=5s --start-period=15s --retries=6 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/readyz', timeout=3).read()"]

CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
