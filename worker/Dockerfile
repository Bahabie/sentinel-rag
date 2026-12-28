# syntax=docker/dockerfile:1.7

FROM ghcr.io/astral-sh/uv:0.13.15 AS uv_bin

FROM python:3.12.10-slim-bookworm AS builder

COPY --from=uv_bin /uv /uvx /bin/

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_HTTP_TIMEOUT=300 \
    UV_CONCURRENT_DOWNLOADS=4

COPY pyproject.toml uv.lock ./
COPY backend/pyproject.toml backend/pyproject.toml
COPY worker/pyproject.toml worker/pyproject.toml

COPY deploy/worker/filter_cpu_deps.py /tmp/filter_cpu_deps.py

# Install locked sentinel-worker dependencies while substituting CPU-only PyTorch wheels
# so Linux containers do not pull multi-GB unused CUDA (nvidia-* / cuda-* / triton) wheels.
RUN uv venv /app/.venv --python /usr/local/bin/python3 \
    && uv export --frozen --no-dev --package sentinel-worker --no-hashes --no-emit-project --no-emit-workspace > /tmp/worker-all.txt \
    && /app/.venv/bin/python /tmp/filter_cpu_deps.py /tmp/worker-all.txt /tmp/worker-deps.txt /tmp/torch-cpu.txt \
    && uv pip install --python /app/.venv/bin/python --no-deps --index-url https://download.pytorch.org/whl/cpu -r /tmp/torch-cpu.txt \
    && uv pip install --python /app/.venv/bin/python --no-deps -r /tmp/worker-deps.txt \
    && rm -f /tmp/filter_cpu_deps.py /tmp/worker-all.txt /tmp/worker-deps.txt /tmp/torch-cpu.txt

COPY backend/ backend/
COPY worker/ worker/
RUN uv pip install --python /app/.venv/bin/python --no-deps ./backend ./worker

FROM python:3.12.10-slim-bookworm AS runtime

ARG PREWARM_MODELS=false

WORKDIR /app
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONPATH="/app" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HF_HOME="/app/.data/models/huggingface" \
    TORCH_HOME="/app/.data/models/torch"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libgl1 \
        libglib2.0-0 \
        libgomp1 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 sentinel \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin sentinel \
    && mkdir -p /app/.data/documents /app/.data/staging /app/.data/models/fastembed /app/.data/models/huggingface /app/.data/models/docling \
    && chown -R 10001:10001 /app/.data

COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv
COPY --chown=10001:10001 backend /app/backend
COPY --chown=10001:10001 worker /app/worker
COPY --chown=10001:10001 deploy/worker/entrypoint.sh /app/entrypoint.sh
RUN chmod 0755 /app/entrypoint.sh

USER sentinel

RUN python -c "import torch, torchvision, docling, presidio_analyzer, spacy.util, hatchet_sdk; assert spacy.util.is_package('en_core_web_sm'); assert 'cpu' in torch.__version__; print('Worker imports OK:', torch.__version__, torchvision.__version__)"

RUN if [ "$PREWARM_MODELS" = "true" ]; then \
        python -c "\
from pathlib import Path; \
from backend.app.retrieval.embeddings import FastEmbedHybridEmbedder; \
FastEmbedHybridEmbedder(cache_dir=Path('/app/.data/models/fastembed'), local_files_only=False).warm_models(); \
print('Pre-warmed FastEmbed ONNX models')" \
        && docling-tools models download --output-dir /app/.data/models/docling; \
    fi

ENTRYPOINT ["/app/entrypoint.sh"]

# Optional zero-bloat local demo seeder target (keeps sentinel-rag-worker:local free of reportlab).
FROM builder AS demo-seeder-builder

RUN uv export --frozen --only-group dev --no-hashes | grep -i '^reportlab==' > /tmp/reportlab.txt \
    && uv pip install --python /app/.venv/bin/python --target /tmp/demo-site --no-deps -r /tmp/reportlab.txt \
    && rm -f /tmp/reportlab.txt

FROM runtime AS demo-seeder

COPY --from=demo-seeder-builder --chown=10001:10001 /tmp/demo-site /app/.demo-site
COPY --chown=10001:10001 scripts/seed_demo.py /app/scripts/seed_demo.py
COPY --chown=10001:10001 deploy/demo/seed-if-enabled.sh /app/seed-if-enabled.sh

USER root
RUN chmod 0755 /app/seed-if-enabled.sh
USER sentinel

ENV PYTHONPATH="/app:/app/.demo-site"

RUN python -c "import reportlab; print('Demo seeder ready:', reportlab.__version__)"

ENTRYPOINT ["/app/seed-if-enabled.sh"]
