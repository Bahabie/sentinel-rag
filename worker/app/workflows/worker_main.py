"""CLI entrypoint launching the Hatchet v1 durable ingestion worker process."""

from __future__ import annotations

import contextlib
import os
import threading

from dotenv import load_dotenv
from hatchet_sdk import Hatchet

from backend.app.core.config import QdrantSettings, get_qdrant_settings
from backend.app.observability.logging import configure_logging
from backend.app.observability.tracing import setup_tracing, shutdown_tracing
from backend.app.retrieval.embeddings import FastEmbedHybridEmbedder
from worker.app.config import (
    WorkerSettings,
    get_worker_settings,
)
from worker.app.config import (
    validate_worker_transport_security as validate_worker_transport_security,
)
from worker.app.pii.config import get_pii_vault_settings
from worker.app.pii.scrubber import build_offline_analyzer
from worker.app.workflows.ingestion_workflow import (
    build_default_step_dependencies,
    build_ingestion_workflow,
)
from worker.app.workflows.staging import EncryptedStagingStore


def start_periodic_staging_sweeper(
    staging: EncryptedStagingStore,
    *,
    max_age_seconds: int,
    interval_seconds: float | None = None,
) -> tuple[threading.Event, threading.Thread]:
    """Run an immediate stale staging sweep and launch a daemon periodic sweeper thread."""
    staging.purge_stale(max_age_seconds=max_age_seconds)
    sweep_interval = (
        interval_seconds
        if interval_seconds is not None
        else float(min(max(max_age_seconds // 4, 60), 900))
    )
    stop_event = threading.Event()

    def _sweep_loop() -> None:
        while not stop_event.wait(timeout=sweep_interval):
            with contextlib.suppress(OSError):
                staging.purge_stale(max_age_seconds=max_age_seconds)

    sweeper = threading.Thread(
        target=_sweep_loop,
        name="sentinel-staging-sweeper",
        daemon=True,
    )
    sweeper.start()
    return stop_event, sweeper


def warm_local_onnx_embedder_if_required(
    worker_settings: WorkerSettings,
    *,
    qdrant_settings: QdrantSettings | None = None,
) -> FastEmbedHybridEmbedder | None:
    """Eagerly verify local ONNX models at worker startup when local_files_only is enabled."""
    if not worker_settings.enable_vector_indexing:
        return None
    active_qdrant = qdrant_settings or get_qdrant_settings()
    if not active_qdrant.embedding_local_files_only:
        return None
    embedder = FastEmbedHybridEmbedder.from_settings(active_qdrant)
    embedder.warm_models()
    return embedder


def main() -> None:
    """Validate startup secrets, warm offline NLP models, purge stale staging, and start worker."""
    load_dotenv(".env")
    token = os.environ.get("HATCHET_CLIENT_TOKEN", "").strip()
    if not token:
        raise RuntimeError(
            "HATCHET_CLIENT_TOKEN is required to start the Hatchet worker. "
            "Mint a token via `docker compose exec -T hatchet-lite /hatchet-admin token create`."
        )

    pii_settings = get_pii_vault_settings()
    log_fmt = os.environ.get("LOG_FORMAT", "json").strip().lower()
    configure_logging(
        service_name=os.environ.get("OTEL_SERVICE_NAME", "sentinel-worker").strip()
        or "sentinel-worker",
        environment=pii_settings.environment,
        log_format="text" if log_fmt == "text" else "json",
        log_level=os.environ.get("LOG_LEVEL", "INFO").strip().upper() or "INFO",
    )
    otel_provider = None
    if os.environ.get("OTEL_ENABLED", "false").strip().lower() == "true":
        otel_endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip() or None
        raw_ratio = os.environ.get("OTEL_TRACES_SAMPLER_RATIO", "1.0").strip()
        try:
            sampler_ratio = float(raw_ratio)
        except ValueError:
            sampler_ratio = 1.0
        otel_provider = setup_tracing(
            service_name=os.environ.get("OTEL_SERVICE_NAME", "sentinel-worker").strip()
            or "sentinel-worker",
            environment=pii_settings.environment,
            otlp_endpoint=otel_endpoint,
            sampler_ratio=sampler_ratio,
        )
    validate_worker_transport_security(
        environment=pii_settings.environment,
        tls_strategy=os.environ.get(
            "HATCHET_CLIENT_TLS_STRATEGY",
            pii_settings.hatchet_client_tls_strategy,
        ),
    )

    # Fail fast before connecting to Hatchet if vault master key or spaCy model is missing
    _ = pii_settings.master_key_bytes()
    _ = build_offline_analyzer()

    worker_settings = get_worker_settings()
    warmed_embedder = warm_local_onnx_embedder_if_required(worker_settings)
    deps = build_default_step_dependencies(
        worker_settings,
        embedder=warmed_embedder,
    )
    stop_event, _sweeper = start_periodic_staging_sweeper(
        deps.staging,
        max_age_seconds=worker_settings.staging_max_age_seconds,
    )

    hatchet = Hatchet()
    bundle = build_ingestion_workflow(
        hatchet,
        settings=worker_settings,
        deps=deps,
    )
    worker = hatchet.worker(
        "sentinel-ingestion-worker",
        slots=worker_settings.hatchet_worker_slots,
        workflows=[bundle.workflow],
    )
    try:
        worker.start()
    finally:
        stop_event.set()
        shutdown_tracing(otel_provider)


if __name__ == "__main__":
    main()
