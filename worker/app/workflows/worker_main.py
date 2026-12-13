"""CLI entrypoint launching the Hatchet v1 durable ingestion worker process."""

from __future__ import annotations

import os

from dotenv import load_dotenv
from hatchet_sdk import Hatchet

from worker.app.config import get_worker_settings
from worker.app.pii.config import get_pii_vault_settings
from worker.app.pii.scrubber import build_offline_analyzer
from worker.app.workflows.ingestion_workflow import (
    build_default_step_dependencies,
    build_ingestion_workflow,
)


def main() -> None:
    """Validate startup secrets, warm offline NLP models, purge stale staging, and start worker."""
    load_dotenv(".env")
    token = os.environ.get("HATCHET_CLIENT_TOKEN", "").strip()
    if not token:
        raise RuntimeError(
            "HATCHET_CLIENT_TOKEN is required to start the Hatchet worker. "
            "Mint a token via `docker compose exec -T hatchet-lite /hatchet-admin token create`."
        )

    # Fail fast before connecting to Hatchet if vault master key or spaCy model is missing
    _ = get_pii_vault_settings().master_key_bytes()
    _ = build_offline_analyzer()

    worker_settings = get_worker_settings()
    deps = build_default_step_dependencies(worker_settings)
    deps.staging.purge_stale(max_age_seconds=worker_settings.staging_max_age_seconds)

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
    worker.start()


if __name__ == "__main__":
    main()
