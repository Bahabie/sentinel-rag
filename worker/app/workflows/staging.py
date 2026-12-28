"""Tenant-isolated AES-256-GCM encrypted staging store delegating to shared backend module."""

from __future__ import annotations

from pathlib import Path

from backend.app.documents.staging import (
    EncryptedStagingStore as _BaseEncryptedStagingStore,
)
from backend.app.documents.staging import (
    StagingIntegrityError as StagingIntegrityError,
)
from backend.app.documents.staging import (
    build_staging_aad as build_staging_aad,
)
from worker.app.config import get_worker_settings
from worker.app.pii.config import PiiVaultSettings, get_pii_vault_settings


class EncryptedStagingStore(_BaseEncryptedStagingStore):
    """Worker-settings-aware wrapper preserving existing constructor and purge_stale defaults."""

    def __init__(
        self,
        root_dir: Path | None = None,
        *,
        pii_settings: PiiVaultSettings | None = None,
    ) -> None:
        worker_settings = get_worker_settings()
        active_pii = pii_settings or get_pii_vault_settings()
        base_dir = root_dir if root_dir is not None else worker_settings.staging_dir
        super().__init__(
            root_dir=base_dir,
            master_key=active_pii.master_key_bytes(),
            key_version=active_pii.pii_vault_key_version,
            default_max_age_seconds=worker_settings.staging_max_age_seconds,
        )


__all__ = [
    "EncryptedStagingStore",
    "StagingIntegrityError",
    "build_staging_aad",
]
