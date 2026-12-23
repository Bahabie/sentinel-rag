"""Typed worker ingestion, PII scrubbing, lifecycle, and Hatchet settings."""

import shutil
from functools import lru_cache
from pathlib import Path
from uuid import UUID

from pydantic import AliasChoices, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from backend.app.security.context import NIL_UUID
from worker.app.chunking.types import ChunkingConfig
from worker.app.parsers.types import (
    MAX_ALLOWED_DOCUMENT_TIMEOUT_SECONDS,
    MAX_ALLOWED_FILE_SIZE_BYTES,
    MAX_ALLOWED_PAGE_COUNT,
    MAX_ALLOWED_TOTAL_IMAGE_BYTES,
    ParseOptions,
)


class WorkerSettings(BaseSettings):
    """Configuration flags controlling parser, chunker, PII scrubber, and lifecycle rules."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="WORKER_",
        extra="ignore",
        frozen=True,
    )

    do_ocr: bool = False
    do_table_structure: bool = True
    generate_page_images: bool = False
    images_scale: float = Field(default=2.0, gt=0.0, le=4.0)
    max_file_size_bytes: int = Field(
        default=50 * 1024 * 1024,
        gt=0,
        le=MAX_ALLOWED_FILE_SIZE_BYTES,
    )
    max_page_count: int = Field(default=500, gt=0, le=MAX_ALLOWED_PAGE_COUNT)
    document_timeout_seconds: float = Field(
        default=120.0,
        gt=0.0,
        le=MAX_ALLOWED_DOCUMENT_TIMEOUT_SECONDS,
    )
    max_total_image_bytes: int = Field(
        default=64 * 1024 * 1024,
        gt=0,
        le=MAX_ALLOWED_TOTAL_IMAGE_BYTES,
    )
    artifacts_path: Path | None = None

    parent_min_tokens: int = Field(default=512, ge=1)
    parent_target_tokens: int = Field(default=768, ge=1)
    parent_max_tokens: int = Field(default=1024, ge=1)
    child_target_tokens: int = Field(default=192, ge=1)
    child_max_tokens: int = Field(default=256, ge=1)
    child_overlap_tokens: int = Field(default=32, ge=0)

    # Phase 2B: PII score threshold, Delete Circuit Breaker, staging, and Hatchet fair queueing
    pii_score_threshold: float = Field(default=0.5, gt=0.0, le=1.0)
    delete_breaker_max_fraction: float = Field(default=0.25, gt=0.0, le=1.0)
    delete_breaker_min_corpus: int = Field(default=10, ge=1)
    tombstone_purge_after_days: int = Field(default=30, ge=1, le=3650)
    staging_dir: Path = Field(default=Path(".data/staging"))
    document_artifact_dir: Path = Field(
        default=Path(".data/documents"),
        validation_alias=AliasChoices("WORKER_DOCUMENT_ARTIFACT_DIR", "DOCUMENT_ARTIFACT_DIR"),
    )
    staging_max_age_seconds: int = Field(default=86400, ge=60)
    hatchet_max_runs_per_tenant: int = Field(default=2, ge=1, le=64)
    hatchet_worker_slots: int = Field(default=4, ge=1, le=128)

    # Phase 3A: Qdrant bounded version cutover & batch indexing
    qdrant_cutover_timeout_seconds: float = Field(default=3.0, gt=0.0, le=3.0)
    qdrant_upsert_batch_size: int = Field(default=64, ge=1, le=512)
    enable_vector_indexing: bool = True
    enable_openfga_cleanup: bool = True

    @model_validator(mode="after")
    def validate_token_hierarchy_bounds(self) -> "WorkerSettings":
        """Enforce Parent-Child token ordering invariants matching ChunkingConfig."""
        if not (1 <= self.parent_min_tokens <= self.parent_target_tokens <= self.parent_max_tokens):
            msg = (
                "Parent token bounds must satisfy "
                "1 <= parent_min_tokens <= parent_target_tokens <= parent_max_tokens."
            )
            raise ValueError(msg)
        if not (1 <= self.child_target_tokens <= self.child_max_tokens <= self.parent_max_tokens):
            msg = (
                "Child token bounds must satisfy "
                "1 <= child_target_tokens <= child_max_tokens <= parent_max_tokens."
            )
            raise ValueError(msg)
        if not (0 <= self.child_overlap_tokens < self.child_max_tokens):
            msg = "child_overlap_tokens must satisfy 0 <= child_overlap_tokens < child_max_tokens."
            raise ValueError(msg)
        return self

    def to_parse_options(self) -> ParseOptions:
        """Project validated settings into immutable ParseOptions."""
        return ParseOptions(
            do_ocr=self.do_ocr,
            do_table_structure=self.do_table_structure,
            generate_page_images=self.generate_page_images,
            images_scale=self.images_scale,
            max_file_size_bytes=self.max_file_size_bytes,
            max_page_count=self.max_page_count,
            document_timeout_seconds=self.document_timeout_seconds,
            max_total_image_bytes=self.max_total_image_bytes,
            artifacts_path=self.artifacts_path,
        )

    def to_chunking_config(self) -> ChunkingConfig:
        """Project validated settings into immutable ChunkingConfig."""
        return ChunkingConfig(
            parent_min_tokens=self.parent_min_tokens,
            parent_target_tokens=self.parent_target_tokens,
            parent_max_tokens=self.parent_max_tokens,
            child_target_tokens=self.child_target_tokens,
            child_max_tokens=self.child_max_tokens,
            child_overlap_tokens=self.child_overlap_tokens,
        )


@lru_cache(maxsize=1)
def get_worker_settings() -> WorkerSettings:
    """Return cached validated WorkerSettings instance."""
    return WorkerSettings()


def purge_staging_document_dir(
    *,
    tenant_id: UUID,
    document_id: UUID,
    root_dir: Path | None = None,
) -> None:
    """Purge all staged ciphertext directories for (tenant_id, document_id) and prune empty root."""
    if not isinstance(tenant_id, UUID) or not isinstance(document_id, UUID):
        return
    if tenant_id == NIL_UUID or document_id == NIL_UUID:
        return
    base_dir = root_dir if root_dir is not None else get_worker_settings().staging_dir
    resolved_root = base_dir.expanduser().resolve()
    if not resolved_root.exists():
        return
    doc_dir = (resolved_root / tenant_id.hex / document_id.hex).resolve()
    if not doc_dir.is_relative_to(resolved_root):
        raise ValueError("Staging document directory escaped staging root.")
    if doc_dir.exists():
        shutil.rmtree(doc_dir, ignore_errors=True)
    tenant_dir = doc_dir.parent
    if tenant_dir.exists() and tenant_dir.is_relative_to(resolved_root):
        try:
            tenant_dir.rmdir()
        except OSError:
            pass


def purge_document_artifact_dir(
    *,
    tenant_id: UUID,
    document_id: UUID,
    root_dir: Path | None = None,
) -> None:
    """Purge all encrypted PDF artifacts for (tenant_id, document_id) and prune empty tenant dir."""
    if not isinstance(tenant_id, UUID) or not isinstance(document_id, UUID):
        return
    if tenant_id == NIL_UUID or document_id == NIL_UUID:
        return
    base_dir = root_dir if root_dir is not None else get_worker_settings().document_artifact_dir
    resolved_root = base_dir.expanduser().resolve()
    if not resolved_root.exists():
        return
    doc_dir = (resolved_root / tenant_id.hex / document_id.hex).resolve()
    if not doc_dir.is_relative_to(resolved_root):
        raise ValueError("Document artifact directory escaped artifact root.")
    if doc_dir.exists():
        shutil.rmtree(doc_dir, ignore_errors=True)
    tenant_dir = doc_dir.parent
    if tenant_dir.exists() and tenant_dir.is_relative_to(resolved_root):
        try:
            tenant_dir.rmdir()
        except OSError:
            pass


def validate_worker_transport_security(
    *,
    environment: str,
    tls_strategy: str | None,
) -> None:
    """Fail closed if plaintext Hatchet gRPC is configured in staging or production."""
    normalized_env = environment.strip().lower()
    normalized_tls = (tls_strategy or "").strip().lower()
    if normalized_env in {"staging", "production"} and normalized_tls == "none":
        msg = (
            f"Refusing to start Hatchet worker with HATCHET_CLIENT_TLS_STRATEGY='none' "
            f"when ENVIRONMENT={environment!r}."
        )
        raise RuntimeError(msg)
