"""Zero-PII shared Hatchet workflow I/O contracts carrying only IDs, digests, and staging refs."""

from __future__ import annotations

import base64
import json
import re
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from backend.app.security.context import NIL_UUID

INGESTION_WORKFLOW_NAME = "sentinel-document-ingestion"

ArtifactKind = Literal["request", "parsed", "scrubbed"]

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _check_non_nil_uuid(value: UUID, *, label: str) -> UUID:
    if value == NIL_UUID:
        msg = f"Nil {label} is forbidden in workflow payloads."
        raise ValueError(msg)
    return value


def _check_sha256_hex(value: str, *, label: str) -> str:
    if _HEX64_RE.fullmatch(value) is None:
        msg = f"{label} must be a 64-character lowercase hex SHA-256 digest."
        raise ValueError(msg)
    return value


class StagedArtifactRef(BaseModel):
    """Reference to an AES-256-GCM encrypted staging file bound to (tenant, document, run)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: UUID
    document_id: UUID
    run_id: UUID
    raw_bytes_sha256: str
    kind: ArtifactKind

    @field_validator("tenant_id")
    @classmethod
    def validate_tenant_id(cls, value: UUID) -> UUID:
        return _check_non_nil_uuid(value, label="tenant_id")

    @field_validator("document_id")
    @classmethod
    def validate_document_id(cls, value: UUID) -> UUID:
        return _check_non_nil_uuid(value, label="document_id")

    @field_validator("run_id")
    @classmethod
    def validate_run_id(cls, value: UUID) -> UUID:
        return _check_non_nil_uuid(value, label="run_id")

    @field_validator("raw_bytes_sha256")
    @classmethod
    def validate_raw_sha(cls, value: str) -> str:
        return _check_sha256_hex(value, label="raw_bytes_sha256")


class IngestionWorkflowInput(BaseModel):
    """Root Hatchet workflow input grouped by input.tenant_id for GROUP_ROUND_ROBIN fairness."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: UUID
    document_id: UUID
    run_id: UUID
    raw_bytes_sha256: str
    request_ref: StagedArtifactRef
    connector_id: str | None = Field(default=None, max_length=128)

    @model_validator(mode="before")
    @classmethod
    def populate_run_id_from_ref(cls, data: Any) -> Any:
        """Default run_id from request_ref when constructing from an existing ref."""
        if isinstance(data, dict) and "run_id" not in data:
            req_ref = data.get("request_ref")
            if isinstance(req_ref, StagedArtifactRef):
                return {**data, "run_id": req_ref.run_id}
            if isinstance(req_ref, dict) and "run_id" in req_ref:
                return {**data, "run_id": req_ref["run_id"]}
        return data

    @field_validator("tenant_id")
    @classmethod
    def validate_tenant_id(cls, value: UUID) -> UUID:
        return _check_non_nil_uuid(value, label="tenant_id")

    @field_validator("document_id")
    @classmethod
    def validate_document_id(cls, value: UUID) -> UUID:
        return _check_non_nil_uuid(value, label="document_id")

    @field_validator("run_id")
    @classmethod
    def validate_run_id(cls, value: UUID) -> UUID:
        return _check_non_nil_uuid(value, label="run_id")

    @field_validator("raw_bytes_sha256")
    @classmethod
    def validate_raw_sha(cls, value: str) -> str:
        return _check_sha256_hex(value, label="raw_bytes_sha256")

    @model_validator(mode="after")
    def validate_ref_alignment(self) -> IngestionWorkflowInput:
        """Ensure staged request reference matches root workflow tenant/document/run/hash."""
        if (
            self.request_ref.tenant_id != self.tenant_id
            or self.request_ref.document_id != self.document_id
            or self.request_ref.run_id != self.run_id
            or self.request_ref.raw_bytes_sha256 != self.raw_bytes_sha256
            or self.request_ref.kind != "request"
        ):
            raise ValueError(
                "request_ref coordinates must exactly match IngestionWorkflowInput fields."
            )
        return self


class ShortCircuitPayload(BaseModel):
    """Metadata-only summary returned when raw_bytes_sha256 + pii_policy_version short-circuit."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version_id: UUID
    version_num: int = Field(ge=1)
    document_sha256: str
    unchanged_chunks: int = Field(ge=0)
    pii_redaction_count: int = Field(ge=0)
    pii_redactions_by_type: dict[str, int] = Field(default_factory=dict)

    @field_validator("version_id")
    @classmethod
    def validate_version_id(cls, value: UUID) -> UUID:
        return _check_non_nil_uuid(value, label="version_id")

    @field_validator("document_sha256")
    @classmethod
    def validate_doc_sha(cls, value: str) -> str:
        return _check_sha256_hex(value, label="document_sha256")


class StepOutcome(BaseModel):
    """Checkpoint output passed between parse_document and scrub_pii_and_chunk."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    skipped: bool = False
    artifact_ref: StagedArtifactRef | None = None
    short_circuit: ShortCircuitPayload | None = None

    @model_validator(mode="after")
    def validate_branch_exclusivity(self) -> StepOutcome:
        if self.skipped:
            if self.short_circuit is None or self.artifact_ref is not None:
                raise ValueError("Skipped StepOutcome requires short_circuit and no artifact_ref.")
        elif self.artifact_ref is None or self.short_circuit is not None:
            raise ValueError("Active StepOutcome requires artifact_ref and no short_circuit.")
        return self


class PublishOutcome(BaseModel):
    """Final DAG output returned by persist_and_swap_version (zero text or PII)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: UUID
    document_id: UUID
    version_id: UUID
    version_num: int = Field(ge=1)
    document_sha256: str
    document_unchanged: bool
    chunks_to_embed: int = Field(ge=0)
    unchanged_chunks: int = Field(ge=0)
    pii_redaction_count: int = Field(ge=0)
    pii_redactions_by_type: dict[str, int] = Field(default_factory=dict)


def encode_upload_request_envelope(
    *,
    tenant_id: UUID,
    document_id: UUID,
    title: str,
    source_uri: str,
    filename: str,
    content: bytes,
    created_by: str,
    mime_type: str | None,
    connector_id: str | None = None,
    do_ocr: bool | None = None,
) -> bytes:
    """Serialize upload request matching worker/app/workflows/serialization.py wire layout."""
    metadata: dict[str, Any] = {
        "connector_id": connector_id,
        "created_by": created_by,
        "document_id": str(document_id),
        "filename": filename,
        "mime_type": mime_type,
        "source_uri": source_uri,
        "tenant_id": str(tenant_id),
        "title": title,
    }
    if do_ocr is not None:
        metadata["do_ocr"] = bool(do_ocr)
    payload = {
        "content_b64": base64.b64encode(content).decode("ascii"),
        "metadata": metadata,
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
