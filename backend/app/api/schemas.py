"""Strict zero-trust Pydantic request and response schemas for POST /api/v1/query."""

from __future__ import annotations

import math
import unicodedata
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from backend.app.authz.identifiers import AuthzIdentifierError, validate_actor_id, validate_group_id
from backend.app.security.context import NIL_UUID

MAX_QUERY_LENGTH = 4096
MAX_TOP_K = 50
MAX_RERANK_TOP_N = 20


class QueryRequest(BaseModel):
    """Validated grounded retrieval query payload forbidding smuggled tenant/user fields."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    query: str = Field(..., min_length=1, max_length=MAX_QUERY_LENGTH)
    top_k: int = Field(default=20, ge=1, le=MAX_TOP_K)
    rerank_top_n: int = Field(default=5, ge=1, le=MAX_RERANK_TOP_N)
    use_cache: bool = Field(default=True)

    @field_validator("query", mode="before")
    @classmethod
    def normalize_and_validate_query(cls, value: object) -> str:
        if not isinstance(value, str):
            raise ValueError("query must be a string.")
        if "\x00" in value:
            raise ValueError("query must not contain null bytes.")
        normalized = unicodedata.normalize("NFC", value).strip()
        if not normalized:
            raise ValueError("query must be non-empty after trimming whitespace.")
        if len(normalized) > MAX_QUERY_LENGTH:
            msg = f"query length ({len(normalized)}) exceeds maximum ({MAX_QUERY_LENGTH})."
            raise ValueError(msg)
        return normalized

    @model_validator(mode="after")
    def verify_rerank_bound(self) -> QueryRequest:
        if self.rerank_top_n > self.top_k:
            msg = f"rerank_top_n ({self.rerank_top_n}) cannot exceed top_k ({self.top_k})."
            raise ValueError(msg)
        return self


class CitationBBox(BaseModel):
    """Top-left normalized [0.0, 1.0] PDF bounding box coordinate quad [l, t, r, b]."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    page_no: int = Field(..., ge=1)
    bbox: tuple[float, float, float, float]

    @model_validator(mode="after")
    def validate_normalized_bounds(self) -> CitationBBox:
        left, top, right, bottom = self.bbox
        if any(not math.isfinite(coord) for coord in (left, top, right, bottom)):
            raise ValueError("bbox coordinates must be finite numbers.")
        if not (0.0 <= left <= right <= 1.0):
            raise ValueError("Horizontal bbox coordinates must satisfy 0.0 <= l <= r <= 1.0.")
        if not (0.0 <= top <= bottom <= 1.0):
            raise ValueError("Vertical bbox coordinates must satisfy 0.0 <= t <= b <= 1.0.")
        return self


class CitedChildSpan(BaseModel):
    """Per-child visual citation span preserved when multiple children share one parent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    child_chunk_id: UUID
    page_no: int | None
    bboxes: list[CitationBBox]
    child_text: str
    rerank_score: float = Field(..., ge=0.0, le=1.0)


class GroundedCitation(BaseModel):
    """Parent-expanded, PII-scrubbed grounded citation ready for PDF visual highlighting."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    document_id: UUID
    document_title: str
    version_num: int = Field(..., ge=1)
    child_chunk_id: UUID
    parent_chunk_id: UUID
    section_path: list[str]
    page_no: int | None
    bboxes: list[CitationBBox]
    child_text: str
    parent_text: str
    rerank_score: float = Field(..., ge=0.0, le=1.0)
    supporting_spans: list[CitedChildSpan]


class QueryResponse(BaseModel):
    """Sanitized grounded retrieval response with zero cross-tenant or existence-oracle metadata."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    citations: list[GroundedCitation]
    cache_hit: bool
    acl_scope_hash_prefix: str | None
    confidence_refused: bool
    reranker_model: str


class AnswerRequest(QueryRequest):
    """Validated grounded answer synthesis payload with optional tenant/user session_id."""

    session_id: UUID | None = None

    @field_validator("session_id")
    @classmethod
    def reject_nil_session_id(cls, value: UUID | None) -> UUID | None:
        if value is not None and value == NIL_UUID:
            raise ValueError("Nil session_id is forbidden.")
        return value


class CitationMapEntry(BaseModel):
    """1-based inline [k] citation mapping linking synthesized answer spans to PDF BBoxes."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    citation_index: int = Field(..., ge=1)
    document_id: UUID
    document_title: str
    version_num: int = Field(..., ge=1)
    child_chunk_id: UUID
    parent_chunk_id: UUID
    page_no: int | None
    bboxes: list[CitationBBox]
    rerank_score: float = Field(..., ge=0.0, le=1.0)


class AnswerResponse(BaseModel):
    """Spotlighting-guarded grounded answer response with inline [k] citation mapping."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    answer: str
    citations: list[GroundedCitation]
    citation_map: dict[str, CitationMapEntry]
    cache_hit: bool
    acl_scope_hash_prefix: str | None
    confidence_refused: bool
    spotlighting_applied: bool
    synthesizer_model: str
    session_id: UUID | None = None


class DocumentUploadResponse(BaseModel):
    """Sanitized 202 Accepted response for async document ingestion upload."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    tenant_id: UUID
    title: str
    mime_type: str
    status: str
    ingestion_stage: str
    hatchet_run_id: str | None = None
    created_at: datetime


class DocumentDetailResponse(BaseModel):
    """Detailed authorized document status, version metadata, and caller permissions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    tenant_id: UUID
    title: str
    source_uri: str
    mime_type: str
    status: str
    ingestion_stage: str | None = None
    failure_code: str | None = None
    active_version_num: int | None = None
    page_count: int | None = None
    pii_redaction_count: int | None = None
    created_by: str
    created_at: datetime
    updated_at: datetime
    can_share: bool
    can_delete: bool


class DocumentDeleteResponse(BaseModel):
    """Outcome of tombstoning a document and purging vault, artifacts, vectors, and ACLs."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    document_id: UUID
    tenant_id: UUID
    tombstone_id: UUID
    status: Literal["deleted"] = "deleted"
    deleted_version: int | None = None
    already_tombstoned: bool
    vault_entries_erased: int = Field(ge=0)
    external_cleanup_complete: bool
    purge_after: datetime


class DocumentShareEntry(BaseModel):
    """Direct same-tenant user or group relation entry on a document."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    principal_type: Literal["user", "group"]
    principal_id: str
    relation: Literal["owner", "editor", "viewer"]


class DocumentShareListResponse(BaseModel):
    """Active direct shares on an authorized document."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    document_id: UUID
    tenant_id: UUID
    shares: list[DocumentShareEntry]


class DocumentShareGrantRequest(BaseModel):
    """Validated intra-tenant share grant request forbidding Zanzibar wildcards."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    principal_type: Literal["user", "group"]
    principal_id: str = Field(..., min_length=1, max_length=128)
    relation: Literal["viewer", "editor", "owner"] = "viewer"

    @model_validator(mode="after")
    def validate_principal_identifier(self) -> DocumentShareGrantRequest:
        try:
            if self.principal_type == "user":
                validate_actor_id(self.principal_id, field_name="principal_id")
            else:
                validate_group_id(self.principal_id, field_name="principal_id")
        except AuthzIdentifierError as exc:
            raise ValueError(str(exc)) from exc
        return self


class DocumentShareMutationResponse(BaseModel):
    """Outcome of granting or revoking an OpenFGA document share tuple."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    document_id: UUID
    tenant_id: UUID
    principal_type: Literal["user", "group"]
    principal_id: str
    relation: Literal["viewer", "editor", "owner"]
    action: Literal["granted", "revoked"]
