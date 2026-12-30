"""Strict zero-trust Pydantic request and response schemas for POST /api/v1/query."""

from __future__ import annotations

import math
import unicodedata
from datetime import datetime
from typing import Any, Literal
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
    turn_id: UUID | None = None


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


class OidcPublicConfig(BaseModel):
    """Non-secret OIDC public client parameters for browser Authorization Code + PKCE login."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    issuer: str
    authorization_endpoint: str | None = None
    token_endpoint: str | None = None
    end_session_endpoint: str | None = None
    client_id: str | None = None
    scopes: str


class AuthConfigResponse(BaseModel):
    """Public authentication mode discovery payload for the web frontend."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    auth_mode: Literal["static", "oidc"]
    demo_mode_enabled: bool
    oidc: OidcPublicConfig | None = None


class DocumentShareMutationResponse(BaseModel):
    """Outcome of granting or revoking an OpenFGA document share tuple."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    document_id: UUID
    tenant_id: UUID
    principal_type: Literal["user", "group"]
    principal_id: str
    relation: Literal["viewer", "editor", "owner"]
    action: Literal["granted", "revoked"]


ALLOWED_ASSIGNABLE_ROLES: frozenset[str] = frozenset(
    {
        "reader",
        "analyst",
        "editor",
        "reviewer",
        "pii_officer",
        "compliance_officer",
        "dpo",
        "admin",
    }
)


def _validate_assignable_roles(raw_roles: list[str]) -> list[str]:
    if not raw_roles:
        raise ValueError("roles must contain at least one role.")
    deduped: list[str] = []
    seen: set[str] = set()
    for role in raw_roles:
        cleaned = role.strip()
        if cleaned not in ALLOWED_ASSIGNABLE_ROLES:
            msg = f"Unsupported role {role!r}; allowed: {sorted(ALLOWED_ASSIGNABLE_ROLES)}."
            raise ValueError(msg)
        if cleaned not in seen:
            seen.add(cleaned)
            deduped.append(cleaned)
    return deduped


class TenantSummaryResponse(BaseModel):
    """Current tenant directory metadata and scoped counts."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    slug: str
    name: str
    is_active: bool
    created_at: datetime
    updated_at: datetime
    member_count: int = Field(ge=0)
    active_member_count: int = Field(ge=0)
    group_count: int = Field(ge=0)
    document_count: int = Field(ge=0)
    caller_is_admin: bool


class TenantMemberRead(BaseModel):
    """Read projection for a tenant directory member."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    tenant_id: UUID
    user_id: str
    display_name: str
    email: str | None = None
    roles: list[str]
    status: Literal["invited", "active", "suspended"]
    invited_by: str | None = None
    created_at: datetime
    updated_at: datetime


class TenantMemberCreateRequest(BaseModel):
    """Admin request to add or invite a tenant member."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    user_id: str = Field(..., min_length=1, max_length=128)
    display_name: str = Field(..., min_length=1, max_length=255)
    email: str | None = Field(default=None, max_length=255)
    roles: list[str]
    status: Literal["invited", "active"] = "active"

    @field_validator("user_id")
    @classmethod
    def check_user_id(cls, value: str) -> str:
        try:
            return validate_actor_id(value.strip(), field_name="user_id")
        except AuthzIdentifierError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("display_name")
    @classmethod
    def check_display_name(cls, value: str) -> str:
        cleaned = unicodedata.normalize("NFC", value).strip()
        if not cleaned or "\x00" in cleaned:
            raise ValueError("display_name must be non-empty without null bytes.")
        return cleaned

    @field_validator("email")
    @classmethod
    def check_email(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if "\x00" in cleaned or any(ch.isspace() for ch in cleaned):
            raise ValueError("email must not contain whitespace or null bytes.")
        return cleaned

    @field_validator("roles")
    @classmethod
    def check_roles(cls, value: list[str]) -> list[str]:
        return _validate_assignable_roles(value)


class TenantMemberUpdateRequest(BaseModel):
    """Admin request to update a tenant member's display name, roles, or status."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    display_name: str | None = Field(default=None, min_length=1, max_length=255)
    roles: list[str] | None = None
    status: Literal["invited", "active", "suspended"] | None = None

    @field_validator("display_name")
    @classmethod
    def check_optional_display_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = unicodedata.normalize("NFC", value).strip()
        if not cleaned or "\x00" in cleaned:
            raise ValueError("display_name must be non-empty without null bytes.")
        return cleaned

    @field_validator("roles")
    @classmethod
    def check_optional_roles(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        return _validate_assignable_roles(value)

    @model_validator(mode="after")
    def require_at_least_one_field(self) -> TenantMemberUpdateRequest:
        if self.display_name is None and self.roles is None and self.status is None:
            raise ValueError("At least one field (display_name, roles, status) must be provided.")
        return self


class TenantMemberDeleteResponse(BaseModel):
    """Outcome of removing a member from the tenant directory and OpenFGA."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    deleted: Literal[True] = True
    member_id: UUID
    user_id: str


class TenantGroupRead(BaseModel):
    """Read projection for a tenant group and its direct members."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    tenant_id: UUID
    group_id: str
    name: str
    created_by: str
    created_at: datetime
    updated_at: datetime
    member_ids: list[UUID]
    member_user_ids: list[str]


class TenantGroupCreateRequest(BaseModel):
    """Admin request to create an intra-tenant group synchronized with OpenFGA."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    group_id: str = Field(..., min_length=1, max_length=128)
    name: str = Field(..., min_length=1, max_length=255)

    @field_validator("group_id")
    @classmethod
    def check_group_id(cls, value: str) -> str:
        try:
            return validate_group_id(value.strip(), field_name="group_id")
        except AuthzIdentifierError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("name")
    @classmethod
    def check_group_name(cls, value: str) -> str:
        cleaned = unicodedata.normalize("NFC", value).strip()
        if not cleaned or "\x00" in cleaned:
            raise ValueError("Group name must be non-empty without null bytes.")
        return cleaned


class TenantGroupDeleteResponse(BaseModel):
    """Outcome of deleting a tenant group and purging its OpenFGA tuples."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    deleted: Literal[True] = True
    group_row_id: UUID
    group_id: str
    external_cleanup_complete: bool


class TenantGroupMemberMutationResponse(BaseModel):
    """Outcome of adding or removing a member from a tenant group."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    group_id: UUID
    group_slug: str
    member_id: UUID
    user_id: str
    action: Literal["added", "removed"]


class TurnFeedbackRequest(BaseModel):
    """Validated thumbs up/down feedback payload with optional PII-scrubbed comment."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rating: Literal[-1, 1]
    comment: str | None = Field(default=None, max_length=1000)

    @field_validator("comment")
    @classmethod
    def check_comment(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if "\x00" in value:
            raise ValueError("comment must not contain null bytes.")
        cleaned = unicodedata.normalize("NFC", value).strip()
        return cleaned if cleaned else None


class TurnFeedbackResponse(BaseModel):
    """Persisted turn feedback read/mutation response."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    turn_id: UUID
    rating: Literal[-1, 1]
    comment: str | None = None
    updated_at: datetime


class TurnFeedbackDeleteResponse(BaseModel):
    """Outcome of clearing feedback on a conversation turn."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    deleted: Literal[True] = True
    turn_id: UUID


class ConversationSummaryRead(BaseModel):
    """Caller-owned conversation list projection."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    title: str
    turn_count: int = Field(ge=0)
    created_at: datetime
    updated_at: datetime


class ConversationTurnRead(BaseModel):
    """Persisted turn after live OpenFGA BatchCheck + FORCE RLS filtering."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    turn_index: int = Field(ge=1)
    redacted_query: str
    condensed_query: str | None = None
    scrubbed_answer: str
    citations: list[GroundedCitation]
    citation_map: dict[str, CitationMapEntry]
    cache_hit: bool
    acl_scope_hash_prefix: str | None = None
    confidence_refused: bool
    spotlighting_applied: bool
    synthesizer_model: str
    access_revoked: bool
    feedback: TurnFeedbackResponse | None = None
    created_at: datetime


class ConversationDetailResponse(BaseModel):
    """Full caller-owned conversation detail with live ACL-verified turns."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    title: str
    created_at: datetime
    updated_at: datetime
    turns: list[ConversationTurnRead]


class ConversationDeleteResponse(BaseModel):
    """Outcome of deleting a caller-owned conversation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    deleted: Literal[True] = True
    conversation_id: UUID


class AuditLogRead(BaseModel):
    """Read-only projection of an immutable tenant-scoped AuditLog entry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    tenant_id: UUID
    actor_id: str
    action: str
    document_id: UUID | None = None
    ip_address: str | None = None
    details_json: dict[str, Any]
    created_at: datetime


class AuditLogListResponse(BaseModel):
    """Paginated response envelope for admin audit log queries."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    items: list[AuditLogRead]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)
    has_more: bool
