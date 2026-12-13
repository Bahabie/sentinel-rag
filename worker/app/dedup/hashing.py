"""Canonical text normalization, two-tier SHA-256 digests, and deterministic chunk IDs."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Sequence
from typing import Literal
from uuid import UUID, uuid5

from backend.app.security.context import NIL_UUID

ChunkLevel = Literal["parent", "child"]

# Fixed project UUIDv5 namespaces for deterministic intra-tenant primary keys.
SENTINEL_CHUNK_NAMESPACE = UUID("6c85890f-9a5d-4d62-9b19-8385f9924c2a")
SENTINEL_VERSION_NAMESPACE = UUID("b7e23d41-61c9-4e8a-8f34-2d917a5e0b13")

_EXCESS_BLANK_LINES_RE = re.compile(r"\n{3,}")


def _validate_non_nil_uuid(value: object, *, field_name: str) -> UUID:
    """Enforce runtime UUID instance and non-nil invariant at hashing boundaries."""
    if not isinstance(value, UUID):
        msg = f"{field_name} must be a UUID instance, got {type(value).__name__}."
        raise TypeError(msg)
    if value == NIL_UUID:
        msg = f"Nil {field_name} cannot be used to derive deterministic IDs."
        raise ValueError(msg)
    return value


def _validate_int_bound(value: object, *, field_name: str, minimum: int) -> int:
    """Enforce runtime non-boolean integer bound."""
    if isinstance(value, bool) or not isinstance(value, int):
        msg = f"{field_name} must be an int, got {type(value).__name__}."
        raise TypeError(msg)
    if value < minimum:
        msg = f"{field_name} must be >= {minimum}, got {value}."
        raise ValueError(msg)
    return value


def normalize_text(raw: str) -> str:
    """Canonicalize UTF-8 text via BOM removal, NFC normalization, and O(N) line trimming."""
    if not raw:
        return ""
    cleaned = raw.lstrip("\ufeff")
    cleaned = unicodedata.normalize("NFC", cleaned)
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = "\n".join(line.rstrip(" \t") for line in cleaned.split("\n"))
    cleaned = _EXCESS_BLANK_LINES_RE.sub("\n\n", cleaned)
    return cleaned.strip()


def compute_bytes_sha256(payload: bytes) -> str:
    """Compute lowercase 64-char hex SHA-256 digest over raw document bytes."""
    return hashlib.sha256(payload).hexdigest()


def compute_text_sha256(text: str) -> str:
    """Compute lowercase 64-char hex SHA-256 digest over canonical NFC-normalized text."""
    canonical = normalize_text(text)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_chunk_fingerprint(
    *,
    chunk_level: ChunkLevel,
    section_path: Sequence[str],
    content_sha256: str,
    contextual_prefix: str | None = None,
) -> str:
    """Compute deterministic structural + contextual chunk fingerprint (64-char hex SHA-256)."""
    normalized_prefix = normalize_text(contextual_prefix) if contextual_prefix is not None else None
    canonical_payload = json.dumps(
        {
            "chunk_level": chunk_level,
            "content_sha256": content_sha256,
            "contextual_prefix": normalized_prefix,
            "section_path": [normalize_text(part) for part in section_path],
        },
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )
    return hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()


def compute_deterministic_version_id(
    *,
    tenant_id: UUID,
    document_id: UUID,
    version_num: int,
) -> UUID:
    """Derive tenant-isolated document_versions UUIDv5 under a dedicated namespace."""
    checked_tenant = _validate_non_nil_uuid(tenant_id, field_name="tenant_id")
    checked_doc = _validate_non_nil_uuid(document_id, field_name="document_id")
    checked_ver = _validate_int_bound(version_num, field_name="version_num", minimum=1)

    canonical_payload = json.dumps(
        {
            "document_id": str(checked_doc),
            "tenant_id": str(checked_tenant),
            "version": checked_ver,
        },
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )
    return uuid5(SENTINEL_VERSION_NAMESPACE, canonical_payload)


def compute_deterministic_chunk_id(
    *,
    tenant_id: UUID,
    document_id: UUID,
    version_num: int,
    section_path: Sequence[str],
    chunk_level: ChunkLevel,
    chunk_index: int,
) -> UUID:
    """Derive strictly idempotent tenant-isolated chunk UUIDv5 from structural coordinates."""
    checked_tenant = _validate_non_nil_uuid(tenant_id, field_name="tenant_id")
    checked_doc = _validate_non_nil_uuid(document_id, field_name="document_id")
    checked_ver = _validate_int_bound(version_num, field_name="version_num", minimum=1)
    checked_idx = _validate_int_bound(chunk_index, field_name="chunk_index", minimum=0)
    if chunk_level not in ("parent", "child"):
        msg = f"chunk_level must be 'parent' or 'child', got {chunk_level!r}."
        raise ValueError(msg)

    canonical_payload = json.dumps(
        {
            "chunk_index": checked_idx,
            "chunk_level": chunk_level,
            "document_id": str(checked_doc),
            "section_path": [normalize_text(part) for part in section_path],
            "tenant_id": str(checked_tenant),
            "version": checked_ver,
        },
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )
    return uuid5(SENTINEL_CHUNK_NAMESPACE, canonical_payload)
