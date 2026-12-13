"""Unit tests for canonical NFC normalization, two-tier SHA-256, and deterministic IDs."""

from __future__ import annotations

import subprocess
import sys
import time
from typing import Any
from uuid import uuid4

import pytest

from backend.app.security.context import NIL_UUID
from worker.app.dedup.hashing import (
    SENTINEL_CHUNK_NAMESPACE,
    SENTINEL_VERSION_NAMESPACE,
    compute_bytes_sha256,
    compute_chunk_fingerprint,
    compute_deterministic_chunk_id,
    compute_deterministic_version_id,
    compute_text_sha256,
    normalize_text,
)


def test_normalize_text_canonicalizes_bom_nfc_and_newlines() -> None:
    """BOM, combining characters, CRLF/CR, and excess blank lines normalize identically."""
    decomposed_with_bom = "\ufeffCafe\u0301   \r\n\r\n\r\nSecurity   \rSpec\t \n"
    precomposed_clean = "Caf\u00e9\n\nSecurity\nSpec"

    assert normalize_text(decomposed_with_bom) == precomposed_clean
    assert compute_text_sha256(decomposed_with_bom) == compute_text_sha256(precomposed_clean)
    assert len(compute_text_sha256(precomposed_clean)) == 64
    assert len(compute_bytes_sha256(b"raw-bytes")) == 64


def test_chunk_fingerprint_tracks_structure_and_contextual_prefix() -> None:
    """Chunk fingerprint changes when section_path, level, or contextual_prefix changes."""
    content_sha = compute_text_sha256("Tenant context is bound per transaction.")
    base_fp = compute_chunk_fingerprint(
        chunk_level="child",
        section_path=("1. Security", "1.1 RLS"),
        content_sha256=content_sha,
        contextual_prefix=None,
    )
    same_fp = compute_chunk_fingerprint(
        chunk_level="child",
        section_path=("1. Security", "1.1 RLS"),
        content_sha256=content_sha,
        contextual_prefix=None,
    )
    enriched_fp = compute_chunk_fingerprint(
        chunk_level="child",
        section_path=("1. Security", "1.1 RLS"),
        content_sha256=content_sha,
        contextual_prefix="From Sentinel Security Spec, section 1.1 RLS:",
    )
    relocated_fp = compute_chunk_fingerprint(
        chunk_level="child",
        section_path=("2. Appendix", "1.1 RLS"),
        content_sha256=content_sha,
        contextual_prefix=None,
    )
    parent_fp = compute_chunk_fingerprint(
        chunk_level="parent",
        section_path=("1. Security", "1.1 RLS"),
        content_sha256=content_sha,
        contextual_prefix=None,
    )

    assert base_fp == same_fp
    assert len({base_fp, enriched_fp, relocated_fp, parent_fp}) == 4


def test_deterministic_chunk_id_is_idempotent_and_tenant_isolated() -> None:
    """Retries yield identical UUIDv5 IDs while distinct tenants or coordinates diverge."""
    tenant_a = uuid4()
    tenant_b = uuid4()
    doc_id = uuid4()

    first = compute_deterministic_chunk_id(
        tenant_id=tenant_a,
        document_id=doc_id,
        version_num=1,
        section_path=("1. Overview", "1.1 Scope"),
        chunk_level="child",
        chunk_index=0,
    )
    retry = compute_deterministic_chunk_id(
        tenant_id=tenant_a,
        document_id=doc_id,
        version_num=1,
        section_path=("1. Overview  ", "\ufeff1.1 Scope"),
        chunk_level="child",
        chunk_index=0,
    )
    other_tenant = compute_deterministic_chunk_id(
        tenant_id=tenant_b,
        document_id=doc_id,
        version_num=1,
        section_path=("1. Overview", "1.1 Scope"),
        chunk_level="child",
        chunk_index=0,
    )
    delimiter_safe = compute_deterministic_chunk_id(
        tenant_id=tenant_a,
        document_id=doc_id,
        version_num=1,
        section_path=("1. Overview / 1.1 Scope",),
        chunk_level="child",
        chunk_index=0,
    )

    assert first == retry
    assert first != other_tenant
    assert first != delimiter_safe

    with pytest.raises(ValueError, match="Nil tenant_id"):
        compute_deterministic_chunk_id(
            tenant_id=NIL_UUID,
            document_id=doc_id,
            version_num=1,
            section_path=(),
            chunk_level="parent",
            chunk_index=0,
        )


def test_normalize_text_scales_linearly_on_64kb_non_trailing_spaces() -> None:
    """Regression against O(N^2) polynomial ReDoS on long horizontal whitespace runs."""
    adversarial_line = " " * 65_536 + "X"
    start = time.perf_counter()
    normalized = normalize_text(adversarial_line)
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    assert normalized == "X"
    assert elapsed_ms < 100.0


def test_standalone_hashing_import_has_zero_circular_dependency() -> None:
    """Fresh Python interpreter can import worker.app.dedup.hashing standalone cleanly."""
    proc = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-c",
            "import worker.app.dedup.hashing as h; assert h.normalize_text('  ok  ') == 'ok'",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_uuid_type_guards_and_separated_version_namespace() -> None:
    """String UUIDs, booleans, and nil UUIDs fail closed across chunk and version ID helpers."""
    tenant_a = uuid4()
    doc_id = uuid4()

    assert SENTINEL_VERSION_NAMESPACE != SENTINEL_CHUNK_NAMESPACE

    ver_id = compute_deterministic_version_id(
        tenant_id=tenant_a,
        document_id=doc_id,
        version_num=1,
    )
    chunk_id = compute_deterministic_chunk_id(
        tenant_id=tenant_a,
        document_id=doc_id,
        version_num=1,
        section_path=(),
        chunk_level="parent",
        chunk_index=0,
    )
    assert ver_id != chunk_id

    bad_str_uuid: Any = "00000000-0000-0000-0000-000000000000"
    with pytest.raises(TypeError, match="UUID instance"):
        compute_deterministic_chunk_id(
            tenant_id=bad_str_uuid,
            document_id=doc_id,
            version_num=1,
            section_path=(),
            chunk_level="parent",
            chunk_index=0,
        )

    with pytest.raises(TypeError, match="UUID instance"):
        compute_deterministic_version_id(
            tenant_id=bad_str_uuid,
            document_id=doc_id,
            version_num=1,
        )

    with pytest.raises(ValueError, match="Nil tenant_id"):
        compute_deterministic_version_id(
            tenant_id=NIL_UUID,
            document_id=doc_id,
            version_num=1,
        )

    with pytest.raises(ValueError, match="version_num"):
        compute_deterministic_version_id(
            tenant_id=tenant_a,
            document_id=doc_id,
            version_num=0,
        )
