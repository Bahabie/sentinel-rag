"""Offline unit tests for local Microsoft Presidio PII scrubbing and deterministic tokens."""

from __future__ import annotations

import base64
import os
import socket
import unicodedata
from typing import Any
from uuid import uuid4

import pytest
import spacy.util
from presidio_analyzer import RecognizerResult
from pydantic import SecretStr

import worker.app.pii.scrubber as scrubber_mod
from worker.app.parsers.types import NormalizedBBox, ParsedDocument, ParsedElement, ParsedPageImage
from worker.app.pii.config import PiiVaultSettings
from worker.app.pii.crypto import MAX_PII_PLAINTEXT_BYTES, PLACEHOLDER_TOKEN_RE
from worker.app.pii.scrubber import (
    PiiScrubbingError,
    PresidioPiiScrubber,
    build_offline_analyzer,
    resolve_non_overlapping_spans,
)


def _test_pii_settings() -> PiiVaultSettings:
    key_b64 = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    return PiiVaultSettings(
        environment="test",
        pii_vault_encryption_key=SecretStr(key_b64),
        pii_vault_key_version=1,
    )


def test_presidio_scrubber_replaces_all_pii_classes_offline_without_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Emails, phones, IBANs, SSNs, TCKNs, and names are replaced offline with zero network IO."""
    settings = _test_pii_settings()
    scrubber = PresidioPiiScrubber(settings, score_threshold=0.5)

    def _forbid_connect(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Outbound socket connection attempted during offline PII scrubbing!")

    monkeypatch.setattr(socket, "create_connection", _forbid_connect)

    tenant_a = uuid4()
    tenant_b = uuid4()
    doc_id = uuid4()

    raw_pii_values = (
        "Jane Doe",
        "John Smith",
        "jane.doe@falcon.example",
        "+1 212-555-0187",
        "+90 532 123 45 67",
        "TR330006100519786457841326",
        "DE89370400440532013000",
        "453-29-8174",
        "10000000146",
    )
    invalid_tckn = "10000000147"  # fails TCKN parity digit check -> must NOT be scrubbed

    parsed = ParsedDocument(
        source_name="hr-onboarding.md",
        mime_type="text/markdown",
        parser_name="docling",
        parser_version="2.x",
        page_count=1,
        elements=(
            ParsedElement(
                kind="heading",
                text="1. Employee Dossier: Jane Doe",
                section_path=("1. Employee Dossier: Jane Doe",),
                heading_level=1,
                reading_order=0,
                page_no=1,
                bboxes=(NormalizedBBox(page_no=1, l=0.1, t=0.05, r=0.8, b=0.1),),
            ),
            ParsedElement(
                kind="paragraph",
                text=(
                    "Primary contact Jane Doe is reachable at jane.doe@falcon.example, "
                    "US mobile +1 212-555-0187, or TR mobile +90 532 123 45 67. "
                    f"National ID (TCKN): 10000000146. Reference ticket {invalid_tckn}."
                ),
                section_path=("1. Employee Dossier: Jane Doe",),
                heading_level=None,
                reading_order=1,
                page_no=1,
                bboxes=(NormalizedBBox(page_no=1, l=0.1, t=0.12, r=0.9, b=0.3),),
            ),
            ParsedElement(
                kind="table",
                text=(
                    "| Beneficiary | SSN | IBAN |\n"
                    "| --- | --- | --- |\n"
                    "| Jane Doe | 453-29-8174 | TR330006100519786457841326 |\n"
                    "| John Smith | 453-29-8174 | DE89370400440532013000 |"
                ),
                section_path=("1. Employee Dossier: Jane Doe",),
                heading_level=None,
                reading_order=2,
                page_no=1,
                bboxes=(NormalizedBBox(page_no=1, l=0.1, t=0.35, r=0.9, b=0.55),),
            ),
        ),
        page_images=(
            ParsedPageImage(page_no=1, width_px=100, height_px=100, png_bytes=b"raw-pixels"),
        ),
    )

    outcome_a = scrubber.scrub_document(
        tenant_id=tenant_a,
        document_id=doc_id,
        title="Employment Agreement - Jane Doe (jane.doe@falcon.example)",
        parsed=parsed,
    )

    # Zero raw PII survives in title, element texts, or section_path breadcrumbs
    combined_scrubbed = "\n".join(
        [
            outcome_a.title,
            *(el.text for el in outcome_a.document.elements),
            *(part for el in outcome_a.document.elements for part in el.section_path),
        ]
    )
    for raw_val in raw_pii_values:
        assert raw_val not in combined_scrubbed, f"Raw PII {raw_val!r} leaked into scrubbed output"

    # Non-PII 11-digit ticket with invalid TCKN checksum remains untouched
    assert invalid_tckn in combined_scrubbed

    # Rasterized page images are dropped so raw pixels cannot carry unscrubbed PII downstream
    assert outcome_a.document.page_images == ()

    # Every entity class was detected and recorded
    expected_types = {
        "EMAIL_ADDRESS",
        "IBAN_CODE",
        "PERSON",
        "PHONE_NUMBER",
        "TR_TCKN",
        "US_SSN",
    }
    assert expected_types.issubset(set(outcome_a.redaction_counts.keys()))
    assert len(outcome_a.vault_entries) >= len(raw_pii_values)

    # Intra-tenant determinism: "Jane Doe" appeared in title, heading, paragraph, and table,
    # and all 4 locations share the exact same PERSON placeholder token.
    person_tokens = [
        e.placeholder_token for e in outcome_a.vault_entries if e.entity_type == "PERSON"
    ]
    assert len(person_tokens) >= 2
    assert all(PLACEHOLDER_TOKEN_RE.fullmatch(tok) for tok in person_tokens)
    matching_jane_tokens = [
        tok
        for tok in person_tokens
        if tok in outcome_a.title
        and tok in outcome_a.document.elements[0].text
        and tok in outcome_a.document.elements[1].text
        and tok in outcome_a.document.elements[2].text
    ]
    assert len(matching_jane_tokens) == 1

    # Cross-tenant isolation: Tenant B scrubbing the exact same document derives disjoint tokens
    outcome_b = scrubber.scrub_document(
        tenant_id=tenant_b,
        document_id=doc_id,
        title="Employment Agreement - Jane Doe (jane.doe@falcon.example)",
        parsed=parsed,
    )
    tokens_a = {e.placeholder_token for e in outcome_a.vault_entries}
    tokens_b = {e.placeholder_token for e in outcome_b.vault_entries}
    assert tokens_a.isdisjoint(tokens_b)

    # Idempotent re-scrubbing: running scrub_document on already-scrubbed output makes 0 changes
    rescrubbed = scrubber.scrub_document(
        tenant_id=tenant_a,
        document_id=doc_id,
        title=outcome_a.title,
        parsed=outcome_a.document,
    )
    assert rescrubbed.title == outcome_a.title
    assert rescrubbed.document == outcome_a.document
    assert rescrubbed.total_redactions == 0
    assert rescrubbed.vault_entries == ()


def test_offline_analyzer_fails_closed_when_spacy_model_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """build_offline_analyzer must refuse runtime downloads if en_core_web_sm is absent."""
    monkeypatch.setattr(spacy.util, "is_package", lambda _name: False)
    monkeypatch.setattr(scrubber_mod, "_CACHED_ANALYZER", None)
    with pytest.raises(PiiScrubbingError, match="refusing runtime download"):
        build_offline_analyzer()


def test_scrubber_redacts_multiword_camelcase_all_caps_nfd_filenames_and_oversized() -> None:
    """Multi-word CamelCase names, PhD suffixes, ALL-CAPS/NFD titles, and filenames scrub."""
    settings = _test_pii_settings()
    scrubber = PresidioPiiScrubber(settings, score_threshold=0.5)
    tenant_id = uuid4()
    doc_id = uuid4()

    nfd_title = unicodedata.normalize(
        "NFD",
        "EXECUTIVE PAYROLL: MARIA DELRIO & JOSÉ GARCÍA",
    )
    parsed = ParsedDocument(
        source_name="Payroll_Maria_DelRio_453-29-8174.pdf",
        mime_type="application/pdf",
        parser_name="docling",
        parser_version="2.x",
        page_count=1,
        elements=(
            ParsedElement(
                kind="heading",
                text="SECTION 1: JANE DOE, PHD AND MARIA DELRIO",
                section_path=("SECTION 1: JANE DOE, PHD AND MARIA DELRIO",),
                heading_level=1,
                reading_order=0,
                page_no=1,
                bboxes=(),
            ),
            ParsedElement(
                kind="paragraph",
                text=(
                    "Lead engineer Maria DelRio and reviewer Jane Doe, PhD collaborated with "
                    "José García on PgBouncer transaction pooling. SSN: 453-29-8174."
                ),
                section_path=("SECTION 1: JANE DOE, PHD AND MARIA DELRIO",),
                heading_level=None,
                reading_order=1,
                page_no=1,
                bboxes=(),
            ),
        ),
        page_images=(),
    )

    outcome = scrubber.scrub_document(
        tenant_id=tenant_id,
        document_id=doc_id,
        title=nfd_title,
        parsed=parsed,
    )

    combined = "\n".join(
        [
            outcome.title,
            outcome.document.source_name,
            *(el.text for el in outcome.document.elements),
            *(part for el in outcome.document.elements for part in el.section_path),
        ]
    )
    for forbidden in (
        "Maria DelRio",
        "MARIA DELRIO",
        "Maria_DelRio",
        "Jane Doe",
        "JANE DOE",
        "José García",
        "JOSÉ GARCÍA",
        "453-29-8174",
    ):
        assert forbidden not in combined, f"Unredacted PII {forbidden!r} survived scrubbing"

    # Single-token CamelCase tech identifier 'PgBouncer' must remain preserved
    assert "PgBouncer" in outcome.document.elements[1].text

    # Oversized PII spans (> MAX_PII_PLAINTEXT_BYTES) must fail closed rather than failing open
    oversized_text = "A" * (MAX_PII_PLAINTEXT_BYTES + 32)
    oversized_detection = [
        RecognizerResult(
            entity_type="PERSON",
            start=0,
            end=len(oversized_text),
            score=0.95,
        )
    ]
    with pytest.raises(PiiScrubbingError, match="MAX_PII_PLAINTEXT_BYTES"):
        resolve_non_overlapping_spans(
            oversized_text,
            oversized_detection,
            score_threshold=0.5,
        )
