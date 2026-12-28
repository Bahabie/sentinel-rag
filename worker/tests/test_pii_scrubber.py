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
from worker.app.pii.pdf_redaction import resolve_pdf_redaction_bboxes
from worker.app.pii.policy import (
    DEFAULT_ENTITY_THRESHOLDS,
    SUPPORTED_PII_ENTITIES,
    build_default_pii_policy,
    calibrate_spacy_person_score,
)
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


def test_calibrated_policy_suppresses_tech_false_positives_and_keeps_pii_recall() -> None:
    """Tech terms/frameworks stay unredacted while deterministic PII and IP_ADDRESS scrub."""
    settings = _test_pii_settings()
    assert settings.pii_policy_version == "2026-12-presidio-v2"
    assert DEFAULT_ENTITY_THRESHOLDS["PERSON"] == 0.78
    assert DEFAULT_ENTITY_THRESHOLDS["IP_ADDRESS"] == 0.60
    assert "IP_ADDRESS" in SUPPORTED_PII_ENTITIES
    for disabled in ("DATE_TIME", "LOCATION", "NRP", "ORGANIZATION"):
        assert disabled not in SUPPORTED_PII_ENTITIES

    policy = build_default_pii_policy(extra_person_allow_list=("CustomFrameworkX",))
    scrubber = PresidioPiiScrubber(settings, policy=policy)

    lines = (
        "Frontend: Next.js 15, React 19, Tailwind CSS, Framer Motion, Vercel, Render, "
        "Cloudflare Workers, Supabase, Prisma, Drizzle ORM, CustomFrameworkX.",
        "Embedded Systems: Modular C11 State Machine, FreeRTOS, STM32, ESP32, CAN Bus, SPI/I2C.",
        "Backend & Infra: FastAPI, PostgreSQL, PgBouncer, Qdrant, OpenFGA, Redis, Hatchet, "
        "Docker, Kubernetes, Terraform, GraphQL, gRPC, Prometheus.",
        "Software Engineer | San Francisco, CA | 2023 - Present | Turkish national | "
        "v1.2.3.4 | 0.8.7.1 | Abort Threshold",
        "Network: IPv4 192.168.1.42, bastion 10.0.0.5, IPv6 2001:db8::1, "
        "email elena@vercel.com, card 4111 1111 1111 1111, invalid 4111 1111 1111 1112.",
        "Bahabie — Senior Full-Stack Engineer | bahabie@example.com | github.com/bahabie",
    )
    parsed = ParsedDocument(
        source_name="tech-resume.md",
        mime_type="text/markdown",
        parser_name="docling",
        parser_version="2.x",
        page_count=1,
        elements=tuple(
            ParsedElement(
                kind="paragraph",
                text=line,
                section_path=(),
                heading_level=None,
                reading_order=idx,
                page_no=1,
                bboxes=(),
            )
            for idx, line in enumerate(lines)
        ),
        page_images=(),
    )

    outcome = scrubber.scrub_document(
        tenant_id=uuid4(),
        document_id=uuid4(),
        title="Software Engineering Resume",
        parsed=parsed,
    )
    scrubbed_all = "\n".join(el.text for el in outcome.document.elements)

    # Technical stack, frameworks, dates, locations, NRP, version quads, invalid Luhn preserved.
    for preserved in (
        "Next.js 15",
        "React 19",
        "Tailwind CSS",
        "Framer Motion",
        "Vercel",
        "Render",
        "Cloudflare Workers",
        "Supabase",
        "Prisma",
        "Drizzle ORM",
        "CustomFrameworkX",
        "Modular C11 State Machine",
        "FreeRTOS",
        "STM32",
        "ESP32",
        "FastAPI",
        "PostgreSQL",
        "PgBouncer",
        "Qdrant",
        "OpenFGA",
        "Redis",
        "Hatchet",
        "Prometheus",
        "San Francisco, CA",
        "2023 - Present",
        "Turkish",
        "v1.2.3.4",
        "0.8.7.1",
        "Abort Threshold",
        "4111 1111 1111 1112",
    ):
        assert preserved in scrubbed_all, f"False positive redacted {preserved!r}"

    # Deterministic PII (including email at allow-listed domain vercel.com) MUST be scrubbed.
    for secret in (
        "192.168.1.42",
        "10.0.0.5",
        "2001:db8::1",
        "elena@vercel.com",
        "4111 1111 1111 1111",
        "bahabie@example.com",
    ):
        assert secret not in scrubbed_all, f"Real PII {secret!r} leaked"

    # Single-token header name backed by email local-part affinity MUST be scrubbed.
    assert "Bahabie" not in outcome.document.elements[5].text
    assert outcome.redaction_counts.get("IP_ADDRESS") == 3
    assert outcome.redaction_counts.get("EMAIL_ADDRESS") == 2
    assert outcome.redaction_counts.get("CREDIT_CARD") == 1


def test_unicode_turkish_person_calibration_and_allowlist_isolation() -> None:
    """Unicode-aware PERSON scoring preserves Turkish/accented names and rejects tech noise."""
    for text, span in (
        ("Signed by Mehmet Yorgancıoğlu today.", "Mehmet Yorgancıoğlu"),
        ("Reviewer Ayşe Yılmaz approved.", "Ayşe Yılmaz"),
        ("Lead İbrahim Çelik built it.", "İbrahim Çelik"),
        ("Author José García wrote this.", "José García"),
        ("Contact: Yorgancıoğlu for details.", "Yorgancıoğlu"),
        ("Jane Doe, PhD", "Jane Doe"),
        ("Bahabie | bahabie@example.com", "Bahabie"),
    ):
        start = text.index(span)
        assert calibrate_spacy_person_score(text, start, start + len(span)) >= 0.78, span

    for text, span in (
        ("Built with Framer Motion.", "Framer Motion"),
        ("Deployed on Vercel and Render.", "Vercel"),
        ("Implemented Modular C11 State Machine.", "Modular C11 State Machine"),
        ("1.1 Telemetry & Abort Threshold Matrix", "Abort Threshold"),
        ("Using PgBouncer pooling.", "PgBouncer"),
        ("Cloudflare Workers runtime", "Cloudflare Workers"),
        ("React 19 release", "React 19"),
        ("API gateway", "API"),
    ):
        start = text.index(span)
        assert calibrate_spacy_person_score(text, start, start + len(span)) < 0.78, span

    # Allow-list must NEVER suppress deterministic entities even if text matches an entry.
    sample = "Vercel elena@vercel.com"
    detections = [
        RecognizerResult(entity_type="PERSON", start=0, end=6, score=0.90),
        RecognizerResult(entity_type="EMAIL_ADDRESS", start=7, end=len(sample), score=0.85),
    ]
    resolved = resolve_non_overlapping_spans(
        sample,
        detections,
        policy=build_default_pii_policy(),
    )
    assert [(r.entity_type, sample[r.start : r.end]) for r in resolved] == [
        ("EMAIL_ADDRESS", "elena@vercel.com")
    ]

    # Calibrated analyzer end-to-end preserves Unicode/accented names detected by spaCy.
    scrubber = PresidioPiiScrubber(_test_pii_settings())
    unicode_doc = ParsedDocument(
        source_name="unicode.md",
        mime_type="text/markdown",
        parser_name="docling",
        parser_version="2.x",
        page_count=1,
        elements=(
            ParsedElement(
                kind="paragraph",
                text="Signed by Dr. Elena Vance, PhD with José García and İbrahim Çelik.",
                section_path=(),
                heading_level=None,
                reading_order=0,
                page_no=1,
                bboxes=(),
            ),
        ),
        page_images=(),
    )
    outcome = scrubber.scrub_document(
        tenant_id=uuid4(),
        document_id=uuid4(),
        title="Unicode Test",
        parsed=unicode_doc,
    )
    scrubbed_text = outcome.document.elements[0].text
    for person_name in ("Elena Vance", "José García", "İbrahim Çelik"):
        assert person_name not in scrubbed_text


def test_pdf_redaction_bboxes_tighten_subspans_and_fail_closed_on_missing_text() -> None:
    """Seed demo PDF redacts only PII sub-spans (not Abort Threshold); misses fall back."""
    from scripts.seed_demo import build_falcon_orbital_safety_pdf
    from worker.app.parsers.docling_parser import DoclingParser

    pdf_bytes = build_falcon_orbital_safety_pdf()
    parsed = DoclingParser().parse_bytes(
        pdf_bytes,
        filename="orbital-safety-v2.pdf",
        mime_type="application/pdf",
    )
    scrubber = PresidioPiiScrubber(_test_pii_settings())
    outcome = scrubber.scrub_document(
        tenant_id=uuid4(),
        document_id=uuid4(),
        title="Falcon Orbital Launch & Safety Architecture v2",
        parsed=parsed,
    )

    # False positive "Abort Threshold" and telemetry table must remain completely unredacted.
    combined = "\n".join(el.text for el in outcome.document.elements)
    assert "Abort Threshold" in combined
    assert "Elena Vance" not in combined
    assert "elena.vance@falcon.example" not in combined
    assert "+1-415-555-0194" not in combined

    tight_boxes = resolve_pdf_redaction_bboxes(
        pdf_bytes=pdf_bytes,
        elements=outcome.document.elements,
        element_redacted_spans=outcome.element_redacted_spans,
        fallback_bboxes=outcome.redaction_bboxes,
    )
    assert len(tight_boxes) == 3
    for box in tight_boxes:
        assert (box.r - box.l) < 0.28, f"Expected tight sub-span bbox, got {box}"
    assert all((fb.r - fb.l) > 0.55 for fb in outcome.redaction_bboxes)

    # Fail-closed fallback #1: invalid/empty PDF bytes preserve full element fallback boxes.
    assert (
        resolve_pdf_redaction_bboxes(
            pdf_bytes=b"",
            elements=outcome.document.elements,
            element_redacted_spans=outcome.element_redacted_spans,
            fallback_bboxes=outcome.redaction_bboxes,
        )
        == outcome.redaction_bboxes
    )

    # Fail-closed fallback #2: if ANY span is absent from PDF text layer (e.g. OCR/font mismatch),
    # that element falls back to its full bounding box rather than leaking visual PII.
    missing_idx = outcome.element_redacted_spans[0][0]
    expected_fallback = outcome.document.elements[missing_idx].bboxes
    fallback_result = resolve_pdf_redaction_bboxes(
        pdf_bytes=pdf_bytes,
        elements=outcome.document.elements,
        element_redacted_spans=((missing_idx, ("Elena Vance", "NONEXISTENT-OCR-SPAN")),),
        fallback_bboxes=expected_fallback,
    )
    assert fallback_result == expected_fallback
