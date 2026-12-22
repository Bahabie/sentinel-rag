"""100% local Microsoft Presidio PII scrubber producing ciphertext-only pending vault entries."""

from __future__ import annotations

import logging
import re
import threading
import unicodedata
from collections import Counter
from dataclasses import dataclass
from typing import Protocol, runtime_checkable
from uuid import UUID

import spacy.util
import tldextract
from presidio_analyzer import (
    AnalyzerEngine,
    Pattern,
    PatternRecognizer,
    RecognizerRegistry,
    RecognizerResult,
)
from presidio_analyzer.nlp_engine import NerModelConfiguration, NlpEngineProvider
from presidio_analyzer.predefined_recognizers import (
    CreditCardRecognizer,
    EmailRecognizer,
    IbanRecognizer,
    PhoneRecognizer,
    SpacyRecognizer,
    UsSsnRecognizer,
)

from worker.app.parsers.types import NormalizedBBox, ParsedDocument, ParsedElement
from worker.app.pii.config import PiiVaultSettings, get_pii_vault_settings
from worker.app.pii.crypto import (
    MAX_PII_PLAINTEXT_BYTES,
    PLACEHOLDER_TOKEN_RE,
    build_placeholder_token,
    build_vault_aad,
    canonicalize_pii_value,
    compute_value_hmac,
    derive_tenant_key,
    encrypt_pii_value,
)

_SPACY_MODEL_NAME = "en_core_web_sm"
_RESERVED_ENTERPRISE_TLDS: tuple[str, ...] = (
    ".example",
    ".internal",
    ".invalid",
    ".local",
    ".localhost",
    ".test",
)
_OFFLINE_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

SUPPORTED_PII_ENTITIES: tuple[str, ...] = (
    "CREDIT_CARD",
    "EMAIL_ADDRESS",
    "IBAN_CODE",
    "PERSON",
    "PHONE_NUMBER",
    "TR_TCKN",
    "US_SSN",
)

_ANALYZER_LOCK = threading.Lock()
_CACHED_ANALYZER: AnalyzerEngine | None = None

_CAMELCASE_TOKEN_RE = re.compile(r"^([A-Z][a-z0-9]+)[A-Z][A-Za-z0-9]*$")
_PATRONYMIC_PREFIXES: frozenset[str] = frozenset(
    {
        "al",
        "ben",
        "bin",
        "da",
        "de",
        "di",
        "du",
        "el",
        "fitz",
        "ibn",
        "la",
        "le",
        "mac",
        "mc",
        "st",
        "van",
        "von",
    }
)
_MD_TABLE_SEP_LINE_RE = re.compile(r"^\s*\|?\s*:?-{2,}:?(?:\s*\|\s*:?-{2,}:?)+\s*\|?\s*$")


def _is_camelcase_code_identifier(span_text: str) -> bool:
    """Return True for single-token mid-word CamelCase tech identifiers (e.g. PgBouncer)."""
    words = span_text.split()
    if len(words) != 1:
        return False
    cleaned = words[0].strip(".,;:()[]{}\"'")
    if len(cleaned) < 4:
        return False
    match = _CAMELCASE_TOKEN_RE.fullmatch(cleaned)
    return match is not None and match.group(1).lower() not in _PATRONYMIC_PREFIXES


class PiiScrubbingError(RuntimeError):
    """Raised when offline PII analysis fails without leaking raw document text."""


class PlaceholderCollisionError(PiiScrubbingError):
    """Raised if two distinct HMAC digests collide on the 64-bit placeholder prefix."""


@dataclass(frozen=True, slots=True)
class PendingVaultEntry:
    """Pre-encrypted PII vault entry safe for cross-step staging (contains zero plaintext)."""

    entity_type: str
    placeholder_token: str
    value_hmac_sha256: str
    nonce: bytes
    ciphertext: bytes
    key_version: int


@dataclass(frozen=True, slots=True)
class ScrubOutcome:
    """Scrubbed ParsedDocument + title paired with encrypted vault mappings and PII BBoxes."""

    title: str
    document: ParsedDocument
    vault_entries: tuple[PendingVaultEntry, ...]
    redaction_counts: dict[str, int]
    policy_version: str
    redaction_bboxes: tuple[NormalizedBBox, ...] = ()

    @property
    def total_redactions(self) -> int:
        """Total number of PII entity occurrences replaced across title, headings, and body."""
        return sum(self.redaction_counts.values())


@runtime_checkable
class PiiScrubber(Protocol):
    """Protocol for tenant-scoped pre-chunking PII pseudonymization."""

    @property
    def policy_version(self) -> str:
        """Active PII scrubbing policy identifier persisted in version metadata."""
        ...

    def scrub_document(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        title: str,
        parsed: ParsedDocument,
    ) -> ScrubOutcome:
        """Replace PII across title, section headings, and elements with tenant placeholders."""
        ...


class OfflineEmailRecognizer(EmailRecognizer):
    """Email recognizer using bundled PSL snapshot + RFC 2606 TLDs with zero network calls."""

    PATTERNS = [
        Pattern(
            "Email (Offline Validated)",
            EmailRecognizer.PATTERNS[0].regex,
            0.85,
        ),
    ]

    def validate_result(self, pattern_text: str) -> bool:
        """Validate email domain offline without external Public Suffix List HTTP requests."""
        if "@" not in pattern_text:
            return False
        _, domain = pattern_text.rsplit("@", 1)
        lowered_domain = domain.lower()
        if lowered_domain.endswith(_RESERVED_ENTERPRISE_TLDS):
            return len(lowered_domain.split(".")) >= 2
        extracted = _OFFLINE_TLD_EXTRACTOR(lowered_domain)
        return bool(extracted.domain and extracted.suffix)


class SentinelPhoneRecognizer(PhoneRecognizer):
    """Multi-region phone recognizer tuned so validated bare phone numbers clear 0.5 threshold."""

    SCORE = 0.65
    SUPPORTED_REGIONS = ("US", "GB", "DE", "TR", "FR", "CA")

    def __init__(self) -> None:
        super().__init__(
            supported_regions=self.SUPPORTED_REGIONS,
            leniency=1,
        )


class TrNationalIdRecognizer(PatternRecognizer):
    """Deterministic Republic of Turkiye 11-digit National ID (TCKN) checksum recognizer."""

    PATTERNS = [
        Pattern("TR_TCKN_11_DIGIT", r"\b[1-9][0-9]{10}\b", 0.85),
    ]
    CONTEXT = ["tckn", "kimlik", "tc", "national", "identity"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="TR_TCKN",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
            name="TrNationalIdRecognizer",
        )

    def validate_result(self, pattern_text: str) -> bool:
        """Verify official TCKN 10th and 11th parity digits."""
        if len(pattern_text) != 11 or not pattern_text.isdigit() or pattern_text[0] == "0":
            return False
        digits = [int(ch) for ch in pattern_text]
        odd_sum = digits[0] + digits[2] + digits[4] + digits[6] + digits[8]
        even_sum = digits[1] + digits[3] + digits[5] + digits[7]
        tenth = (odd_sum * 7 - even_sum) % 10
        if digits[9] != tenth:
            return False
        eleventh = sum(digits[:10]) % 10
        return digits[10] == eleventh


def build_offline_analyzer() -> AnalyzerEngine:
    """Construct or return thread-safe cached local Presidio AnalyzerEngine with zero network IO."""
    global _CACHED_ANALYZER
    with _ANALYZER_LOCK:
        if not spacy.util.is_package(_SPACY_MODEL_NAME):
            msg = (
                f"Offline spaCy model {_SPACY_MODEL_NAME!r} is not installed; "
                "refusing runtime download."
            )
            raise PiiScrubbingError(msg)

        if _CACHED_ANALYZER is not None:
            return _CACHED_ANALYZER

        logging.getLogger("presidio-analyzer").setLevel(logging.WARNING)
        logging.getLogger("tldextract").setLevel(logging.CRITICAL)

        ner_config = NerModelConfiguration(
            model_to_presidio_entity_mapping={"PER": "PERSON", "PERSON": "PERSON"},
            labels_to_ignore=[
                "CARDINAL",
                "DATE",
                "EVENT",
                "FAC",
                "GPE",
                "LANGUAGE",
                "LAW",
                "LOC",
                "MONEY",
                "NORP",
                "ORDINAL",
                "ORG",
                "PERCENT",
                "PRODUCT",
                "QUANTITY",
                "TIME",
                "WORK_OF_ART",
            ],
        )
        provider = NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": _SPACY_MODEL_NAME}],
                "ner_model_configuration": ner_config.to_dict(),
            }
        )
        nlp_engine = provider.create_engine()

        registry = RecognizerRegistry(supported_languages=["en"])
        registry.add_recognizer(OfflineEmailRecognizer())
        registry.add_recognizer(SentinelPhoneRecognizer())
        registry.add_recognizer(IbanRecognizer())
        registry.add_recognizer(UsSsnRecognizer())
        registry.add_recognizer(CreditCardRecognizer())
        registry.add_recognizer(TrNationalIdRecognizer())
        registry.add_recognizer(SpacyRecognizer(supported_entities=["PERSON"]))

        _CACHED_ANALYZER = AnalyzerEngine(
            registry=registry,
            nlp_engine=nlp_engine,
            supported_languages=["en"],
            log_decision_process=False,
        )
        return _CACHED_ANALYZER


def resolve_non_overlapping_spans(
    text: str,
    detections: list[RecognizerResult],
    *,
    score_threshold: float,
) -> list[RecognizerResult]:
    """Select deterministic non-overlapping spans (longer/higher-score first, skip placeholders)."""
    existing_placeholder_ranges = [
        (m.start(), m.end()) for m in PLACEHOLDER_TOKEN_RE.finditer(text)
    ]

    eligible: list[RecognizerResult] = []
    for item in detections:
        if item.score < score_threshold:
            continue
        if item.start < 0 or item.end <= item.start or item.end > len(text):
            continue
        raw_slice = text[item.start : item.end]
        if not raw_slice.strip():
            continue
        if item.entity_type == "PERSON" and _is_camelcase_code_identifier(raw_slice):
            continue
        if any(
            not (item.end <= ph_start or item.start >= ph_end)
            for ph_start, ph_end in existing_placeholder_ranges
        ):
            continue
        if len(raw_slice.encode("utf-8")) > MAX_PII_PLAINTEXT_BYTES:
            msg = (
                f"Detected {item.entity_type} span exceeds MAX_PII_PLAINTEXT_BYTES "
                f"({MAX_PII_PLAINTEXT_BYTES})."
            )
            raise PiiScrubbingError(msg)
        eligible.append(item)

    # Prefer higher confidence and longer entity spans (e.g. full EMAIL_ADDRESS over inner token),
    # breaking ties deterministically by start offset and entity_type.
    ranked = sorted(
        eligible,
        key=lambda r: (-round(r.score, 4), -(r.end - r.start), r.start, r.entity_type),
    )

    accepted: list[RecognizerResult] = []
    for cand in ranked:
        if any(not (cand.end <= acc.start or cand.start >= acc.end) for acc in accepted):
            continue
        accepted.append(cand)

    return sorted(accepted, key=lambda r: r.start)


class PresidioPiiScrubber:
    """Local Microsoft Presidio scrubber encrypting replaced PII with per-tenant HKDF subkeys."""

    def __init__(
        self,
        settings: PiiVaultSettings | None = None,
        *,
        score_threshold: float = 0.5,
        analyzer: AnalyzerEngine | None = None,
    ) -> None:
        if not (0.0 < score_threshold <= 1.0):
            msg = f"score_threshold must be in (0.0, 1.0], got {score_threshold}."
            raise ValueError(msg)
        self._settings = settings or get_pii_vault_settings()
        self._master_key = self._settings.master_key_bytes()
        self._key_version = self._settings.pii_vault_key_version
        self._policy_version = self._settings.pii_policy_version
        self._score_threshold = score_threshold
        self._analyzer = analyzer or build_offline_analyzer()

    @property
    def policy_version(self) -> str:
        """Active PII scrubbing policy identifier."""
        return self._policy_version

    def _analyze_text(self, text: str) -> list[RecognizerResult]:
        if not text or not text.strip():
            return []
        try:
            return list(
                self._analyzer.analyze(
                    text=text,
                    entities=list(SUPPORTED_PII_ENTITIES),
                    language="en",
                    score_threshold=self._score_threshold,
                )
            )
        except Exception:
            raise PiiScrubbingError("Local Presidio PII analysis failed.") from None

    def _analyze_markdown_table(self, table_text: str) -> list[RecognizerResult]:
        """Analyze Markdown table cells individually so pipe syntax never corrupts spaCy NER."""
        detections: list[RecognizerResult] = []
        offset = 0
        for line in table_text.splitlines(keepends=True):
            line_no_nl = line.rstrip("\r\n")
            if "|" not in line_no_nl or _MD_TABLE_SEP_LINE_RE.fullmatch(line_no_nl):
                offset += len(line)
                continue

            col_cursor = 0
            for raw_cell in line_no_nl.split("|"):
                cell_abs_start = offset + col_cursor
                leading_ws = len(raw_cell) - len(raw_cell.lstrip())
                trimmed = raw_cell.strip()
                if trimmed:
                    trimmed_start = cell_abs_start + leading_ws
                    for det in self._analyze_text(trimmed):
                        detections.append(
                            RecognizerResult(
                                entity_type=det.entity_type,
                                start=trimmed_start + det.start,
                                end=trimmed_start + det.end,
                                score=det.score,
                            )
                        )
                col_cursor += len(raw_cell) + 1
            offset += len(line)
        return detections

    def _analyze_filename(self, filename_text: str) -> list[RecognizerResult]:
        """Analyze raw filename and an underscore-spaced shadow view with 1:1 index alignment."""
        detections = list(self._analyze_text(filename_text))
        if "_" in filename_text:
            spaced_view = filename_text.replace("_", " ")
            detections.extend(self._analyze_text(spaced_view))
        return detections

    def scrub_document(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        title: str,
        parsed: ParsedDocument,
    ) -> ScrubOutcome:
        """Scrub title, filename, section headings, and parsed elements before chunking."""
        normalized_title = unicodedata.normalize("NFC", title)
        normalized_source_name = unicodedata.normalize("NFC", parsed.source_name)

        enc_key = derive_tenant_key(
            self._master_key,
            tenant_id=tenant_id,
            purpose="enc",
            key_version=self._key_version,
        )
        hmac_key = derive_tenant_key(
            self._master_key,
            tenant_id=tenant_id,
            purpose="hmac",
            key_version=self._key_version,
        )

        entries_by_hmac: dict[str, PendingVaultEntry] = {}
        hmac_by_token: dict[str, str] = {}
        confirmed_surface_forms: dict[str, tuple[str, str, str]] = {}
        counts: Counter[str] = Counter()
        section_cache: dict[str, tuple[str, Counter[str]]] = {}

        def _register_entity(entity_type: str, raw_entity: str) -> str:
            canonical_entity = canonicalize_pii_value(raw_entity)
            value_hmac = compute_value_hmac(
                hmac_key,
                entity_type=entity_type,
                raw_value=canonical_entity,
            )
            placeholder = build_placeholder_token(entity_type, value_hmac)

            existing_hmac = hmac_by_token.get(placeholder)
            if existing_hmac is not None and existing_hmac != value_hmac:
                raise PlaceholderCollisionError(
                    "Detected 64-bit placeholder prefix collision within document scrub."
                )
            hmac_by_token[placeholder] = value_hmac

            if value_hmac not in entries_by_hmac:
                aad = build_vault_aad(
                    tenant_id=tenant_id,
                    document_id=document_id,
                    entity_type=entity_type,
                    placeholder_token=placeholder,
                    key_version=self._key_version,
                )
                nonce, ciphertext = encrypt_pii_value(
                    enc_key,
                    plaintext=canonical_entity,
                    aad=aad,
                )
                entries_by_hmac[value_hmac] = PendingVaultEntry(
                    entity_type=entity_type,
                    placeholder_token=placeholder,
                    value_hmac_sha256=value_hmac,
                    nonce=nonce,
                    ciphertext=ciphertext,
                    key_version=self._key_version,
                )
            if len(canonical_entity) >= 3:
                confirmed_surface_forms.setdefault(
                    canonical_entity.casefold(),
                    (canonical_entity, entity_type, placeholder),
                )
            return placeholder

        def _scrub_span_text(
            raw_text: str,
            *,
            is_table: bool = False,
            is_filename: bool = False,
        ) -> tuple[str, Counter[str]]:
            if not raw_text:
                return raw_text, Counter()
            normalized_input = unicodedata.normalize("NFC", raw_text)
            if is_table:
                detections = self._analyze_markdown_table(normalized_input)
            elif is_filename:
                detections = self._analyze_filename(normalized_input)
            else:
                detections = self._analyze_text(normalized_input)
            spans = resolve_non_overlapping_spans(
                normalized_input,
                detections,
                score_threshold=self._score_threshold,
            )
            if not spans:
                return normalized_input, Counter()

            local_counts: Counter[str] = Counter()
            pieces: list[str] = []
            cursor = 0
            for span in spans:
                pieces.append(normalized_input[cursor : span.start])
                raw_entity = normalized_input[span.start : span.end]
                if is_filename and span.entity_type == "PERSON" and "_" in raw_entity:
                    raw_entity = raw_entity.replace("_", " ")
                placeholder = _register_entity(span.entity_type, raw_entity)
                pieces.append(placeholder)
                local_counts[span.entity_type] += 1
                cursor = span.end

            pieces.append(normalized_input[cursor:])
            return "".join(pieces), local_counts

        scrubbed_title, title_counts = _scrub_span_text(normalized_title)
        counts.update(title_counts)
        scrubbed_source_name, source_counts = _scrub_span_text(
            normalized_source_name,
            is_filename=True,
        )
        counts.update(source_counts)

        scrubbed_elements: list[ParsedElement] = []
        element_had_body_redaction: list[bool] = []
        for el in parsed.elements:
            scrubbed_section_parts: list[str] = []
            for part in el.section_path:
                cached = section_cache.get(part)
                if cached is None:
                    cached = _scrub_span_text(part)
                    section_cache[part] = cached
                scrubbed_part, _ = cached
                scrubbed_section_parts.append(scrubbed_part)

            scrubbed_text, el_counts = _scrub_span_text(
                el.text,
                is_table=(el.kind == "table"),
            )
            counts.update(el_counts)
            element_had_body_redaction.append(bool(el_counts))

            scrubbed_elements.append(
                ParsedElement(
                    kind=el.kind,
                    text=scrubbed_text,
                    section_path=tuple(scrubbed_section_parts),
                    heading_level=el.heading_level,
                    reading_order=el.reading_order,
                    page_no=el.page_no,
                    bboxes=el.bboxes,
                )
            )

        # Include unique section heading PII counts once per unique heading string
        for _, sec_counts in section_cache.values():
            counts.update(sec_counts)

        # Pass 2: Case-insensitive document-wide entity consistency sweep so PII confirmed in
        # body prose cannot survive unredacted in ALL-CAPS titles, headings, filenames, or tables.
        if confirmed_surface_forms:
            ordered_surfaces = sorted(
                confirmed_surface_forms.values(),
                key=lambda item: len(item[0]),
                reverse=True,
            )
            surface_pattern = re.compile(
                r"(?<![A-Za-z0-9_\[])(?:"
                + "|".join(re.escape(surface) for surface, _, _ in ordered_surfaces)
                + r")(?![A-Za-z0-9_\]])",
                re.IGNORECASE,
            )
            filename_surface_pattern = re.compile(
                r"(?<![A-Za-z0-9\[])(?:"
                + "|".join(
                    re.escape(surface).replace(r"\ ", r"[ _]+")
                    for surface, _, _ in ordered_surfaces
                )
                + r")(?![A-Za-z0-9\]])",
                re.IGNORECASE,
            )

            def _sweep_residual(
                text_val: str,
                *,
                record_count: bool,
                is_filename: bool = False,
            ) -> str:
                if not text_val:
                    return text_val
                protected_ranges = [
                    (m.start(), m.end()) for m in PLACEHOLDER_TOKEN_RE.finditer(text_val)
                ]
                active_pattern = filename_surface_pattern if is_filename else surface_pattern
                out_parts: list[str] = []
                pos = 0
                for match in active_pattern.finditer(text_val):
                    m_start, m_end = match.start(), match.end()
                    if any(not (m_end <= p_s or m_start >= p_e) for p_s, p_e in protected_ranges):
                        continue
                    raw_matched = match.group(0)
                    lookup_key = (
                        re.sub(r"[ _]+", " ", raw_matched).casefold()
                        if is_filename
                        else raw_matched.casefold()
                    )
                    resolved_entry = confirmed_surface_forms.get(lookup_key)
                    if resolved_entry is None:
                        continue
                    _, ent_type, token = resolved_entry
                    out_parts.append(text_val[pos:m_start])
                    out_parts.append(token)
                    if record_count:
                        counts[ent_type] += 1
                    pos = m_end
                if pos == 0:
                    return text_val
                out_parts.append(text_val[pos:])
                return "".join(out_parts)

            scrubbed_title = _sweep_residual(scrubbed_title, record_count=True)
            scrubbed_source_name = _sweep_residual(
                scrubbed_source_name,
                record_count=True,
                is_filename=True,
            )
            swept_sections: dict[str, str] = {}
            final_elements: list[ParsedElement] = []
            for idx, el in enumerate(scrubbed_elements):
                new_sec: list[str] = []
                for sec_part in el.section_path:
                    if sec_part not in swept_sections:
                        swept_sections[sec_part] = _sweep_residual(sec_part, record_count=True)
                    new_sec.append(swept_sections[sec_part])
                swept_text = _sweep_residual(el.text, record_count=True)
                if swept_text != el.text:
                    element_had_body_redaction[idx] = True
                final_elements.append(
                    ParsedElement(
                        kind=el.kind,
                        text=swept_text,
                        section_path=tuple(new_sec),
                        heading_level=el.heading_level,
                        reading_order=el.reading_order,
                        page_no=el.page_no,
                        bboxes=el.bboxes,
                    )
                )
            scrubbed_elements = final_elements

        redacted_boxes: list[NormalizedBBox] = []
        seen_boxes: set[NormalizedBBox] = set()
        for idx, el in enumerate(scrubbed_elements):
            if not element_had_body_redaction[idx]:
                continue
            for box in el.bboxes:
                if box not in seen_boxes:
                    seen_boxes.add(box)
                    redacted_boxes.append(box)
        redacted_boxes.sort(key=lambda b: (b.page_no, b.t, b.l, b.b, b.r))

        # Drop rasterized page_images so unscrubbed rendered PDF pixels never propagate downstream
        scrubbed_doc = ParsedDocument(
            source_name=scrubbed_source_name,
            mime_type=parsed.mime_type,
            parser_name=parsed.parser_name,
            parser_version=parsed.parser_version,
            page_count=parsed.page_count,
            elements=tuple(scrubbed_elements),
            page_images=(),
        )

        ordered_entries = tuple(entries_by_hmac[k] for k in sorted(entries_by_hmac.keys()))
        return ScrubOutcome(
            title=scrubbed_title,
            document=scrubbed_doc,
            vault_entries=ordered_entries,
            redaction_counts=dict(sorted(counts.items())),
            policy_version=self._policy_version,
            redaction_bboxes=tuple(redacted_boxes),
        )
