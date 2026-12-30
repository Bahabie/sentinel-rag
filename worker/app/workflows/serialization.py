"""Lossless deterministic codecs for encrypted workflow step staging envelopes."""

from __future__ import annotations

import base64
import json
from typing import Any
from uuid import UUID

from worker.app.chunking.types import ChunkDraft
from worker.app.dedup.hashing import ChunkLevel
from worker.app.ingestion.pipeline import IngestionMetadata, IngestionRequest, ScrubbedChunkSet
from worker.app.parsers.types import ElementKind, NormalizedBBox, ParsedDocument, ParsedElement
from worker.app.pii.scrubber import PendingVaultEntry

_ALLOWED_ELEMENT_KINDS: frozenset[str] = frozenset(
    {"heading", "paragraph", "table", "list_item", "code"}
)


def _encode_metadata(meta: IngestionMetadata) -> dict[str, Any]:
    encoded: dict[str, Any] = {
        "connector_id": meta.connector_id,
        "created_by": meta.created_by,
        "document_id": str(meta.document_id),
        "filename": meta.filename,
        "mime_type": meta.mime_type,
        "source_uri": meta.source_uri,
        "tenant_id": str(meta.tenant_id),
        "title": meta.title,
    }
    if meta.do_ocr is not None:
        encoded["do_ocr"] = bool(meta.do_ocr)
    return encoded


def _decode_metadata(data: dict[str, Any]) -> IngestionMetadata:
    raw_do_ocr = data.get("do_ocr")
    do_ocr: bool | None = None
    if raw_do_ocr is not None:
        if not isinstance(raw_do_ocr, bool):
            raise ValueError("Staged metadata do_ocr must be a boolean when present.")
        do_ocr = raw_do_ocr
    return IngestionMetadata(
        tenant_id=UUID(str(data["tenant_id"])),
        document_id=UUID(str(data["document_id"])),
        title=str(data["title"]),
        source_uri=str(data["source_uri"]),
        filename=str(data["filename"]),
        created_by=str(data["created_by"]),
        mime_type=str(data["mime_type"]) if data.get("mime_type") is not None else None,
        connector_id=str(data["connector_id"]) if data.get("connector_id") is not None else None,
        do_ocr=do_ocr,
    )


def _encode_bbox(box: NormalizedBBox) -> dict[str, Any]:
    return {
        "b": box.b,
        "l": box.l,
        "page_no": box.page_no,
        "r": box.r,
        "t": box.t,
    }


def _decode_bbox(data: dict[str, Any]) -> NormalizedBBox:
    return NormalizedBBox(
        page_no=int(data["page_no"]),
        l=float(data["l"]),
        t=float(data["t"]),
        r=float(data["r"]),
        b=float(data["b"]),
    )


def _encode_parsed_document(doc: ParsedDocument) -> dict[str, Any]:
    return {
        "elements": [
            {
                "bboxes": [_encode_bbox(b) for b in el.bboxes],
                "heading_level": el.heading_level,
                "kind": el.kind,
                "page_no": el.page_no,
                "reading_order": el.reading_order,
                "section_path": list(el.section_path),
                "text": el.text,
            }
            for el in doc.elements
        ],
        "mime_type": doc.mime_type,
        "page_count": doc.page_count,
        "parser_name": doc.parser_name,
        "parser_version": doc.parser_version,
        "source_name": doc.source_name,
    }


def _decode_parsed_document(data: dict[str, Any]) -> ParsedDocument:
    elements: list[ParsedElement] = []
    for raw_el in data["elements"]:
        kind_str = str(raw_el["kind"])
        if kind_str not in _ALLOWED_ELEMENT_KINDS:
            msg = f"Invalid ElementKind in staged ParsedDocument: {kind_str!r}."
            raise ValueError(msg)
        kind: ElementKind = kind_str  # type: ignore[assignment]
        elements.append(
            ParsedElement(
                kind=kind,
                text=str(raw_el["text"]),
                section_path=tuple(str(p) for p in raw_el["section_path"]),
                heading_level=(
                    int(raw_el["heading_level"])
                    if raw_el.get("heading_level") is not None
                    else None
                ),
                reading_order=int(raw_el["reading_order"]),
                page_no=int(raw_el["page_no"]) if raw_el.get("page_no") is not None else None,
                bboxes=tuple(_decode_bbox(b) for b in raw_el["bboxes"]),
            )
        )
    return ParsedDocument(
        source_name=str(data["source_name"]),
        mime_type=str(data["mime_type"]),
        parser_name=str(data["parser_name"]),
        parser_version=str(data["parser_version"]),
        page_count=int(data["page_count"]) if data.get("page_count") is not None else None,
        elements=tuple(elements),
        page_images=(),
    )


def encode_request_envelope(request: IngestionRequest) -> bytes:
    """Serialize IngestionRequest for encrypted REQUEST staging."""
    payload = {
        "content_b64": base64.b64encode(request.content).decode("ascii"),
        "metadata": _encode_metadata(request.to_metadata()),
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def decode_request_envelope(raw: bytes) -> IngestionRequest:
    """Deserialize encrypted REQUEST staging payload back into IngestionRequest."""
    data = json.loads(raw.decode("utf-8"))
    meta = _decode_metadata(data["metadata"])
    content = base64.b64decode(str(data["content_b64"]).encode("ascii"), validate=True)
    return IngestionRequest(
        tenant_id=meta.tenant_id,
        document_id=meta.document_id,
        title=meta.title,
        source_uri=meta.source_uri,
        filename=meta.filename,
        content=content,
        created_by=meta.created_by,
        mime_type=meta.mime_type,
        connector_id=meta.connector_id,
        do_ocr=meta.do_ocr,
    )


def encode_parsed_envelope(meta: IngestionMetadata, parsed: ParsedDocument) -> bytes:
    """Serialize ParsedDocument + metadata for encrypted PARSED staging."""
    payload = {
        "metadata": _encode_metadata(meta),
        "parsed_document": _encode_parsed_document(parsed),
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def decode_parsed_envelope(raw: bytes) -> tuple[IngestionMetadata, ParsedDocument]:
    """Deserialize encrypted PARSED staging payload."""
    data = json.loads(raw.decode("utf-8"))
    return _decode_metadata(data["metadata"]), _decode_parsed_document(data["parsed_document"])


def encode_scrubbed_envelope(meta: IngestionMetadata, scrubbed: ScrubbedChunkSet) -> bytes:
    """Serialize PII-scrubbed chunks and ciphertext-only vault entries for SCRUBBED staging."""
    payload = {
        "canonical_doc_sha256": scrubbed.canonical_doc_sha256,
        "contextual_prefixes": list(scrubbed.contextual_prefixes),
        "drafts": [
            {
                "bboxes": [_encode_bbox(b) for b in d.bboxes],
                "chunk_index": d.chunk_index,
                "chunk_level": d.chunk_level,
                "page_no": d.page_no,
                "parent_index": d.parent_index,
                "section_path": list(d.section_path),
                "text_content": d.text_content,
                "token_count": d.token_count,
            }
            for d in scrubbed.drafts
        ],
        "metadata": _encode_metadata(meta),
        "pii_policy_version": scrubbed.pii_policy_version,
        "redaction_bboxes": [_encode_bbox(b) for b in scrubbed.redaction_bboxes],
        "redaction_counts": scrubbed.redaction_counts,
        "scrubbed_document": _encode_parsed_document(scrubbed.scrubbed_document),
        "scrubbed_title": scrubbed.scrubbed_title,
        "vault_entries": [
            {
                "ciphertext_b64": base64.b64encode(v.ciphertext).decode("ascii"),
                "entity_type": v.entity_type,
                "key_version": v.key_version,
                "nonce_b64": base64.b64encode(v.nonce).decode("ascii"),
                "placeholder_token": v.placeholder_token,
                "value_hmac_sha256": v.value_hmac_sha256,
            }
            for v in scrubbed.vault_entries
        ],
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def decode_scrubbed_envelope(raw: bytes) -> tuple[IngestionMetadata, ScrubbedChunkSet]:
    """Deserialize encrypted SCRUBBED staging payload."""
    data = json.loads(raw.decode("utf-8"))
    meta = _decode_metadata(data["metadata"])

    drafts: list[ChunkDraft] = []
    for item in data["drafts"]:
        lvl_str = str(item["chunk_level"])
        if lvl_str not in ("parent", "child"):
            msg = f"Invalid chunk_level in staged ScrubbedChunkSet: {lvl_str!r}."
            raise ValueError(msg)
        level: ChunkLevel = "parent" if lvl_str == "parent" else "child"
        drafts.append(
            ChunkDraft(
                chunk_level=level,
                chunk_index=int(item["chunk_index"]),
                parent_index=(
                    int(item["parent_index"]) if item.get("parent_index") is not None else None
                ),
                section_path=tuple(str(p) for p in item["section_path"]),
                text_content=str(item["text_content"]),
                token_count=int(item["token_count"]),
                page_no=int(item["page_no"]) if item.get("page_no") is not None else None,
                bboxes=tuple(_decode_bbox(b) for b in item["bboxes"]),
            )
        )

    vault_entries = tuple(
        PendingVaultEntry(
            entity_type=str(v["entity_type"]),
            placeholder_token=str(v["placeholder_token"]),
            value_hmac_sha256=str(v["value_hmac_sha256"]),
            nonce=base64.b64decode(str(v["nonce_b64"]).encode("ascii"), validate=True),
            ciphertext=base64.b64decode(str(v["ciphertext_b64"]).encode("ascii"), validate=True),
            key_version=int(v["key_version"]),
        )
        for v in data["vault_entries"]
    )
    prefixes = tuple(str(p) if p is not None else None for p in data["contextual_prefixes"])
    counts = {str(k): int(val) for k, val in dict(data["redaction_counts"]).items()}
    redaction_bboxes = tuple(_decode_bbox(b) for b in data.get("redaction_bboxes", []))

    return meta, ScrubbedChunkSet(
        scrubbed_title=str(data["scrubbed_title"]),
        scrubbed_document=_decode_parsed_document(data["scrubbed_document"]),
        canonical_doc_sha256=str(data["canonical_doc_sha256"]),
        drafts=tuple(drafts),
        contextual_prefixes=prefixes,
        vault_entries=vault_entries,
        redaction_counts=counts,
        pii_policy_version=str(data["pii_policy_version"]),
        redaction_bboxes=redaction_bboxes,
    )
