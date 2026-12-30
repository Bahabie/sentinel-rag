"""Unit tests for shared multi-format resolution and safe-OOXML archive/XXE validation."""

from __future__ import annotations

import zipfile
from io import BytesIO

import pytest

from backend.app.documents.formats import (
    FORMAT_TO_CANONICAL_MIME,
    OOXML_MAX_MEMBER_COUNT,
    FormatValidationError,
    resolve_document_format,
    validate_document_payload,
)


def _build_zip(entries: dict[str, bytes], *, encrypt_first: bool = False) -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    raw = bytearray(buf.getvalue())
    if encrypt_first:
        # zipfile.writestr clears bit 0 for unencrypted writes; set general-purpose flag bit 0
        # in both local file header (offset 6) and central directory header (signature PK\x01\x02).
        raw[6] |= 0x01
        cd_offset = raw.find(b"PK\x01\x02")
        if cd_offset != -1:
            raw[cd_offset + 8] |= 0x01
    return bytes(raw)


def _minimal_ooxml(root_member: str, *, extra: dict[str, bytes] | None = None) -> bytes:
    entries: dict[str, bytes] = {
        "[Content_Types].xml": b'<?xml version="1.0"?><Types/>',
        root_member: b'<?xml version="1.0"?><root/>',
    }
    if extra:
        entries.update(extra)
    return _build_zip(entries)


def test_resolve_and_validate_supported_formats() -> None:
    for ext, root, expected_fmt in (
        (".docx", "word/document.xml", "docx"),
        (".pptx", "ppt/presentation.xml", "pptx"),
        (".xlsx", "xl/workbook.xml", "xlsx"),
    ):
        mime = FORMAT_TO_CANONICAL_MIME[expected_fmt]  # type: ignore[index]
        res = resolve_document_format(filename=f"report{ext}", mime_type=mime)
        assert res.resolved_format == expected_fmt
        assert res.canonical_mime == mime
        payload = _minimal_ooxml(root)
        validate_document_payload(content=payload, resolved_format=res.resolved_format)

    # application/octet-stream fallback works only when enabled
    res_octet = resolve_document_format(
        filename="slides.pptx",
        mime_type="application/octet-stream",
        allow_octet_stream_fallback=True,
    )
    assert res_octet.resolved_format == "pptx"
    with pytest.raises(FormatValidationError, match="Unsupported MIME"):
        resolve_document_format(
            filename="slides.pptx",
            mime_type="application/octet-stream",
            allow_octet_stream_fallback=False,
        )

    # HTML (.html and .htm)
    html_res = resolve_document_format(filename="page.htm", mime_type="text/html; charset=utf-8")
    assert html_res.resolved_format == "html"
    validate_document_payload(
        content=b"<html><body><h1>Title</h1></body></html>", resolved_format="html"
    )


def test_rejects_archive_smuggling_conflicting_mime_and_bad_html() -> None:
    zip_bytes = _build_zip({"secret.md": b"# hidden"})
    with pytest.raises(FormatValidationError, match="Archive payloads"):
        validate_document_payload(content=zip_bytes, resolved_format="markdown")
    with pytest.raises(FormatValidationError, match="Archive payloads"):
        validate_document_payload(content=zip_bytes, resolved_format="html")
    with pytest.raises(FormatValidationError, match="Archive payloads"):
        validate_document_payload(content=zip_bytes, resolved_format="pdf")

    with pytest.raises(FormatValidationError, match="Conflicting MIME"):
        resolve_document_format(filename="notes.docx", mime_type="application/pdf")
    with pytest.raises(FormatValidationError, match="Unsupported MIME"):
        resolve_document_format(filename="bad.exe", mime_type="application/x-executable")
    with pytest.raises(FormatValidationError, match="Unsupported file extension"):
        resolve_document_format(filename="bad.exe", mime_type=None)

    with pytest.raises(FormatValidationError, match="null byte"):
        validate_document_payload(content=b"<p>bad\x00</p>", resolved_format="html")
    with pytest.raises(FormatValidationError, match="Invalid UTF-8"):
        validate_document_payload(content=b"\xff\xfe<p>bad</p>", resolved_format="html")


def test_ooxml_rejects_traversal_macros_encryption_xxe_missing_root_and_bombs() -> None:
    # Missing root XML (arbitrary ZIP renamed to .docx)
    with pytest.raises(FormatValidationError, match="missing 'word/document.xml'"):
        validate_document_payload(
            content=_build_zip({"[Content_Types].xml": b"<Types/>", "other.xml": b"<x/>"}),
            resolved_format="docx",
        )

    # Path traversal member
    with pytest.raises(FormatValidationError, match="path-traversal"):
        validate_document_payload(
            content=_minimal_ooxml("word/document.xml", extra={"../evil.xml": b"<x/>"}),
            resolved_format="docx",
        )

    # Macro-enabled payload
    with pytest.raises(FormatValidationError, match="Macro-enabled"):
        validate_document_payload(
            content=_minimal_ooxml("word/document.xml", extra={"word/vbaProject.bin": b"macro"}),
            resolved_format="docx",
        )

    # Encrypted member
    encrypted = _build_zip(
        {
            "[Content_Types].xml": b'<?xml version="1.0"?><Types/>',
            "word/document.xml": b'<?xml version="1.0"?><root/>',
        },
        encrypt_first=True,
    )
    with pytest.raises(FormatValidationError, match="Encrypted"):
        validate_document_payload(content=encrypted, resolved_format="docx")

    # XXE DOCTYPE / ENTITY in root XML and .rels
    xxe_doc = _minimal_ooxml(
        "word/document.xml",
        extra={
            "word/document.xml": (
                b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r/>'
            )
        },
    )
    with pytest.raises(FormatValidationError, match="DOCTYPE/ENTITY"):
        validate_document_payload(content=xxe_doc, resolved_format="docx")

    xxe_rels = _minimal_ooxml(
        "xl/workbook.xml",
        extra={
            "_rels/.rels": b'<!DOCTYPE r [<!ENTITY a "b">]><Relationships/>',
        },
    )
    with pytest.raises(FormatValidationError, match="DOCTYPE/ENTITY"):
        validate_document_payload(content=xxe_rels, resolved_format="xlsx")

    # Excessive member count
    many_entries: dict[str, bytes] = {
        "[Content_Types].xml": b"<Types/>",
        "word/document.xml": b"<root/>",
    }
    for i in range(OOXML_MAX_MEMBER_COUNT):
        many_entries[f"word/p{i}.xml"] = b"<p/>"
    with pytest.raises(FormatValidationError, match="member count"):
        validate_document_payload(content=_build_zip(many_entries), resolved_format="docx")

    # Non-ZIP disguised as .xlsx
    with pytest.raises(FormatValidationError, match="missing OOXML ZIP header"):
        validate_document_payload(content=b"not a zip file", resolved_format="xlsx")
