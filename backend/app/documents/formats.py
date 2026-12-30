"""Zero-bloat shared document format resolver and safe-OOXML archive/XXE validator."""

from __future__ import annotations

import re
import unicodedata
import zipfile
from dataclasses import dataclass
from io import BytesIO
from pathlib import PurePosixPath
from typing import Literal

SupportedFormat = Literal["pdf", "markdown", "plain_text", "docx", "pptx", "xlsx", "html"]

OOXML_FORMATS: frozenset[SupportedFormat] = frozenset({"docx", "pptx", "xlsx"})

OOXML_MAX_MEMBER_COUNT = 2_000
OOXML_MAX_MEMBER_BYTES = 50 * 1024 * 1024
OOXML_MAX_EXPANDED_BYTES = 150 * 1024 * 1024
_XXE_SCAN_MAX_BYTES = 2 * 1024 * 1024

EXT_TO_FORMAT: dict[str, SupportedFormat] = {
    ".pdf": "pdf",
    ".md": "markdown",
    ".markdown": "markdown",
    ".txt": "plain_text",
    ".docx": "docx",
    ".pptx": "pptx",
    ".xlsx": "xlsx",
    ".html": "html",
    ".htm": "html",
}

MIME_TO_FORMAT: dict[str, SupportedFormat] = {
    "application/pdf": "pdf",
    "text/markdown": "markdown",
    "text/x-markdown": "markdown",
    "text/plain": "plain_text",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": "pptx",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
    "text/html": "html",
}

FORMAT_TO_CANONICAL_MIME: dict[SupportedFormat, str] = {
    "pdf": "application/pdf",
    "markdown": "text/markdown",
    "plain_text": "text/plain",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "html": "text/html",
}

FORMAT_TO_CANONICAL_EXT: dict[SupportedFormat, str] = {
    "pdf": "pdf",
    "markdown": "md",
    "plain_text": "txt",
    "docx": "docx",
    "pptx": "pptx",
    "xlsx": "xlsx",
    "html": "html",
}

_OOXML_REQUIRED_ROOT: dict[SupportedFormat, str] = {
    "docx": "word/document.xml",
    "pptx": "ppt/presentation.xml",
    "xlsx": "xl/workbook.xml",
}

_FORBIDDEN_XML_DECL_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_ARCHIVE_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"PK\x07\x08",
    b"\x1f\x8b",
)


class FormatValidationError(ValueError):
    """Raised when a document's filename, MIME type, or container payload fails validation."""


@dataclass(frozen=True, slots=True)
class ValidatedFormatResult:
    """Resolved canonical format, MIME type, and extension for an accepted document."""

    resolved_format: SupportedFormat
    canonical_mime: str
    canonical_ext: str


def resolve_document_format(
    *,
    filename: str,
    mime_type: str | None,
    allow_octet_stream_fallback: bool = False,
) -> ValidatedFormatResult:
    """Validate and resolve canonical format from filename extension and optional MIME header."""
    cleaned_name = unicodedata.normalize("NFC", filename.strip())
    if not cleaned_name or "\x00" in cleaned_name:
        raise FormatValidationError("Document filename must be non-empty and free of null bytes.")

    ext = PurePosixPath(cleaned_name.replace("\\", "/")).suffix.lower()
    ext_fmt = EXT_TO_FORMAT.get(ext)

    mime_fmt: SupportedFormat | None = None
    if mime_type is not None:
        normalized_mime = mime_type.split(";", maxsplit=1)[0].strip().lower()
        if normalized_mime:
            if allow_octet_stream_fallback and normalized_mime == "application/octet-stream":
                mime_fmt = None
            else:
                mime_fmt = MIME_TO_FORMAT.get(normalized_mime)
                if mime_fmt is None:
                    msg = f"Unsupported MIME type: {mime_type!r}."
                    raise FormatValidationError(msg)

    if mime_fmt is not None and ext_fmt is not None and mime_fmt != ext_fmt:
        msg = (
            f"Conflicting MIME type {mime_type!r} ({mime_fmt}) and "
            f"filename extension {ext!r} ({ext_fmt})."
        )
        raise FormatValidationError(msg)

    resolved = mime_fmt or ext_fmt
    if resolved is None:
        msg = f"Unsupported file extension {ext!r} without recognized MIME type."
        raise FormatValidationError(msg)

    return ValidatedFormatResult(
        resolved_format=resolved,
        canonical_mime=FORMAT_TO_CANONICAL_MIME[resolved],
        canonical_ext=FORMAT_TO_CANONICAL_EXT[resolved],
    )


def _reject_non_ooxml_archives(content: bytes) -> None:
    if content.startswith(_ARCHIVE_MAGIC_PREFIXES):
        raise FormatValidationError("Archive payloads (ZIP/GZIP) are forbidden.")
    if len(content) >= 262 and content[257:262] == b"ustar":
        raise FormatValidationError("Archive payloads (TAR) are forbidden.")
    if zipfile.is_zipfile(BytesIO(content)):
        raise FormatValidationError("Archive payloads (ZIP polyglot) are forbidden.")


def _scan_xml_for_xxe(raw_xml: bytes, *, member_name: str) -> None:
    if _FORBIDDEN_XML_DECL_RE.search(raw_xml) is not None:
        msg = f"Forbidden XML DOCTYPE/ENTITY declaration detected in OOXML member {member_name!r}."
        raise FormatValidationError(msg)


def _validate_ooxml_archive(content: bytes, *, resolved_format: SupportedFormat) -> None:
    if content.startswith(b"\x1f\x8b"):
        raise FormatValidationError("Archive payloads (GZIP) are forbidden.")
    if len(content) >= 262 and content[257:262] == b"ustar":
        raise FormatValidationError("Archive payloads (TAR) are forbidden.")
    if not content.startswith(b"PK\x03\x04"):
        msg = f"Invalid {resolved_format.upper()} payload: missing OOXML ZIP header."
        raise FormatValidationError(msg)

    try:
        archive = zipfile.ZipFile(BytesIO(content), mode="r")
    except (zipfile.BadZipFile, RuntimeError, ValueError) as exc:
        msg = f"Corrupt or invalid {resolved_format.upper()} archive: {type(exc).__name__}."
        raise FormatValidationError(msg) from exc

    with archive:
        infos = archive.infolist()
        if not infos:
            raise FormatValidationError("OOXML archive is empty.")
        if len(infos) > OOXML_MAX_MEMBER_COUNT:
            msg = (
                f"OOXML archive member count ({len(infos)}) exceeds "
                f"maximum ({OOXML_MAX_MEMBER_COUNT})."
            )
            raise FormatValidationError(msg)

        member_map: dict[str, zipfile.ZipInfo] = {}
        total_uncompressed = 0
        for info in infos:
            name = info.filename
            if "\x00" in name or "\\" in name or name.startswith("/"):
                raise FormatValidationError("OOXML archive contains an unsafe member path.")
            posix_path = PurePosixPath(name)
            if posix_path.is_absolute() or ".." in posix_path.parts:
                raise FormatValidationError("OOXML archive contains a path-traversal member.")
            if info.flag_bits & 0x1:
                raise FormatValidationError("Encrypted OOXML archive members are forbidden.")

            lower_name = name.lower()
            if (
                lower_name.endswith("vbaproject.bin")
                or lower_name.endswith(".vba")
                or "/macros/" in lower_name
                or lower_name.startswith("macros/")
            ):
                raise FormatValidationError("Macro-enabled OOXML payloads are forbidden.")

            if info.file_size < 0 or info.file_size > OOXML_MAX_MEMBER_BYTES:
                msg = f"OOXML archive member exceeds maximum size ({OOXML_MAX_MEMBER_BYTES} bytes)."
                raise FormatValidationError(msg)
            total_uncompressed += info.file_size
            if total_uncompressed > OOXML_MAX_EXPANDED_BYTES:
                msg = (
                    "OOXML archive expanded size exceeds maximum "
                    f"({OOXML_MAX_EXPANDED_BYTES} bytes)."
                )
                raise FormatValidationError(msg)
            member_map[name] = info

        if "[Content_Types].xml" not in member_map:
            raise FormatValidationError("Invalid OOXML archive: missing [Content_Types].xml.")

        required_root = _OOXML_REQUIRED_ROOT[resolved_format]
        if required_root not in member_map:
            msg = f"Invalid {resolved_format.upper()} archive: missing {required_root!r}."
            raise FormatValidationError(msg)

        # Inspect Content Types, root document XML, and relationship XMLs for XXE declarations.
        members_to_scan: list[str] = ["[Content_Types].xml", required_root]
        for candidate in member_map:
            if candidate in members_to_scan:
                continue
            lower_c = candidate.lower()
            if lower_c.endswith(".rels"):
                members_to_scan.append(candidate)

        for member_name in members_to_scan:
            info = member_map[member_name]
            read_limit = min(max(info.file_size + 1, 1), _XXE_SCAN_MAX_BYTES + 1)
            with archive.open(info, mode="r") as member_fp:
                # Guard against spoofed central-directory file_size headers (zip bombs).
                chunk = member_fp.read(read_limit)
            if len(chunk) > info.file_size and len(chunk) > OOXML_MAX_MEMBER_BYTES:
                raise FormatValidationError(
                    "OOXML member decompressed size exceeds declared limit."
                )
            if len(chunk) > _XXE_SCAN_MAX_BYTES:
                raise FormatValidationError(
                    f"OOXML metadata XML member {member_name!r} exceeds scan limit."
                )
            _scan_xml_for_xxe(chunk, member_name=member_name)


def validate_document_payload(*, content: bytes, resolved_format: SupportedFormat) -> None:
    """Validate payload magic bytes, encoding, archive safety, and OOXML XXE/macro invariants."""
    if not content:
        raise FormatValidationError("Cannot process empty document payload.")

    if resolved_format in OOXML_FORMATS:
        _validate_ooxml_archive(content, resolved_format=resolved_format)
        return

    _reject_non_ooxml_archives(content)

    if resolved_format == "pdf":
        if b"%PDF-" not in content[:1024]:
            raise FormatValidationError("Invalid PDF payload: missing %PDF- header signature.")
        return

    label = {
        "markdown": "text/markdown",
        "plain_text": "text/plain",
        "html": "text/html",
    }[resolved_format]
    if b"\x00" in content:
        msg = f"Binary null byte detected in {label} payload."
        raise FormatValidationError(msg)
    try:
        content.decode("utf-8")
    except UnicodeDecodeError as exc:
        msg = f"Invalid UTF-8 encoding in {label} payload: {exc}"
        raise FormatValidationError(msg) from exc
