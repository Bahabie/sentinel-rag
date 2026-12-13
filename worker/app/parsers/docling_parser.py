"""IBM Docling layout parser extracting section paths and [0.0, 1.0] top-left BBoxes."""

from __future__ import annotations

import logging
import re
import threading
import zipfile
from importlib.metadata import PackageNotFoundError, version
from io import BytesIO
from pathlib import PurePosixPath
from typing import Any, Literal

from docling.datamodel.backend_options import MarkdownBackendOptions, PdfBackendOptions
from docling.datamodel.base_models import ConversionStatus, DocumentStream, InputFormat
from docling.datamodel.pipeline_options import PdfPipelineOptions
from docling.document_converter import (
    DocumentConverter,
    MarkdownFormatOption,
    PdfFormatOption,
)
from docling_core.types.doc.items.table.table import TableItem
from docling_core.types.doc.items.text import SectionHeaderItem, TitleItem

from worker.app.dedup.hashing import normalize_text
from worker.app.parsers.base import DocumentParseError
from worker.app.parsers.types import (
    ElementKind,
    NormalizedBBox,
    ParsedDocument,
    ParsedElement,
    ParsedPageImage,
    ParseOptions,
)

ResolvedFormat = Literal["pdf", "markdown", "plain_text"]

_MIME_TO_FORMAT: dict[str, ResolvedFormat] = {
    "application/pdf": "pdf",
    "text/markdown": "markdown",
    "text/x-markdown": "markdown",
    "text/plain": "plain_text",
}

_EXT_TO_FORMAT: dict[str, ResolvedFormat] = {
    ".pdf": "pdf",
    ".md": "markdown",
    ".markdown": "markdown",
    ".txt": "plain_text",
}

_CANONICAL_MIME: dict[ResolvedFormat, str] = {
    "pdf": "application/pdf",
    "markdown": "text/markdown",
    "plain_text": "text/plain",
}

_PLAIN_PARAGRAPH_SPLIT_RE = re.compile(r"\n\s*\n")
_QUIET_DOCLING_LOGGERS: tuple[str, ...] = ("docling", "docling.backend", "docling_core")


def _suppress_docling_raw_content_logs() -> None:
    """Pin Docling loggers to WARNING so raw unscrubbed document text is never emitted."""
    for logger_name in _QUIET_DOCLING_LOGGERS:
        logging.getLogger(logger_name).setLevel(logging.WARNING)


def _resolve_docling_version() -> str:
    try:
        return version("docling")
    except PackageNotFoundError:
        return "unknown"


def _resolve_format(filename: str, mime_type: str | None) -> ResolvedFormat:
    clean_name = filename.strip()
    if not clean_name:
        raise DocumentParseError("Document filename must be non-empty.")

    ext = PurePosixPath(clean_name.replace("\\", "/")).suffix.lower()
    ext_fmt = _EXT_TO_FORMAT.get(ext)

    mime_fmt: ResolvedFormat | None = None
    if mime_type is not None:
        normalized_mime = mime_type.split(";", maxsplit=1)[0].strip().lower()
        if normalized_mime:
            mime_fmt = _MIME_TO_FORMAT.get(normalized_mime)
            if mime_fmt is None:
                msg = f"Unsupported MIME type for Phase 2A parser: {mime_type!r}."
                raise DocumentParseError(msg)

    if mime_fmt is not None and ext_fmt is not None and mime_fmt != ext_fmt:
        msg = (
            f"Conflicting MIME type {mime_type!r} ({mime_fmt}) and "
            f"filename extension {ext!r} ({ext_fmt})."
        )
        raise DocumentParseError(msg)

    resolved = mime_fmt or ext_fmt
    if resolved is None:
        msg = f"Unsupported file extension {ext!r} without recognized MIME type."
        raise DocumentParseError(msg)
    return resolved


def _reject_archive_signatures(content: bytes) -> None:
    """Fail closed on ZIP, GZIP, or POSIX TAR archive headers before parser dispatch."""
    if content.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"\x1f\x8b")):
        raise DocumentParseError("Archive payloads (ZIP/GZIP) are forbidden.")
    if len(content) >= 262 and content[257:262] == b"ustar":
        raise DocumentParseError("Archive payloads (TAR) are forbidden.")
    if zipfile.is_zipfile(BytesIO(content)):
        raise DocumentParseError("Archive payloads (ZIP polyglot) are forbidden.")


class DoclingParser:
    """Layout-aware parser backed by IBM Docling for PDF/Markdown plus strict UTF-8 plain text."""

    parser_name: str = "docling"

    def __init__(self, options: ParseOptions | None = None) -> None:
        self._options = options or ParseOptions()
        self._parser_version = _resolve_docling_version()
        self._converter: DocumentConverter | None = None
        self._converter_lock = threading.Lock()

    @property
    def options(self) -> ParseOptions:
        """Active immutable parser options."""
        return self._options

    def _get_converter(self) -> DocumentConverter:
        if self._converter is None:
            with self._converter_lock:
                if self._converter is None:
                    pdf_options = PdfPipelineOptions(
                        document_timeout=self._options.document_timeout_seconds,
                        enable_remote_services=False,
                        allow_external_plugins=False,
                        artifacts_path=self._options.artifacts_path,
                        do_ocr=self._options.do_ocr,
                        do_table_structure=self._options.do_table_structure,
                        generate_page_images=self._options.generate_page_images,
                        images_scale=self._options.images_scale,
                        do_picture_classification=False,
                        do_picture_description=False,
                        do_chart_extraction=False,
                        do_code_enrichment=False,
                        do_formula_enrichment=False,
                        do_media_conversion=False,
                        keep_media=False,
                        extract_form_fields=False,
                        generate_picture_images=False,
                        generate_table_images=False,
                        use_embedded_picture_images=False,
                    )

                    self._converter = DocumentConverter(
                        allowed_formats=[InputFormat.PDF, InputFormat.MD],
                        format_options={
                            InputFormat.PDF: PdfFormatOption(
                                pipeline_options=pdf_options,
                                backend_options=PdfBackendOptions(
                                    enable_remote_fetch=False,
                                    enable_local_fetch=False,
                                ),
                            ),
                            InputFormat.MD: MarkdownFormatOption(
                                backend_options=MarkdownBackendOptions(
                                    enable_remote_fetch=False,
                                    enable_local_fetch=False,
                                    fetch_images=False,
                                ),
                            ),
                        },
                    )
        return self._converter

    def parse_bytes(
        self,
        content: bytes,
        *,
        filename: str,
        mime_type: str | None = None,
    ) -> ParsedDocument:
        """Parse PDF, Markdown, or plain-text bytes into reading-order structural elements."""
        _suppress_docling_raw_content_logs()
        if not content:
            raise DocumentParseError("Cannot parse empty document payload.")
        if len(content) > self._options.max_file_size_bytes:
            msg = (
                f"Document size ({len(content)} bytes) exceeds max_file_size_bytes "
                f"({self._options.max_file_size_bytes} bytes)."
            )
            raise DocumentParseError(msg)

        resolved_fmt = _resolve_format(filename=filename, mime_type=mime_type)
        _reject_archive_signatures(content)
        canonical_mime = _CANONICAL_MIME[resolved_fmt]

        if resolved_fmt == "plain_text":
            return self._parse_plain_text(
                content=content,
                filename=filename,
                canonical_mime=canonical_mime,
            )

        if resolved_fmt == "pdf" and b"%PDF-" not in content[:1024]:
            raise DocumentParseError("Invalid PDF payload: missing %PDF- header signature.")

        return self._parse_with_docling(
            content=content,
            filename=filename,
            resolved_fmt=resolved_fmt,
            canonical_mime=canonical_mime,
        )

    def _parse_plain_text(
        self,
        *,
        content: bytes,
        filename: str,
        canonical_mime: str,
    ) -> ParsedDocument:
        if b"\x00" in content:
            raise DocumentParseError("Binary null byte detected in text/plain payload.")
        try:
            decoded = content.decode("utf-8")
        except UnicodeDecodeError as exc:
            msg = f"Invalid UTF-8 encoding in text/plain payload: {exc}"
            raise DocumentParseError(msg) from exc

        normalized = normalize_text(decoded)
        if not normalized:
            raise DocumentParseError("Plain-text document contains only whitespace.")

        paragraphs = [
            normalize_text(block)
            for block in _PLAIN_PARAGRAPH_SPLIT_RE.split(normalized)
            if normalize_text(block)
        ]
        elements = tuple(
            ParsedElement(
                kind="paragraph",
                text=para,
                section_path=(),
                heading_level=None,
                reading_order=idx,
                page_no=None,
                bboxes=(),
            )
            for idx, para in enumerate(paragraphs)
        )
        return ParsedDocument(
            source_name=filename,
            mime_type=canonical_mime,
            parser_name=self.parser_name,
            parser_version=self._parser_version,
            page_count=None,
            elements=elements,
            page_images=(),
        )

    def _parse_with_docling(
        self,
        *,
        content: bytes,
        filename: str,
        resolved_fmt: Literal["pdf", "markdown"],
        canonical_mime: str,
    ) -> ParsedDocument:
        stream_name = filename
        expected_suffix = ".pdf" if resolved_fmt == "pdf" else ".md"
        if not filename.lower().endswith((".pdf", ".md", ".markdown")):
            stream_name = f"{filename}{expected_suffix}"

        if resolved_fmt == "markdown":
            if b"\x00" in content:
                raise DocumentParseError("Binary null byte detected in text/markdown payload.")
            try:
                md_text = content.decode("utf-8")
            except UnicodeDecodeError as exc:
                msg = f"Invalid UTF-8 encoding in text/markdown payload: {exc}"
                raise DocumentParseError(msg) from exc
            if not normalize_text(md_text):
                raise DocumentParseError("Markdown document contains only whitespace.")
            try:
                conv_res = self._get_converter().convert_string(
                    content=md_text,
                    format=InputFormat.MD,
                    name=stream_name,
                )
            except Exception as exc:  # noqa: BLE001
                msg = f"Docling failed to parse Markdown {filename!r}: {exc}"
                raise DocumentParseError(msg) from exc
        else:
            source_stream = DocumentStream(name=stream_name, stream=BytesIO(content))
            try:
                conv_res = self._get_converter().convert(
                    source_stream,
                    max_num_pages=self._options.max_page_count,
                    max_file_size=self._options.max_file_size_bytes,
                    max_zip_member_count=1,
                    max_zip_member_size=1,
                    max_zip_expanded_size=1,
                )
            except Exception as exc:  # noqa: BLE001
                msg = f"Docling failed to parse {filename!r}: {exc}"
                raise DocumentParseError(msg) from exc

        if conv_res.status not in {ConversionStatus.SUCCESS, ConversionStatus.PARTIAL_SUCCESS}:
            msg = f"Docling conversion returned non-success status {conv_res.status!r}."
            raise DocumentParseError(msg)

        doc = conv_res.document
        is_paged = resolved_fmt == "pdf"
        if is_paged and len(doc.pages) > self._options.max_page_count:
            msg = (
                f"PDF page count ({len(doc.pages)}) exceeds max_page_count "
                f"({self._options.max_page_count})."
            )
            raise DocumentParseError(msg)

        heading_stack: list[tuple[int, str]] = []
        elements: list[ParsedElement] = []

        for item, _depth in doc.iterate_items():
            extracted = self._extract_element(
                item=item,
                doc=doc,
                heading_stack=heading_stack,
                reading_order=len(elements),
                is_paged=is_paged,
            )
            if extracted is not None:
                elements.append(extracted)

        if not elements:
            fallback_md = normalize_text(doc.export_to_markdown())
            if not fallback_md:
                raise DocumentParseError(f"No readable text extracted from {filename!r}.")
            elements.append(
                ParsedElement(
                    kind="paragraph",
                    text=fallback_md,
                    section_path=(),
                    heading_level=None,
                    reading_order=0,
                    page_no=1 if is_paged and len(doc.pages) >= 1 else None,
                    bboxes=(),
                )
            )

        page_count = len(doc.pages) if is_paged else None
        page_images = (
            self._extract_page_images(doc=doc, conv_res=conv_res)
            if is_paged and self._options.generate_page_images
            else ()
        )

        return ParsedDocument(
            source_name=filename,
            mime_type=canonical_mime,
            parser_name=self.parser_name,
            parser_version=self._parser_version,
            page_count=page_count,
            elements=tuple(elements),
            page_images=page_images,
        )

    def _extract_element(
        self,
        *,
        item: Any,
        doc: Any,
        heading_stack: list[tuple[int, str]],
        reading_order: int,
        is_paged: bool,
    ) -> ParsedElement | None:
        raw_label = getattr(item, "label", None)
        label_str = str(getattr(raw_label, "value", raw_label or "")).lower()

        if label_str in {"page_header", "page_footer"}:
            return None

        kind: ElementKind
        heading_level: int | None = None
        text: str

        if isinstance(item, TitleItem) or label_str == "title":
            text = normalize_text(str(getattr(item, "text", "")))
            if not text:
                return None
            heading_level = 1
            heading_stack.clear()
            heading_stack.append((0, text))
            kind = "heading"
        elif isinstance(item, SectionHeaderItem) or label_str == "section_header":
            text = normalize_text(str(getattr(item, "text", "")))
            if not text:
                return None
            level = max(1, min(int(getattr(item, "level", 1)), 6))
            while heading_stack and heading_stack[-1][0] >= level:
                heading_stack.pop()
            has_root_title = bool(heading_stack and heading_stack[0][0] == 0)
            heading_stack.append((level, text))
            heading_level = min(level + (1 if has_root_title else 0), 6)
            kind = "heading"
        elif isinstance(item, TableItem) or label_str == "table":
            text = normalize_text(str(item.export_to_markdown(doc=doc)))
            if not text:
                return None
            kind = "table"
        elif label_str == "list_item":
            body = normalize_text(str(getattr(item, "text", "")))
            if not body:
                return None
            marker = str(getattr(item, "marker", "")).strip()
            text = f"{marker} {body}" if marker and not body.startswith(marker) else f"- {body}"
            kind = "list_item"
        elif label_str == "code":
            text = normalize_text(str(getattr(item, "text", "")))
            if not text:
                return None
            kind = "code"
        else:
            if not hasattr(item, "text"):
                return None
            text = normalize_text(str(getattr(item, "text", "")))
            if not text:
                return None
            kind = "paragraph"

        bboxes = self._extract_normalized_bboxes(item=item, doc=doc) if is_paged else ()
        page_no = bboxes[0].page_no if bboxes else None
        section_path = tuple(title for _, title in heading_stack)

        return ParsedElement(
            kind=kind,
            text=text,
            section_path=section_path,
            heading_level=heading_level,
            reading_order=reading_order,
            page_no=page_no,
            bboxes=bboxes,
        )

    def _extract_normalized_bboxes(self, *, item: Any, doc: Any) -> tuple[NormalizedBBox, ...]:
        prov_items = getattr(item, "prov", None)
        if not prov_items:
            return ()

        boxes: list[NormalizedBBox] = []
        pages_map: dict[int, Any] = getattr(doc, "pages", {}) or {}

        for prov in prov_items:
            bbox = getattr(prov, "bbox", None)
            if bbox is None:
                continue
            page_no = int(prov.page_no)
            page_item = pages_map.get(page_no)
            page_size = getattr(page_item, "size", None) if page_item is not None else None
            if page_size is None:
                continue

            width = float(page_size.width)
            height = float(page_size.height)
            if width <= 0.0 or height <= 0.0:
                continue

            tl = bbox.to_top_left_origin(page_height=height)
            raw_l = min(float(tl.l), float(tl.r)) / width
            raw_r = max(float(tl.l), float(tl.r)) / width
            raw_t = min(float(tl.t), float(tl.b)) / height
            raw_b = max(float(tl.t), float(tl.b)) / height

            norm_l = round(min(max(raw_l, 0.0), 1.0), 6)
            norm_r = round(min(max(raw_r, norm_l), 1.0), 6)
            norm_t = round(min(max(raw_t, 0.0), 1.0), 6)
            norm_b = round(min(max(raw_b, norm_t), 1.0), 6)

            boxes.append(
                NormalizedBBox(
                    page_no=page_no,
                    l=norm_l,
                    t=norm_t,
                    r=norm_r,
                    b=norm_b,
                )
            )

        return tuple(boxes)

    def _extract_page_images(self, *, doc: Any, conv_res: Any) -> tuple[ParsedPageImage, ...]:
        images: list[ParsedPageImage] = []
        total_png_bytes = 0
        pages_map: dict[int, Any] = getattr(doc, "pages", {}) or {}
        conv_pages: dict[int, Any] = {
            int(p.page_no): p
            for p in (getattr(conv_res, "pages", None) or ())
            if hasattr(p, "page_no")
        }

        for page_no in sorted(pages_map):
            page_item = pages_map[page_no]
            image_ref = getattr(page_item, "image", None)
            pil_img = getattr(image_ref, "pil_image", None) if image_ref is not None else None
            if pil_img is None and page_no in conv_pages:
                fallback_ref = getattr(conv_pages[page_no], "image", None)
                pil_img = (
                    getattr(fallback_ref, "pil_image", None) if fallback_ref is not None else None
                )
            if pil_img is None:
                continue

            width_px = int(pil_img.width)
            height_px = int(pil_img.height)
            if width_px * height_px > 36_000_000:
                msg = (
                    f"Page {page_no} raster dimensions ({width_px}x{height_px}) exceed "
                    "36MP safety limit."
                )
                raise DocumentParseError(msg)

            buf = BytesIO()
            pil_img.save(buf, format="PNG")
            png_bytes = buf.getvalue()
            total_png_bytes += len(png_bytes)
            if total_png_bytes > self._options.max_total_image_bytes:
                msg = (
                    f"Accumulated rasterized page images ({total_png_bytes} bytes) exceed "
                    f"max_total_image_bytes ({self._options.max_total_image_bytes} bytes)."
                )
                raise DocumentParseError(msg)

            images.append(
                ParsedPageImage(
                    page_no=page_no,
                    width_px=width_px,
                    height_px=height_px,
                    png_bytes=png_bytes,
                )
            )
        return tuple(images)
