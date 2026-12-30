"""Unit tests for IBM Docling layout parsing, Markdown/text formats, and [0,1] BBoxes."""

from __future__ import annotations

import zipfile
from io import BytesIO

import pytest
from pydantic import ValidationError

from worker.app.config import WorkerSettings
from worker.app.parsers import (
    DoclingParser,
    DocumentParseError,
    DocumentParser,
    ParseOptions,
)
from worker.tests.pdf_builders import build_technical_spec_pdf


def test_docling_parser_extracts_pdf_sections_table_and_normalized_bboxes() -> None:
    """Real programmatic PDF yields section_path, Markdown table, and [0.0, 1.0] BBoxes."""
    pdf_bytes = build_technical_spec_pdf()
    parser = DoclingParser(
        ParseOptions(
            do_ocr=False,
            do_table_structure=True,
            generate_page_images=False,
        )
    )
    assert isinstance(parser, DocumentParser)

    parsed = parser.parse_bytes(
        pdf_bytes,
        filename="security-spec.pdf",
        mime_type="application/pdf",
    )

    assert parsed.parser_name == "docling"
    assert parsed.mime_type == "application/pdf"
    assert parsed.page_count == 1
    assert parsed.page_images == ()
    assert len(parsed.elements) >= 5

    reading_orders = [el.reading_order for el in parsed.elements]
    assert reading_orders == list(range(len(parsed.elements)))

    non_empty_sections = [el.section_path for el in parsed.elements if el.section_path]
    assert non_empty_sections, "Expected Docling to populate hierarchical section_path."
    flattened_headings = " | ".join(" > ".join(path) for path in non_empty_sections)
    assert "Zero-Trust Architecture" in flattened_headings
    assert "Ingestion Operations" in flattened_headings

    tables = [el for el in parsed.elements if el.kind == "table"]
    assert len(tables) == 1
    table_el = tables[0]
    assert "|" in table_el.text
    assert "PostgreSQL 17" in table_el.text
    assert "PgBouncer" in table_el.text
    assert table_el.page_no == 1
    assert len(table_el.bboxes) >= 1

    all_boxes = [box for el in parsed.elements for box in el.bboxes]
    assert len(all_boxes) >= len(parsed.elements)
    for box in all_boxes:
        assert box.page_no == 1
        assert 0.0 <= box.l < box.r <= 1.0
        assert 0.0 <= box.t < box.b <= 1.0

    # Top-left coordinate system verification: first heading sits higher (smaller t) than table.
    first_heading = next(el for el in parsed.elements if "Zero-Trust Architecture" in el.text)
    assert first_heading.bboxes[0].t < table_el.bboxes[0].t


def test_docling_parser_gates_optional_page_image_generation() -> None:
    """generate_page_images=True rasterizes PNG page bytes cleanly when enabled."""
    pdf_bytes = build_technical_spec_pdf()
    parser = DoclingParser(
        ParseOptions(
            do_ocr=False,
            do_table_structure=False,
            generate_page_images=True,
            images_scale=1.0,
        )
    )
    parsed = parser.parse_bytes(pdf_bytes, filename="spec.pdf")

    assert len(parsed.page_images) == 1
    img = parsed.page_images[0]
    assert img.page_no == 1
    assert img.width_px > 0
    assert img.height_px > 0
    assert img.png_bytes.startswith(b"\x89PNG\r\n\x1a\n")


def test_docling_parser_handles_markdown_plain_text_and_boundary_errors() -> None:
    """Markdown preserves section hierarchy; plain text avoids Markdown heading misparse."""
    parser = DoclingParser()

    md_bytes = (
        b"# 1. Architecture\n\n"
        b"PostgreSQL RLS enforces tenant isolation.\n\n"
        b"## 1.1 Caching\n\n"
        b"| Key | Scope |\n|---|---|\n| tenant_id | mandatory |\n"
    )
    parsed_md = parser.parse_bytes(md_bytes, filename="notes.md", mime_type="text/markdown")
    assert parsed_md.page_count is None
    assert all(el.page_no is None and el.bboxes == () for el in parsed_md.elements)
    assert any(
        el.section_path == ("1. Architecture", "1.1 Caching") and el.kind == "table"
        for el in parsed_md.elements
    )

    txt_bytes = b"Issue #1042 summary line.\n\nSecond plain paragraph without headings."
    parsed_txt = parser.parse_bytes(txt_bytes, filename="ticket.txt", mime_type="text/plain")
    assert len(parsed_txt.elements) == 2
    assert all(
        el.kind == "paragraph" and el.section_path == () and el.page_no is None
        for el in parsed_txt.elements
    )

    with pytest.raises(DocumentParseError, match="empty"):
        parser.parse_bytes(b"", filename="empty.txt")

    with pytest.raises(DocumentParseError, match="Unsupported MIME"):
        parser.parse_bytes(
            b"MZ\x90\x00",
            filename="payload.exe",
            mime_type="application/x-executable",
        )

    with pytest.raises(DocumentParseError, match="Conflicting MIME"):
        parser.parse_bytes(b"plain text", filename="fake.pdf", mime_type="text/plain")

    with pytest.raises(DocumentParseError, match="%PDF-"):
        parser.parse_bytes(b"not a pdf header", filename="broken.pdf")

    with pytest.raises(DocumentParseError, match="null byte"):
        parser.parse_bytes(b"bad\x00text", filename="bad.txt")

    tiny_limit_parser = DoclingParser(ParseOptions(max_file_size_bytes=16))
    with pytest.raises(DocumentParseError, match="exceeds max_file_size_bytes"):
        tiny_limit_parser.parse_bytes(b"x" * 32, filename="large.txt")


def test_docling_parser_rejects_zip_smuggling_and_locks_remote_options() -> None:
    """ZIP archives disguised as Markdown, binary Markdown, and image-cap breaches fail closed."""
    parser = DoclingParser()

    zip_buf = BytesIO()
    with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("smuggled.md", "# Hidden Archive Payload\n\nShould never be unpacked.")
    zip_bytes = zip_buf.getvalue()

    with pytest.raises(DocumentParseError, match="Archive payloads"):
        parser.parse_bytes(zip_bytes, filename="notes.md", mime_type="text/markdown")

    with pytest.raises(DocumentParseError, match="null byte"):
        parser.parse_bytes(b"# Heading\x00null", filename="notes.md", mime_type="text/markdown")

    with pytest.raises(DocumentParseError, match="Invalid UTF-8"):
        parser.parse_bytes(b"\xff\xfe# Invalid", filename="notes.md", mime_type="text/markdown")

    # Verify page image memory cap triggers fail-closed DocumentParseError.
    pdf_bytes = build_technical_spec_pdf()
    capped_img_parser = DoclingParser(
        ParseOptions(
            do_ocr=False,
            do_table_structure=False,
            generate_page_images=True,
            images_scale=1.0,
            max_total_image_bytes=64,
        )
    )
    with pytest.raises(DocumentParseError, match="max_total_image_bytes"):
        capped_img_parser.parse_bytes(pdf_bytes, filename="spec.pdf")

    # Verify converter pins remote/local fetch, external plugins, and remote services to False.
    converter = parser._get_converter()
    from docling.datamodel.base_models import InputFormat

    pdf_opt = converter.format_to_options[InputFormat.PDF]
    md_opt = converter.format_to_options[InputFormat.MD]
    assert pdf_opt.pipeline_options is not None
    assert pdf_opt.pipeline_options.enable_remote_services is False
    assert pdf_opt.pipeline_options.allow_external_plugins is False
    assert pdf_opt.backend_options is not None
    assert getattr(pdf_opt.backend_options, "enable_remote_fetch", None) is False
    assert getattr(pdf_opt.backend_options, "enable_local_fetch", None) is False
    assert md_opt.backend_options is not None
    assert getattr(md_opt.backend_options, "enable_remote_fetch", None) is False
    assert getattr(md_opt.backend_options, "enable_local_fetch", None) is False
    assert getattr(md_opt.backend_options, "fetch_images", None) is False

    # Verify WorkerSettings enforces hard ceilings and Parent-Child token ordering.
    with pytest.raises(ValidationError):
        WorkerSettings(max_file_size_bytes=200 * 1024 * 1024)
    with pytest.raises(ValidationError):
        WorkerSettings(parent_min_tokens=800, parent_target_tokens=512, parent_max_tokens=1024)


def test_docling_parser_parses_docx_pptx_xlsx_html_and_locks_options() -> None:
    """DOCX, PPTX, XLSX, and HTML parse cleanly with all remote/local fetches disabled."""
    import docx
    import openpyxl
    from docling.datamodel.base_models import InputFormat
    from pptx import Presentation

    parser = DoclingParser()

    # DOCX
    word_doc = docx.Document()
    word_doc.add_heading("Security Controls", level=1)
    word_doc.add_paragraph("All tenant tables enforce PostgreSQL FORCE ROW LEVEL SECURITY.")
    word_buf = BytesIO()
    word_doc.save(word_buf)
    parsed_docx = parser.parse_bytes(
        word_buf.getvalue(),
        filename="controls.docx",
        mime_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )
    assert parsed_docx.page_count is None
    docx_text = " ".join(el.text for el in parsed_docx.elements)
    assert "Security Controls" in docx_text
    assert "FORCE ROW LEVEL SECURITY" in docx_text

    # PPTX
    pres = Presentation()
    slide = pres.slides.add_slide(pres.slide_layouts[1])
    assert slide.shapes.title is not None
    slide.shapes.title.text = "Zero-Trust Review"
    slide.placeholders[1].text = "OpenFGA BatchCheck runs before reranking."
    ppt_buf = BytesIO()
    pres.save(ppt_buf)
    parsed_pptx = parser.parse_bytes(
        ppt_buf.getvalue(),
        filename="deck.pptx",
        mime_type="application/vnd.openxmlformats-officedocument.presentationml.presentation",
    )
    assert parsed_pptx.page_count is None
    pptx_text = " ".join(el.text for el in parsed_pptx.elements)
    assert "Zero-Trust Review" in pptx_text
    assert "OpenFGA BatchCheck" in pptx_text

    # XLSX
    wb = openpyxl.Workbook()
    ws = wb.active
    assert ws is not None
    ws.title = "SLA"
    ws.append(["Component", "Target"])
    ws.append(["PgBouncer", "15s timeout"])
    xlsx_buf = BytesIO()
    wb.save(xlsx_buf)
    parsed_xlsx = parser.parse_bytes(
        xlsx_buf.getvalue(),
        filename="sla.xlsx",
        mime_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )
    assert parsed_xlsx.page_count is None
    xlsx_text = " ".join(el.text for el in parsed_xlsx.elements)
    assert "PgBouncer" in xlsx_text
    assert "15s timeout" in xlsx_text

    # HTML
    html_bytes = (
        b"<!DOCTYPE html><html><head><title>Runbook</title></head>"
        b"<body><h1>Incident Runbook</h1><p>Rotate keys immediately on alert.</p></body></html>"
    )
    parsed_html = parser.parse_bytes(html_bytes, filename="runbook.html", mime_type="text/html")
    assert parsed_html.page_count is None
    html_text = " ".join(el.text for el in parsed_html.elements)
    assert "Incident Runbook" in html_text
    assert "Rotate keys" in html_text

    # Verify security flags pinned across all new format backends
    converter = parser._get_converter()
    html_opt = converter.format_to_options[InputFormat.HTML]
    assert html_opt.backend_options is not None
    assert getattr(html_opt.backend_options, "enable_remote_fetch", None) is False
    assert getattr(html_opt.backend_options, "enable_local_fetch", None) is False
    assert getattr(html_opt.backend_options, "fetch_images", None) is False
    assert getattr(html_opt.backend_options, "render_page", None) is False
    assert getattr(html_opt.backend_options, "max_redirects", None) == 0

    for fmt in (InputFormat.DOCX, InputFormat.PPTX, InputFormat.XLSX):
        opt = converter.format_to_options[fmt]
        assert opt.backend_options is not None
        assert getattr(opt.backend_options, "enable_remote_fetch", None) is False
        assert getattr(opt.backend_options, "enable_local_fetch", None) is False
        assert getattr(opt.backend_options, "render_chart_images", None) is False


def test_docling_parser_caches_distinct_converters_for_ocr_toggle() -> None:
    """Per-call do_ocr override caches separate converters without mutating default options."""
    parser = DoclingParser(ParseOptions(do_ocr=False, ocr_force_full_page=True))
    conv_no_ocr = parser._get_converter(do_ocr=False)
    conv_with_ocr = parser._get_converter(do_ocr=True)
    assert conv_no_ocr is not conv_with_ocr
    assert parser._get_converter(do_ocr=False) is conv_no_ocr
    assert parser._get_converter(do_ocr=True) is conv_with_ocr
    assert parser.options.do_ocr is False

    from docling.datamodel.base_models import InputFormat

    no_ocr_opts = conv_no_ocr.format_to_options[InputFormat.PDF].pipeline_options
    ocr_opts = conv_with_ocr.format_to_options[InputFormat.PDF].pipeline_options
    assert no_ocr_opts is not None and getattr(no_ocr_opts, "do_ocr", None) is False
    assert ocr_opts is not None and getattr(ocr_opts, "do_ocr", None) is True
    assert getattr(getattr(ocr_opts, "ocr_options", None), "force_full_page_ocr", None) is True

    with pytest.raises(DocumentParseError, match="do_ocr override"):
        parser.parse_bytes(b"hello", filename="a.txt", do_ocr="yes")  # type: ignore[arg-type]
