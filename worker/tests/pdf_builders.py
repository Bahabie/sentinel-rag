"""Programmatic vector PDF builders for deterministic layout and visual grounding tests."""

from __future__ import annotations

from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def build_technical_spec_pdf(
    *,
    architecture_paragraph: str = (
        "Sentinel RAG enforces PostgreSQL 17 FORCE ROW LEVEL SECURITY across every "
        "tenant-scoped table behind PgBouncer transaction pooling."
    ),
    operations_paragraph: str = (
        "Every ingestion retry derives deterministic UUIDv5 chunk identifiers bound to the "
        "verified tenant context so background retries remain strictly idempotent."
    ),
) -> bytes:
    """Generate a real vector PDF containing hierarchical headings, prose, and a table."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=LETTER,
        leftMargin=54,
        rightMargin=54,
        topMargin=54,
        bottomMargin=54,
        title="Sentinel RAG Security Specification",
    )

    base_styles = getSampleStyleSheet()
    h1_style = ParagraphStyle(
        name="SpecH1",
        parent=base_styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=18,
        leading=22,
        spaceBefore=12,
        spaceAfter=8,
    )
    h2_style = ParagraphStyle(
        name="SpecH2",
        parent=base_styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=14,
        leading=18,
        spaceBefore=10,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        name="SpecBody",
        parent=base_styles["BodyText"],
        fontName="Helvetica",
        fontSize=10.5,
        leading=14,
        spaceAfter=8,
    )

    table_data = [
        ["Component", "Isolation Mechanism", "Failure Posture"],
        ["PostgreSQL 17", "ENABLE + FORCE RLS", "Fail-Closed Zero Rows"],
        ["PgBouncer", "Transaction set_config", "NullPool + No Cache"],
        ["Docling Parser", "Normalized [0,1] BBoxes", "Strict Format Allowlist"],
    ]
    spec_table = Table(table_data, colWidths=[130, 185, 175])
    spec_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.black),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 9.5),
                ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                ("GRID", (0, 0), (-1, -1), 0.75, colors.HexColor("#475569")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )

    story = [
        Paragraph("1. Zero-Trust Architecture", h1_style),
        Paragraph(architecture_paragraph, body_style),
        Spacer(1, 6),
        Paragraph("1.1 Control Matrix", h2_style),
        Paragraph(
            "The matrix below enumerates mandatory runtime enforcement controls.",
            body_style,
        ),
        spec_table,
        Spacer(1, 12),
        Paragraph("2. Ingestion Operations", h1_style),
        Paragraph(operations_paragraph, body_style),
    ]

    doc.build(story)
    return buffer.getvalue()
