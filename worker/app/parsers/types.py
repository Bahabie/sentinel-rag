"""Immutable parsed document, structural element, and normalized BBox types."""

from __future__ import annotations

import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

ElementKind = Literal["heading", "paragraph", "table", "list_item", "code"]
ChunkLevel = Literal["parent", "child"]

MAX_ALLOWED_FILE_SIZE_BYTES = 100 * 1024 * 1024
MAX_ALLOWED_PAGE_COUNT = 5_000
MAX_ALLOWED_DOCUMENT_TIMEOUT_SECONDS = 600.0
MAX_ALLOWED_TOTAL_IMAGE_BYTES = 256 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class ParseOptions:
    """Runtime configuration flags for layout parsing and optional page rasterization."""

    do_ocr: bool = False
    ocr_force_full_page: bool = False
    do_table_structure: bool = True
    generate_page_images: bool = False
    images_scale: float = 2.0
    max_file_size_bytes: int = 50 * 1024 * 1024
    max_page_count: int = 500
    document_timeout_seconds: float = 120.0
    max_total_image_bytes: int = 64 * 1024 * 1024
    artifacts_path: Path | None = None

    def __post_init__(self) -> None:
        if math.isnan(self.images_scale) or not (0.0 < self.images_scale <= 4.0):
            msg = f"images_scale must be in (0.0, 4.0], got {self.images_scale}."
            raise ValueError(msg)
        if not (0 < self.max_file_size_bytes <= MAX_ALLOWED_FILE_SIZE_BYTES):
            msg = (
                f"max_file_size_bytes must be in (0, {MAX_ALLOWED_FILE_SIZE_BYTES}], "
                f"got {self.max_file_size_bytes}."
            )
            raise ValueError(msg)
        if not (0 < self.max_page_count <= MAX_ALLOWED_PAGE_COUNT):
            msg = (
                f"max_page_count must be in (0, {MAX_ALLOWED_PAGE_COUNT}], "
                f"got {self.max_page_count}."
            )
            raise ValueError(msg)
        if (
            math.isnan(self.document_timeout_seconds)
            or math.isinf(self.document_timeout_seconds)
            or not (0.0 < self.document_timeout_seconds <= MAX_ALLOWED_DOCUMENT_TIMEOUT_SECONDS)
        ):
            msg = (
                "document_timeout_seconds must be in "
                f"(0.0, {MAX_ALLOWED_DOCUMENT_TIMEOUT_SECONDS}], "
                f"got {self.document_timeout_seconds}."
            )
            raise ValueError(msg)
        if not (0 < self.max_total_image_bytes <= MAX_ALLOWED_TOTAL_IMAGE_BYTES):
            msg = (
                f"max_total_image_bytes must be in (0, {MAX_ALLOWED_TOTAL_IMAGE_BYTES}], "
                f"got {self.max_total_image_bytes}."
            )
            raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class NormalizedBBox:
    """Normalized top-left origin bounding box [l, t, r, b] in [0.0, 1.0] page space."""

    page_no: int
    l: float  # noqa: E741
    t: float
    r: float
    b: float

    def __post_init__(self) -> None:
        if self.page_no < 1:
            msg = f"page_no must be >= 1, got {self.page_no}."
            raise ValueError(msg)
        coords = (self.l, self.t, self.r, self.b)
        if any(math.isnan(v) or math.isinf(v) for v in coords):
            msg = f"Bounding box coordinates must be finite numbers, got {coords}."
            raise ValueError(msg)
        if not (0.0 <= self.l <= self.r <= 1.0):
            msg = f"Horizontal bbox coordinates must satisfy 0.0 <= l <= r <= 1.0, got {coords}."
            raise ValueError(msg)
        if not (0.0 <= self.t <= self.b <= 1.0):
            msg = f"Vertical bbox coordinates must satisfy 0.0 <= t <= b <= 1.0, got {coords}."
            raise ValueError(msg)

    def to_json_dict(self) -> dict[str, Any]:
        """Serialize into canonical JSONB representation for document_chunks.bboxes."""
        return {
            "page_no": self.page_no,
            "bbox": [self.l, self.t, self.r, self.b],
        }


@dataclass(frozen=True, slots=True)
class ParsedPageImage:
    """Optional rasterized PDF page image produced when generate_page_images=True."""

    page_no: int
    width_px: int
    height_px: int
    png_bytes: bytes


@dataclass(frozen=True, slots=True)
class ParsedElement:
    """Single structural block extracted in document reading order."""

    kind: ElementKind
    text: str
    section_path: tuple[str, ...]
    heading_level: int | None
    reading_order: int
    page_no: int | None
    bboxes: tuple[NormalizedBBox, ...]


@dataclass(frozen=True, slots=True)
class ParsedDocument:
    """Structured parse output with normalized visual grounding and optional page images."""

    source_name: str
    mime_type: str
    parser_name: str
    parser_version: str
    page_count: int | None
    elements: tuple[ParsedElement, ...]
    page_images: tuple[ParsedPageImage, ...] = ()
