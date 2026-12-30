"""Protocol and error types for layout-aware document parsers."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from worker.app.parsers.types import ParsedDocument


class DocumentParseError(ValueError):
    """Raised when input bytes violate format, size, encoding, or layout invariants."""


@runtime_checkable
class DocumentParser(Protocol):
    """Abstraction for layout-aware parsers yielding reading-order elements and BBoxes."""

    def parse_bytes(
        self,
        content: bytes,
        *,
        filename: str,
        mime_type: str | None = None,
        do_ocr: bool | None = None,
    ) -> ParsedDocument:
        """Parse raw bytes into normalized structural elements and visual grounding boxes."""
        ...
