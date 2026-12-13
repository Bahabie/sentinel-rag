"""Layout-aware document parser interfaces and IBM Docling implementation."""

from __future__ import annotations

from typing import TYPE_CHECKING

from worker.app.parsers.base import DocumentParseError, DocumentParser
from worker.app.parsers.types import (
    ChunkLevel,
    ElementKind,
    NormalizedBBox,
    ParsedDocument,
    ParsedElement,
    ParsedPageImage,
    ParseOptions,
)

if TYPE_CHECKING:
    from worker.app.parsers.docling_parser import DoclingParser

__all__ = [
    "ChunkLevel",
    "DoclingParser",
    "DocumentParseError",
    "DocumentParser",
    "ElementKind",
    "NormalizedBBox",
    "ParseOptions",
    "ParsedDocument",
    "ParsedElement",
    "ParsedPageImage",
]


def __getattr__(name: str) -> object:
    if name == "DoclingParser":
        from worker.app.parsers.docling_parser import DoclingParser

        return DoclingParser
    msg = f"module {__name__!r} has no attribute {name!r}"
    raise AttributeError(msg)
