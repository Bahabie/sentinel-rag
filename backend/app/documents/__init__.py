"""Tenant-isolated encrypted PDF artifact storage and bounded page rasterization."""

from backend.app.documents.artifact_store import (
    DecryptedPdfArtifact,
    DocumentArtifactIntegrityError,
    EncryptedDocumentArtifactStore,
)
from backend.app.documents.pdf_renderer import (
    MAX_PNG_BYTES,
    MAX_RENDER_PIXELS,
    BoundedPdfPageRenderer,
    PdfPageNotFoundError,
    PdfRenderError,
    PdfRenderLimitExceededError,
    PdfRenderSaturatedError,
    render_pdf_page_png_sync,
)

__all__ = [
    "BoundedPdfPageRenderer",
    "DecryptedPdfArtifact",
    "DocumentArtifactIntegrityError",
    "EncryptedDocumentArtifactStore",
    "MAX_PNG_BYTES",
    "MAX_RENDER_PIXELS",
    "PdfPageNotFoundError",
    "PdfRenderError",
    "PdfRenderLimitExceededError",
    "PdfRenderSaturatedError",
    "render_pdf_page_png_sync",
]
