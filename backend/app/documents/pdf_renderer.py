"""Bounded CPU PDF page rasterizer (pypdfium2 + Pillow) with opaque visual PII redaction masks."""

from __future__ import annotations

import asyncio
import contextlib
import functools
import io
import math
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from uuid import UUID

import pypdfium2 as pdfium
from PIL import ImageDraw

from backend.app.retrieval.expansion import ValidatedBBox

MAX_RENDER_PIXELS = 16_000_000  # 16 MP raster ceiling protecting 16 GB macOS host RAM
MAX_PNG_BYTES = 16 * 1024 * 1024  # 16 MiB output PNG byte cap
MIN_ALLOWED_DPI = 72
MAX_ALLOWED_DPI = 300


class PdfRenderError(RuntimeError):
    """Base error for PDF page rendering failures."""


class PdfPageNotFoundError(PdfRenderError):
    """Raised when requested 1-indexed page_no exceeds the PDF's actual page count."""


class PdfRenderLimitExceededError(PdfRenderError):
    """Raised when requested page dimensions or output PNG exceed configured safety ceilings."""


class PdfRenderSaturatedError(PdfRenderError):
    """Raised when PDF render concurrency semaphores saturate."""

    def __init__(self, *, tenant_scoped: bool) -> None:
        super().__init__("PDF rendering concurrency gate saturated.")
        self.tenant_scoped = tenant_scoped


class _TenantRenderGates:
    """Reference-counted per-tenant semaphores for bounded PDF rasterization."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._entries: dict[UUID, tuple[asyncio.Semaphore, int]] = {}

    def checkout(self, tenant_id: UUID) -> asyncio.Semaphore:
        sem, users = self._entries.get(tenant_id) or (asyncio.Semaphore(self._limit), 0)
        self._entries[tenant_id] = (sem, users + 1)
        return sem

    def release(self, tenant_id: UUID) -> None:
        sem, users = self._entries[tenant_id]
        if users <= 1:
            del self._entries[tenant_id]
        else:
            self._entries[tenant_id] = (sem, users - 1)


def render_pdf_page_png_sync(
    *,
    pdf_bytes: bytes,
    page_no: int,
    dpi: int = 144,
    redaction_bboxes: Sequence[ValidatedBBox] = (),
) -> bytes:
    """Rasterize 1-indexed PDF page to PNG and draw opaque black boxes over PII redaction BBoxes."""
    if isinstance(page_no, bool) or not isinstance(page_no, int) or page_no < 1:
        raise ValueError("page_no must be an integer >= 1.")
    if (
        isinstance(dpi, bool)
        or not isinstance(dpi, int)
        or not (MIN_ALLOWED_DPI <= dpi <= MAX_ALLOWED_DPI)
    ):
        msg = f"dpi must be an integer between {MIN_ALLOWED_DPI} and {MAX_ALLOWED_DPI}."
        raise ValueError(msg)
    if not pdf_bytes or b"%PDF-" not in pdf_bytes[:1024]:
        raise PdfRenderError("Invalid PDF payload bytes.")

    pdf_doc: Any = None
    page: Any = None
    bitmap: Any = None
    try:
        try:
            pdf_doc = pdfium.PdfDocument(pdf_bytes)
        except Exception as exc:
            raise PdfRenderError("Failed to open PDF document.") from exc

        total_pages = len(pdf_doc)
        if page_no > total_pages:
            raise PdfPageNotFoundError(
                f"Requested page_no={page_no} exceeds document page count ({total_pages})."
            )

        page = pdf_doc[page_no - 1]
        width_pt, height_pt = page.get_size()
        if width_pt <= 0 or height_pt <= 0:
            raise PdfRenderError("PDF page has non-positive point dimensions.")

        scale = float(dpi) / 72.0
        est_w = max(1, int(round(float(width_pt) * scale)))
        est_h = max(1, int(round(float(height_pt) * scale)))
        if est_w * est_h > MAX_RENDER_PIXELS:
            raise PdfRenderLimitExceededError(
                f"Estimated page raster ({est_w}x{est_h}) exceeds {MAX_RENDER_PIXELS} pixel limit."
            )

        bitmap = page.render(scale=scale)
        pil_image = bitmap.to_pil().convert("RGB")
    finally:
        for handle in (bitmap, page, pdf_doc):
            close_fn = getattr(handle, "close", None)
            if callable(close_fn):
                with contextlib.suppress(Exception):
                    close_fn()

    img_w, img_h = pil_image.size
    if img_w * img_h > MAX_RENDER_PIXELS:
        raise PdfRenderLimitExceededError(
            f"Rendered page raster ({img_w}x{img_h}) exceeds {MAX_RENDER_PIXELS} pixel limit."
        )

    page_redactions = [box for box in redaction_bboxes if box.page_no == page_no]
    if page_redactions:
        draw = ImageDraw.Draw(pil_image)
        pad_px = max(2, int(round(dpi * 0.02)))
        for box in page_redactions:
            left, top, right, bottom = box.bbox
            x0 = max(0, int(math.floor(left * img_w)) - pad_px)
            y0 = max(0, int(math.floor(top * img_h)) - pad_px)
            x1 = min(img_w, int(math.ceil(right * img_w)) + pad_px)
            y1 = min(img_h, int(math.ceil(bottom * img_h)) + pad_px)
            if x1 > x0 and y1 > y0:
                draw.rectangle([x0, y0, x1, y1], fill=(0, 0, 0))

    out_buf = io.BytesIO()
    pil_image.save(out_buf, format="PNG")
    png_bytes = out_buf.getvalue()
    if len(png_bytes) > MAX_PNG_BYTES:
        raise PdfRenderLimitExceededError(
            f"Encoded PNG ({len(png_bytes)} bytes) exceeds {MAX_PNG_BYTES} byte limit."
        )
    return png_bytes


class BoundedPdfPageRenderer:
    """Dedicated executor and per-tenant/global backpressure gates for PDF page rasterization."""

    def __init__(
        self,
        *,
        max_concurrency: int = 4,
        tenant_max_concurrency: int = 2,
        acquire_timeout_seconds: float = 2.0,
    ) -> None:
        if (
            isinstance(max_concurrency, bool)
            or isinstance(tenant_max_concurrency, bool)
            or max_concurrency < 1
            or tenant_max_concurrency < 1
        ):
            raise ValueError("PDF render concurrency limits must be integers >= 1.")
        if not math.isfinite(acquire_timeout_seconds) or acquire_timeout_seconds <= 0.0:
            raise ValueError("acquire_timeout_seconds must be a finite float > 0.")

        self._executor = ThreadPoolExecutor(
            max_workers=max_concurrency,
            thread_name_prefix="sentinel-pdf-render",
        )
        self._global_gate = asyncio.Semaphore(max_concurrency)
        self._tenant_gates = _TenantRenderGates(tenant_max_concurrency)
        self._acquire_timeout = float(acquire_timeout_seconds)

    async def aclose(self) -> None:
        """Shut down dedicated PDF rendering thread pool cleanly."""
        with contextlib.suppress(Exception):
            await asyncio.to_thread(self._executor.shutdown, wait=True, cancel_futures=True)

    async def render_page(
        self,
        *,
        tenant_id: UUID,
        pdf_bytes: bytes,
        page_no: int,
        dpi: int = 144,
        redaction_bboxes: Sequence[ValidatedBBox] = (),
    ) -> bytes:
        """Rasterize PDF page off the event loop behind per-tenant and global gates."""
        tenant_sem = self._tenant_gates.checkout(tenant_id)
        try:
            try:
                await asyncio.wait_for(tenant_sem.acquire(), timeout=self._acquire_timeout)
            except TimeoutError:
                raise PdfRenderSaturatedError(tenant_scoped=True) from None
            try:
                try:
                    await asyncio.wait_for(
                        self._global_gate.acquire(),
                        timeout=self._acquire_timeout,
                    )
                except TimeoutError:
                    raise PdfRenderSaturatedError(tenant_scoped=False) from None
                try:
                    loop = asyncio.get_running_loop()
                    return await loop.run_in_executor(
                        self._executor,
                        functools.partial(
                            render_pdf_page_png_sync,
                            pdf_bytes=pdf_bytes,
                            page_no=page_no,
                            dpi=dpi,
                            redaction_bboxes=tuple(redaction_bboxes),
                        ),
                    )
                finally:
                    self._global_gate.release()
            finally:
                tenant_sem.release()
        finally:
            self._tenant_gates.release(tenant_id)
