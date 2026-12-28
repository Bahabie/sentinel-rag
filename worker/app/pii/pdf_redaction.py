"""Fail-closed sub-span PDF visual redaction BBox resolver using pypdfium2 text search."""

from __future__ import annotations

import contextlib
import threading
import unicodedata
from collections.abc import Sequence
from typing import Any

import pypdfium2 as pdfium

from worker.app.parsers.types import NormalizedBBox, ParsedElement

# Native PDFium (pypdfium2) is not thread-safe across concurrent document/textpage operations.
_PDFIUM_TEXT_LOCK = threading.Lock()
_ELEMENT_BBOX_TOLERANCE = 0.015


def _boxes_intersect_with_tolerance(
    candidate: NormalizedBBox,
    container: NormalizedBBox,
    *,
    tolerance: float = _ELEMENT_BBOX_TOLERANCE,
) -> bool:
    if candidate.page_no != container.page_no:
        return False
    return not (
        candidate.r < container.l - tolerance
        or candidate.l > container.r + tolerance
        or candidate.b < container.t - tolerance
        or candidate.t > container.b + tolerance
    )


def _normalize_query(span_text: str) -> str:
    return " ".join(unicodedata.normalize("NFC", span_text).split())


def _rect_to_normalized_bbox(
    *,
    page_no: int,
    rect: tuple[float, float, float, float],
    page_width: float,
    page_height: float,
) -> NormalizedBBox | None:
    if page_width <= 0.0 or page_height <= 0.0:
        return None
    x0, y0, x1, y1 = rect
    raw_l = min(float(x0), float(x1)) / page_width
    raw_r = max(float(x0), float(x1)) / page_width
    raw_t = (page_height - max(float(y0), float(y1))) / page_height
    raw_b = (page_height - min(float(y0), float(y1))) / page_height

    norm_l = round(min(max(raw_l, 0.0), 1.0), 6)
    norm_r = round(min(max(raw_r, norm_l), 1.0), 6)
    norm_t = round(min(max(raw_t, 0.0), 1.0), 6)
    norm_b = round(min(max(raw_b, norm_t), 1.0), 6)
    if norm_r <= norm_l or norm_b <= norm_t:
        return None
    return NormalizedBBox(
        page_no=page_no,
        l=norm_l,
        t=norm_t,
        r=norm_r,
        b=norm_b,
    )


def _close_quietly(handle: Any) -> None:
    close_fn = getattr(handle, "close", None)
    if callable(close_fn):
        with contextlib.suppress(Exception):
            close_fn()


def resolve_pdf_redaction_bboxes(
    *,
    pdf_bytes: bytes,
    elements: Sequence[ParsedElement],
    element_redacted_spans: Sequence[tuple[int, tuple[str, ...]]],
    fallback_bboxes: Sequence[NormalizedBBox],
) -> tuple[NormalizedBBox, ...]:
    """Tighten PII visual masks to sub-span PDFium rects with per-element fail-closed fallback."""
    if not element_redacted_spans:
        return ()
    if not pdf_bytes or b"%PDF-" not in pdf_bytes[:1024]:
        return tuple(fallback_bboxes)

    resolved: list[NormalizedBBox] = []
    seen: set[NormalizedBBox] = set()

    def _add_boxes(boxes: Sequence[NormalizedBBox]) -> None:
        for box in boxes:
            if box not in seen:
                seen.add(box)
                resolved.append(box)

    with _PDFIUM_TEXT_LOCK:
        pdf_doc: Any = None
        page_cache: dict[int, tuple[Any, Any, float, float] | None] = {}
        try:
            try:
                pdf_doc = pdfium.PdfDocument(pdf_bytes)
            except Exception:
                return tuple(fallback_bboxes)

            total_pages = len(pdf_doc)

            def _get_page_text_handle(
                page_no: int,
            ) -> tuple[Any, Any, float, float] | None:
                if page_no in page_cache:
                    return page_cache[page_no]
                if page_no < 1 or page_no > total_pages:
                    page_cache[page_no] = None
                    return None
                page: Any = None
                textpage: Any = None
                try:
                    page = pdf_doc[page_no - 1]
                    page_w, page_h = page.get_size()
                    textpage = page.get_textpage()
                    entry = (page, textpage, float(page_w), float(page_h))
                    page_cache[page_no] = entry
                    return entry
                except Exception:
                    _close_quietly(textpage)
                    _close_quietly(page)
                    page_cache[page_no] = None
                    return None

            for el_idx, matched_spans in element_redacted_spans:
                if el_idx < 0 or el_idx >= len(elements):
                    continue
                el_boxes = elements[el_idx].bboxes
                if not el_boxes:
                    continue
                if not matched_spans:
                    _add_boxes(el_boxes)
                    continue

                el_pages = sorted({box.page_no for box in el_boxes})
                element_tight_boxes: list[NormalizedBBox] = []
                all_spans_matched = True

                for raw_span in matched_spans:
                    query = _normalize_query(raw_span)
                    if not query:
                        all_spans_matched = False
                        break

                    span_hits: list[NormalizedBBox] = []
                    for page_no in el_pages:
                        handle = _get_page_text_handle(page_no)
                        if handle is None:
                            continue
                        _page, textpage, page_w, page_h = handle
                        page_containers = [b for b in el_boxes if b.page_no == page_no]
                        searcher: Any = None
                        try:
                            searcher = textpage.search(
                                query,
                                match_case=False,
                                match_whole_word=False,
                            )
                            while (hit := searcher.get_next()) is not None:
                                char_idx, char_count = hit
                                rect_count = textpage.count_rects(char_idx, char_count)
                                for rect_i in range(rect_count):
                                    rect = textpage.get_rect(rect_i)
                                    norm_box = _rect_to_normalized_bbox(
                                        page_no=page_no,
                                        rect=rect,
                                        page_width=page_w,
                                        page_height=page_h,
                                    )
                                    if norm_box is not None and any(
                                        _boxes_intersect_with_tolerance(norm_box, container)
                                        for container in page_containers
                                    ):
                                        span_hits.append(norm_box)
                        except Exception:
                            all_spans_matched = False
                            break
                        finally:
                            _close_quietly(searcher)

                    if not span_hits:
                        all_spans_matched = False
                        break
                    element_tight_boxes.extend(span_hits)

                if all_spans_matched and element_tight_boxes:
                    _add_boxes(element_tight_boxes)
                else:
                    # Fail closed: preserve full element bbox if any PII span could not be located.
                    _add_boxes(el_boxes)
        finally:
            for cached in page_cache.values():
                if cached is not None:
                    page, textpage, _, _ = cached
                    _close_quietly(textpage)
                    _close_quietly(page)
            _close_quietly(pdf_doc)

    resolved.sort(key=lambda b: (b.page_no, b.t, b.l, b.b, b.r))
    return tuple(resolved)
