"use client";

import React, { useEffect, useMemo, useState } from "react";
import { ApiClientError, fetchDocumentPageBlobUrl } from "@/lib/api";
import {
  hasPiiDetokenizeRole,
  type CitationBBox,
  type DemoPersonaBootstrapItem,
  type GroundedCitation,
} from "@/lib/types";

export interface SelectedDocumentTarget {
  readonly id: string;
  readonly title: string;
  readonly versionNum: number | null;
  readonly pageCount: number | null;
}

export interface NumberedCitation {
  readonly citation: GroundedCitation;
  readonly number: number;
}

export interface PdfGroundingViewerProps {
  readonly token: string | null;
  readonly activePersona: DemoPersonaBootstrapItem | null;
  readonly selectedDocument: SelectedDocumentTarget | null;
  readonly currentPage: number;
  readonly onPageChange: (pageNo: number) => void;
  readonly activeCitation: GroundedCitation | null;
  readonly activeCitationNumber: number | null;
  readonly documentCitations: readonly NumberedCitation[];
  readonly unredacted: boolean;
  readonly onToggleUnredacted: (unredacted: boolean) => void;
  readonly refreshNonce: number;
}

interface OverlayBoxItem {
  readonly key: string;
  readonly bbox: readonly [number, number, number, number];
  readonly variant: "primary" | "supporting";
  readonly badge: string | null;
}

function toNormalizedOverlayStyle(
  bbox: readonly [number, number, number, number],
): React.CSSProperties {
  const [l, t, r, b] = bbox;
  const clampedL = Math.max(0, Math.min(1, l));
  const clampedT = Math.max(0, Math.min(1, t));
  const clampedR = Math.max(clampedL, Math.min(1, r));
  const clampedB = Math.max(clampedT, Math.min(1, b));
  return {
    left: `${clampedL * 100}%`,
    top: `${clampedT * 100}%`,
    width: `${(clampedR - clampedL) * 100}%`,
    height: `${(clampedB - clampedT) * 100}%`,
  };
}

export function PdfGroundingViewer({
  token,
  activePersona,
  selectedDocument,
  currentPage,
  onPageChange,
  activeCitation,
  activeCitationNumber,
  documentCitations,
  unredacted,
  onToggleUnredacted,
  refreshNonce,
}: PdfGroundingViewerProps): React.JSX.Element {
  const [blobUrl, setBlobUrl] = useState<string | null>(null);
  const [isLoadingPage, setIsLoadingPage] = useState<boolean>(false);
  const [renderError, setRenderError] = useState<{
    status: number;
    message: string;
  } | null>(null);
  const [showOverlays, setShowOverlays] = useState<boolean>(true);
  const [dpi, setDpi] = useState<number>(150);

  const canViewUnredacted = activePersona
    ? hasPiiDetokenizeRole(activePersona.roles)
    : false;
  const effectiveUnredacted = canViewUnredacted && unredacted;
  const documentId = selectedDocument?.id ?? null;

  useEffect(() => {
    if (!token || !documentId) {
      setBlobUrl(null);
      setRenderError(null);
      setIsLoadingPage(false);
      return;
    }

    const controller = new AbortController();
    let allocatedUrl: string | null = null;

    setIsLoadingPage(true);
    setRenderError(null);

    fetchDocumentPageBlobUrl(token, documentId, currentPage, {
      dpi,
      unredacted: effectiveUnredacted,
      signal: controller.signal,
    })
      .then((objectUrl) => {
        allocatedUrl = objectUrl;
        setBlobUrl(objectUrl);
        setIsLoadingPage(false);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) {
          return;
        }
        setBlobUrl(null);
        setIsLoadingPage(false);
        if (err instanceof ApiClientError) {
          setRenderError({
            status: err.status,
            message: err.message,
          });
        } else {
          setRenderError({
            status: 503,
            message: "Unable to render authorized PDF page.",
          });
        }
      });

    return () => {
      controller.abort();
      if (allocatedUrl !== null) {
        URL.revokeObjectURL(allocatedUrl);
        allocatedUrl = null;
      }
    };
  }, [
    token,
    documentId,
    currentPage,
    dpi,
    effectiveUnredacted,
    refreshNonce,
  ]);

  // Build normalized [0, 1] overlays distinguishing active citation vs supporting spans.
  const overlayBoxes: readonly OverlayBoxItem[] = useMemo(() => {
    if (!selectedDocument || !showOverlays) {
      return [];
    }
    const items: OverlayBoxItem[] = [];

    if (activeCitation && activeCitation.document_id === selectedDocument.id) {
      const primarySpan = activeCitation.supporting_spans.find(
        (span) => span.child_chunk_id === activeCitation.child_chunk_id,
      );
      const primaryBBoxes: readonly CitationBBox[] =
        primarySpan && primarySpan.bboxes.length > 0
          ? primarySpan.bboxes
          : activeCitation.bboxes;

      let taggedPrimary = false;
      primaryBBoxes.forEach((box, boxIdx) => {
        if (box.page_no === currentPage) {
          items.push({
            key: `primary-${activeCitation.child_chunk_id}-${boxIdx}`,
            bbox: box.bbox,
            variant: "primary",
            badge:
              !taggedPrimary && activeCitationNumber !== null
                ? `[${activeCitationNumber}] ACTIVE`
                : null,
          });
          taggedPrimary = true;
        }
      });

      // Sibling supporting spans sharing the same parent chunk
      activeCitation.supporting_spans.forEach((span) => {
        if (span.child_chunk_id === activeCitation.child_chunk_id) {
          return;
        }
        let taggedSpan = false;
        span.bboxes.forEach((box, boxIdx) => {
          if (box.page_no === currentPage) {
            items.push({
              key: `sibling-${span.child_chunk_id}-${boxIdx}`,
              bbox: box.bbox,
              variant: "supporting",
              badge: !taggedSpan ? "SUPPORTING SPAN" : null,
            });
            taggedSpan = true;
          }
        });
      });
    }

    // Other retrieved citations on this same document and page
    documentCitations.forEach(({ citation, number }) => {
      if (
        activeCitation &&
        citation.parent_chunk_id === activeCitation.parent_chunk_id &&
        citation.child_chunk_id === activeCitation.child_chunk_id
      ) {
        return;
      }
      let taggedSecondary = false;
      citation.bboxes.forEach((box, boxIdx) => {
        if (box.page_no === currentPage) {
          items.push({
            key: `other-${citation.child_chunk_id}-${boxIdx}`,
            bbox: box.bbox,
            variant: "supporting",
            badge: !taggedSecondary ? `[${number}]` : null,
          });
          taggedSecondary = true;
        }
      });
    });

    return items;
  }, [
    selectedDocument,
    showOverlays,
    activeCitation,
    activeCitationNumber,
    documentCitations,
    currentPage,
  ]);

  const maxPages = selectedDocument?.pageCount ?? null;
  const canGoPrev = currentPage > 1;
  const canGoNext = maxPages !== null ? currentPage < maxPages : currentPage < 50;

  return (
    <aside className="flex flex-col border border-slate-800 bg-[#0d1320]">
      {/* Viewer Control Header */}
      <div className="flex flex-col gap-2.5 border-b border-slate-800 bg-[#090d16] p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0">
            <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
              Visual PDF Grounding &amp; PII Redaction Canvas
            </span>
            <h2 className="truncate text-sm font-semibold text-slate-100">
              {selectedDocument
                ? selectedDocument.title
                : "No Document Selected"}
            </h2>
          </div>

          {/* Visual PII Redaction Status & Privileged Detokenization Toggle */}
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase ${
                effectiveUnredacted
                  ? "border-amber-400 bg-amber-950/60 text-amber-200"
                  : "border-emerald-500/50 bg-emerald-950/40 text-emerald-300"
              }`}
            >
              {effectiveUnredacted
                ? "Unredacted (Audited)"
                : "Redacted by Default"}
            </span>

            {canViewUnredacted ? (
              <button
                type="button"
                disabled={!selectedDocument}
                onClick={() => onToggleUnredacted(!effectiveUnredacted)}
                className={`border px-2.5 py-1 font-mono text-[11px] uppercase transition disabled:opacity-40 ${
                  effectiveUnredacted
                    ? "border-amber-400 bg-amber-400 text-slate-950 font-semibold"
                    : "border-amber-500/60 bg-amber-950/30 text-amber-200 hover:bg-amber-900/40"
                }`}
              >
                {effectiveUnredacted
                  ? "Restore Black PII Mask"
                  : "View Unredacted (Audited)"}
              </button>
            ) : null}
          </div>
        </div>

        {/* Page Navigation, BBox Toggle & DPI Selector */}
        {selectedDocument ? (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/90 pt-2.5 font-mono text-xs">
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={!canGoPrev || isLoadingPage}
                onClick={() => onPageChange(Math.max(1, currentPage - 1))}
                className="border border-slate-700 bg-slate-900 px-2.5 py-1 text-slate-200 transition hover:border-slate-500 disabled:cursor-not-allowed disabled:opacity-40"
              >
                Prev
              </button>
              <span className="border border-slate-800 bg-[#0d1320] px-2.5 py-1 text-slate-200">
                Page {currentPage}
                {maxPages !== null ? ` of ${maxPages}` : ""}
              </span>
              <button
                type="button"
                disabled={!canGoNext || isLoadingPage}
                onClick={() => onPageChange(currentPage + 1)}
                className="border border-slate-700 bg-slate-900 px-2.5 py-1 text-slate-200 transition hover:border-slate-500 disabled:cursor-not-allowed disabled:opacity-40"
              >
                Next
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setShowOverlays((prev) => !prev)}
                className={`border px-2 py-1 text-[11px] transition ${
                  showOverlays
                    ? "border-amber-400/70 bg-amber-400/15 text-amber-200"
                    : "border-slate-700 bg-slate-900 text-slate-400"
                }`}
              >
                BBox Overlays: {showOverlays ? "ON" : "OFF"} (
                {overlayBoxes.length})
              </button>

              <label className="flex items-center gap-1.5 text-[11px] text-slate-400">
                <span>DPI</span>
                <select
                  value={dpi}
                  onChange={(e) => setDpi(Number.parseInt(e.target.value, 10))}
                  className="border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[11px] text-slate-200 focus:border-amber-400 focus:outline-none"
                >
                  <option value={120}>120</option>
                  <option value={150}>150</option>
                  <option value={200}>200</option>
                </select>
              </label>
            </div>
          </div>
        ) : null}
      </div>

      {/* Overlay Legend */}
      {selectedDocument ? (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-[#0b101b] px-3.5 py-1.5 font-mono text-[10px] text-slate-400">
          <div className="flex flex-wrap items-center gap-3">
            <span className="flex items-center gap-1.5">
              <span className="inline-block h-2.5 w-3.5 border-2 border-amber-400 bg-amber-400/25" />
              <span>Active Citation [0,1] BBox</span>
            </span>
            <span className="flex items-center gap-1.5">
              <span className="inline-block h-2.5 w-3.5 border border-dashed border-amber-300/80 bg-amber-300/10" />
              <span>Supporting Span</span>
            </span>
            <span className="flex items-center gap-1.5">
              <span className="inline-block h-2.5 w-3.5 bg-black ring-1 ring-slate-600" />
              <span>Presidio PII Mask</span>
            </span>
          </div>
          <span>Cache-Control: private, no-store</span>
        </div>
      ) : null}

      {/* Authenticated PDF Raster & Normalized [0, 1] BBox Canvas */}
      <div className="relative flex min-h-[540px] flex-1 items-start justify-center overflow-auto bg-[#070a11] p-4">
        {!selectedDocument ? (
          <div className="my-auto max-w-md border border-slate-800 bg-[#0d1320] p-6 text-center">
            <p className="font-mono text-xs font-semibold uppercase tracking-wider text-slate-300">
              Awaiting Citation or Document Selection
            </p>
            <p className="mt-2 text-xs leading-relaxed text-slate-400">
              Click any inline [1] citation chip, select a retrieved citation
              card, or choose Inspect PDF from the Authorized Documents tab to
              render its authenticated page and [0, 1] grounding boxes.
            </p>
          </div>
        ) : renderError ? (
          <div className="my-auto max-w-md border border-rose-500/60 bg-rose-950/25 p-5">
            <p className="font-mono text-xs font-semibold uppercase tracking-wider text-rose-300">
              {renderError.status === 403
                ? "HTTP 403 | Zero-Trust Authorization Denied"
                : `HTTP ${renderError.status} | Page Render Blocked`}
            </p>
            <p className="mt-2 text-xs leading-relaxed text-slate-200">
              {renderError.message}
            </p>
            {effectiveUnredacted && renderError.status === 403 ? (
              <button
                type="button"
                onClick={() => onToggleUnredacted(false)}
                className="mt-3 border border-amber-400 bg-amber-400/15 px-3 py-1 font-mono text-xs text-amber-200 hover:bg-amber-400/25"
              >
                Return to Redacted View
              </button>
            ) : null}
          </div>
        ) : blobUrl ? (
          <div className="relative mx-auto w-full max-w-[780px]">
            {/* Zero-border wrapper so inset-0 matches the exact rendered PNG dimensions */}
            <div className="relative w-full overflow-hidden bg-white ring-1 ring-slate-700">
              <img
                src={blobUrl}
                alt={`${selectedDocument.title} — Page ${currentPage}`}
                draggable={false}
                className="block h-auto w-full select-none"
              />

              {/* Exact [0, 1] Normalized CitationBBox Layer */}
              <div className="pointer-events-none absolute inset-0">
                {overlayBoxes.map((item) => (
                  <div
                    key={item.key}
                    style={toNormalizedOverlayStyle(item.bbox)}
                    className={
                      item.variant === "primary"
                        ? "absolute z-20 border-2 border-amber-500 bg-amber-400/20 shadow-[0_0_0_1px_rgba(9,13,22,0.75)]"
                        : "absolute z-10 border border-dashed border-amber-500/80 bg-amber-300/12"
                    }
                  >
                    {item.badge ? (
                      <span
                        className={`absolute -top-5 left-0 whitespace-nowrap px-1 py-0.5 font-mono text-[9px] font-semibold leading-none ${
                          item.variant === "primary"
                            ? "bg-amber-400 text-slate-950"
                            : "bg-slate-900/90 text-amber-300"
                        }`}
                      >
                        {item.badge}
                      </span>
                    ) : null}
                  </div>
                ))}
              </div>
            </div>

            {isLoadingPage ? (
              <div className="absolute right-2 top-2 border border-slate-700 bg-slate-950/90 px-2.5 py-1 font-mono text-[11px] text-amber-300">
                Rendering Page {currentPage}...
              </div>
            ) : null}
          </div>
        ) : (
          <div className="my-auto border border-slate-800 bg-[#0d1320] px-5 py-4 font-mono text-xs text-slate-300">
            Decrypting AEAD PDF artifact and rasterizing page {currentPage}...
          </div>
        )}
      </div>
    </aside>
  );
}
