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
  const canGoNext =
    maxPages !== null ? currentPage < maxPages : currentPage < 50;

  return (
    <aside className="glass-panel flex flex-col overflow-hidden rounded-2xl">
      {/* Viewer Control Header */}
      <div className="flex flex-col gap-3 border-b border-[var(--divider-subtle)] p-4">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="glass-medallion flex h-9 w-9 shrink-0 items-center justify-center rounded-xl">
              <img
                src="/icons/grounding-pin.png"
                alt=""
                width={20}
                height={20}
                draggable={false}
                className="h-5 w-5 select-none object-contain"
              />
            </div>
            <div className="min-w-0">
              <p className="text-xs font-medium text-[var(--text-muted)]">
                Visual PDF Grounding &amp; PII Redaction Canvas
              </p>
              <h2 className="truncate text-sm font-semibold tracking-tight text-[var(--text-primary)]">
                {selectedDocument
                  ? selectedDocument.title
                  : "No Document Selected"}
              </h2>
            </div>
          </div>

          {/* Visual PII Redaction Status & Privileged Detokenization Toggle */}
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`g-capsule inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium ${
                effectiveUnredacted ? "g-pill-warning" : "g-pill-positive"
              }`}
            >
              <svg
                className="h-3.5 w-3.5 shrink-0"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              </svg>
              <span>
                {effectiveUnredacted ? "Unredacted (Audited)" : "PII Masked"}
              </span>
            </span>

            {canViewUnredacted ? (
              <button
                type="button"
                disabled={!selectedDocument}
                onClick={() => onToggleUnredacted(!effectiveUnredacted)}
                className={`g-capsule inline-flex items-center rounded-full px-3 py-1 text-xs font-semibold hover:-translate-y-[0.5px] disabled:opacity-45 ${
                  effectiveUnredacted ? "g-pill-positive" : "g-pill-warning"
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
          <div className="flex flex-wrap items-center justify-between gap-2.5 border-t border-[var(--divider-subtle)] pt-3 text-xs">
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={!canGoPrev || isLoadingPage}
                onClick={() => onPageChange(Math.max(1, currentPage - 1))}
                className="g-capsule g-pill-neutral rounded-full px-3 py-1 text-xs font-medium disabled:cursor-not-allowed disabled:opacity-40"
              >
                Prev
              </button>
              <span className="glass-well rounded-full px-3 py-1 font-mono text-xs text-[var(--text-primary)]">
                Page {currentPage}
                {maxPages !== null ? ` of ${maxPages}` : ""}
              </span>
              <button
                type="button"
                disabled={!canGoNext || isLoadingPage}
                onClick={() => onPageChange(currentPage + 1)}
                className="g-capsule g-pill-neutral rounded-full px-3 py-1 text-xs font-medium disabled:cursor-not-allowed disabled:opacity-40"
              >
                Next
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setShowOverlays((prev) => !prev)}
                className={`g-capsule rounded-full px-3 py-1 text-xs font-medium ${
                  showOverlays ? "g-pill-system" : "g-pill-neutral"
                }`}
              >
                BBox Overlays: {showOverlays ? "On" : "Off"} (
                {overlayBoxes.length})
              </button>

              <label className="glass-well inline-flex items-center gap-1.5 rounded-full px-3 py-1 font-mono text-xs text-[var(--text-muted)]">
                <span>DPI</span>
                <select
                  value={dpi}
                  onChange={(e) => setDpi(Number.parseInt(e.target.value, 10))}
                  className="bg-transparent font-mono text-xs font-medium text-[var(--text-primary)] focus:outline-none"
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

      {/* Overlay Legend (Confirmed Cobalt-Blue #2563EB Active + Dashed Indigo Supporting) */}
      {selectedDocument ? (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--divider-subtle)] px-4 py-2 text-xs text-[var(--text-muted)]">
          <div className="flex flex-wrap items-center gap-3.5">
            <span className="flex items-center gap-1.5">
              <span className="inline-block h-2.5 w-3.5 rounded-[2px] border-2 border-[#2563EB] bg-[#2563EB]/15" />
              <span>Active Citation [0, 1] BBox</span>
            </span>
            <span className="flex items-center gap-1.5">
              <span className="inline-block h-2.5 w-3.5 rounded-[2px] border border-dashed border-indigo-500/85 bg-indigo-500/10" />
              <span>Supporting Span</span>
            </span>
            <span className="flex items-center gap-1.5">
              <span className="inline-block h-2.5 w-3.5 rounded-[2px] bg-slate-950 ring-1 ring-slate-400/50" />
              <span>Presidio PII Mask</span>
            </span>
          </div>
          <span className="font-mono text-xs">
            Cache-Control: private, no-store
          </span>
        </div>
      ) : null}

      {/* Authenticated PDF Raster & Normalized [0, 1] BBox Canvas */}
      <div className="relative flex min-h-[540px] flex-1 items-start justify-center overflow-auto bg-[var(--pdf-stage-bg)] p-4">
        {!selectedDocument ? (
          <div className="glass-panel my-auto max-w-md rounded-2xl p-6 text-center">
            <div className="glass-medallion mx-auto mb-3 flex h-11 w-11 items-center justify-center rounded-2xl">
              <img
                src="/icons/grounding-pin.png"
                alt=""
                width={24}
                height={24}
                draggable={false}
                className="h-6 w-6 select-none object-contain"
              />
            </div>
            <p className="text-sm font-semibold text-[var(--text-primary)]">
              Awaiting Citation or Document Selection
            </p>
            <p className="mt-1.5 text-xs leading-relaxed text-[var(--text-muted)]">
              Click any inline [1] citation badge, select a retrieved citation
              card, or choose Inspect PDF from the Authorized Documents tab to
              render its authenticated page and [0, 1] grounding boxes.
            </p>
          </div>
        ) : renderError ? (
          <div className="glass-panel my-auto max-w-md rounded-2xl p-5">
            <div className="flex items-center gap-2">
              <span className="g-capsule g-pill-danger inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-semibold">
                {renderError.status === 403
                  ? "HTTP 403 Denied"
                  : `HTTP ${renderError.status}`}
              </span>
              <span className="text-xs font-semibold text-[var(--text-primary)]">
                Zero-Trust Authorization Policy
              </span>
            </div>
            <p className="mt-2.5 text-xs leading-relaxed text-[var(--text-secondary)]">
              {renderError.message}
            </p>
            {effectiveUnredacted && renderError.status === 403 ? (
              <button
                type="button"
                onClick={() => onToggleUnredacted(false)}
                className="g-capsule g-pill-positive mt-3.5 inline-flex items-center rounded-full px-3 py-1 text-xs font-semibold"
              >
                Return to Redacted View
              </button>
            ) : null}
          </div>
        ) : blobUrl ? (
          <div className="relative mx-auto w-full max-w-[780px]">
            {/* Zero-border wrapper so inset-0 matches the exact rendered PNG dimensions */}
            <div className="relative w-full overflow-hidden rounded-lg bg-white shadow-xl ring-1 ring-slate-900/10">
              <img
                src={blobUrl}
                alt={`${selectedDocument.title} — Page ${currentPage}`}
                draggable={false}
                className="block h-auto w-full select-none"
              />

              {/* Exact [0, 1] Normalized CitationBBox Layer — Cobalt-Blue (#2563EB) Active + Dashed Indigo Supporting */}
              <div className="pointer-events-none absolute inset-0">
                {overlayBoxes.map((item) => (
                  <div
                    key={item.key}
                    style={toNormalizedOverlayStyle(item.bbox)}
                    className={
                      item.variant === "primary"
                        ? "absolute z-20 rounded-[3px] border-2 border-[#2563EB] bg-[#2563EB]/[0.11] shadow-[0_0_0_1px_rgba(255,255,255,0.65)]"
                        : "absolute z-10 rounded-[3px] border border-dashed border-indigo-500/85 bg-indigo-500/[0.06]"
                    }
                  >
                    {item.badge ? (
                      <span
                        className={`absolute -top-5 left-0 whitespace-nowrap rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold leading-none shadow-sm ${
                          item.variant === "primary"
                            ? "bg-[#2563EB] text-white"
                            : "bg-indigo-600/90 text-white"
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
              <div className="g-capsule g-pill-system absolute right-3 top-3 rounded-full px-3 py-1 font-mono text-xs font-medium">
                Rendering Page {currentPage}…
              </div>
            ) : null}
          </div>
        ) : (
          <div className="glass-panel my-auto flex items-center gap-3 rounded-2xl px-5 py-4 text-xs font-medium text-[var(--text-secondary)]">
            <img
              src="/icons/security-lock.png"
              alt=""
              width={18}
              height={18}
              draggable={false}
              className="h-[18px] w-[18px] shrink-0 select-none object-contain"
            />
            <span>
              Decrypting AEAD PDF artifact and rasterizing page {currentPage}…
            </span>
          </div>
        )}
      </div>
    </aside>
  );
}
