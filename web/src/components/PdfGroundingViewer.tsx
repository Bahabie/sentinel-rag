"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import { ApiClientError, fetchDocumentPageBlobUrl } from "@/lib/api";
import {
  hasPiiDetokenizeRole,
  type ActiveIdentity,
  type CitationBBox,
  type GroundedCitation,
} from "@/lib/types";

export interface SelectedDocumentTarget {
  readonly id: string;
  readonly title: string;
  readonly versionNum: number | null;
  readonly pageCount: number | null;
  readonly mimeType?: string;
  readonly status?: string;
  readonly ingestionStage?: string | null;
  readonly failureCode?: string | null;
}

export interface NumberedCitation {
  readonly citation: GroundedCitation;
  readonly number: number;
}

export interface PdfGroundingViewerProps {
  readonly token: string | null;
  readonly activePersona: ActiveIdentity | null;
  readonly selectedDocument: SelectedDocumentTarget | null;
  readonly currentPage: number;
  readonly onPageChange: (pageNo: number) => void;
  readonly activeCitation: GroundedCitation | null;
  readonly activeCitationNumber: number | null;
  readonly documentCitations: readonly NumberedCitation[];
  readonly unredacted: boolean;
  readonly onToggleUnredacted: (unredacted: boolean) => void;
  readonly refreshNonce: number;
  readonly overlayEnableNonce: number;
}

interface OverlayBoxItem {
  readonly key: string;
  readonly bbox: readonly [number, number, number, number];
  readonly variant: "primary" | "supporting";
  readonly badge: string | null;
}

function formatMimeLabel(mimeType: string): string {
  switch (mimeType) {
    case "application/vnd.openxmlformats-officedocument.wordprocessingml.document":
      return "DOCX";
    case "application/vnd.openxmlformats-officedocument.presentationml.presentation":
      return "PPTX";
    case "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":
      return "XLSX";
    case "text/html":
      return "HTML";
    case "text/markdown":
    case "text/x-markdown":
      return "Markdown";
    case "text/plain":
      return "Plain Text";
    default:
      return mimeType;
  }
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
  overlayEnableNonce,
}: PdfGroundingViewerProps): React.JSX.Element {
  const [blobUrl, setBlobUrl] = useState<string | null>(null);
  const [isLoadingPage, setIsLoadingPage] = useState<boolean>(false);
  const [renderError, setRenderError] = useState<{
    status: number;
    message: string;
  } | null>(null);
  const [showOverlays, setShowOverlays] = useState<boolean>(true);
  const [dpi, setDpi] = useState<number>(150);
  const [groundingPopoverOpen, setGroundingPopoverOpen] =
    useState<boolean>(false);
  const popoverRef = useRef<HTMLDivElement | null>(null);

  const canViewUnredacted = activePersona
    ? hasPiiDetokenizeRole(activePersona.roles)
    : false;
  const effectiveUnredacted = canViewUnredacted && unredacted;
  const documentId = selectedDocument?.id ?? null;
  const docStatus = selectedDocument?.status ?? "ready";
  const docMimeType = selectedDocument?.mimeType ?? "application/pdf";
  const isPdfReady = docStatus === "ready" && docMimeType === "application/pdf";

  // Close Grounding popover whenever persona changes.
  useEffect(() => {
    setGroundingPopoverOpen(false);
  }, [activePersona?.persona_key]);

  // Ensure BBox Overlays are automatically enabled when a grounded query focuses a citation.
  useEffect(() => {
    if (overlayEnableNonce > 0) {
      setShowOverlays(true);
    }
  }, [overlayEnableNonce]);

  useEffect(() => {
    if (!groundingPopoverOpen) {
      return;
    }
    const handlePointerDown = (event: MouseEvent) => {
      if (
        popoverRef.current &&
        event.target instanceof Node &&
        !popoverRef.current.contains(event.target)
      ) {
        setGroundingPopoverOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setGroundingPopoverOpen(false);
      }
    };
    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [groundingPopoverOpen]);

  useEffect(() => {
    if (!token || !documentId || !isPdfReady) {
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
    isPdfReady,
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
    <aside className="glass-panel flex min-h-[calc(100vh-118px)] flex-col overflow-hidden rounded-2xl">
      {/* Single Overflow-Safe Header Row — Truncates Long Titles, Never Drops Controls */}
      <div className="flex items-center justify-between gap-3 border-b border-[var(--divider-subtle)] px-4 py-3 sm:px-5">
        <div className="flex min-w-0 flex-1 items-baseline gap-2.5">
          <h2
            title={selectedDocument ? selectedDocument.title : undefined}
            className="min-w-0 truncate text-sm font-semibold tracking-tight text-[var(--text-primary)]"
          >
            {selectedDocument ? selectedDocument.title : "PDF Grounding Studio"}
          </h2>
          {selectedDocument ? (
            <span className="shrink-0 whitespace-nowrap font-mono text-xs text-[var(--text-muted)]">
              Page {currentPage}
              {maxPages !== null ? `/${maxPages}` : ""}
            </span>
          ) : null}
        </div>

        {/* Shrink-Proof Monochrome Controls + Grounding Popover + RBAC-Aware PII Control */}
        <div className="flex shrink-0 items-center gap-1.5 whitespace-nowrap">
          {selectedDocument ? (
            <>
              <div className="inline-flex shrink-0 items-center whitespace-nowrap">
                <button
                  type="button"
                  disabled={!canGoPrev || isLoadingPage}
                  onClick={() => onPageChange(Math.max(1, currentPage - 1))}
                  className="icon-trigger shrink-0 whitespace-nowrap rounded-lg px-2 py-1 text-xs font-medium disabled:cursor-not-allowed disabled:opacity-35"
                >
                  Prev
                </button>
                <button
                  type="button"
                  disabled={!canGoNext || isLoadingPage}
                  onClick={() => onPageChange(currentPage + 1)}
                  className="icon-trigger shrink-0 whitespace-nowrap rounded-lg px-2 py-1 text-xs font-medium disabled:cursor-not-allowed disabled:opacity-35"
                >
                  Next
                </button>
              </div>

              <span
                className="h-4 w-px shrink-0 bg-[var(--divider-subtle)]"
                aria-hidden="true"
              />

              {/* Interactive Grounding Overlays, Legend & DPI Popover */}
              <div ref={popoverRef} className="relative shrink-0">
                <button
                  type="button"
                  aria-expanded={groundingPopoverOpen}
                  data-open={groundingPopoverOpen ? "true" : "false"}
                  onClick={() => setGroundingPopoverOpen((open) => !open)}
                  title="PDF grounding overlays, legend, and render DPI"
                  className="icon-trigger inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-2 py-1 text-xs font-medium"
                >
                  <img
                    src="/icons/grounding-pin.png"
                    alt=""
                    width={16}
                    height={16}
                    draggable={false}
                    className="h-4 w-4 shrink-0 select-none object-contain"
                  />
                  <span
                    className={`text-[11px] text-[var(--text-muted)] ${
                      showOverlays ? "font-mono" : "font-sans font-medium"
                    }`}
                  >
                    · {showOverlays ? overlayBoxes.length : "Off"}
                  </span>
                </button>

                {groundingPopoverOpen ? (
                  <div className="glass-popover absolute right-0 top-full z-30 mt-2 w-[min(92vw,320px)] whitespace-normal rounded-2xl p-4">
                    <div className="border-b border-[var(--divider-subtle)] pb-2.5">
                      <p className="text-xs font-semibold text-[var(--text-primary)]">
                        PDF Grounding &amp; Render
                      </p>
                      <p className="font-mono text-[11px] text-[var(--text-muted)]">
                        Cache-Control: private, no-store
                      </p>
                    </div>

                    <div className="mt-3 divide-y divide-[var(--divider-subtle)] text-xs">
                      <div className="flex items-center justify-between py-2">
                        <span className="text-[var(--text-primary)]">
                          [0, 1] BBox Overlays
                        </span>
                        <button
                          type="button"
                          onClick={() => setShowOverlays((prev) => !prev)}
                          className="rounded-lg border border-[var(--divider-strong)] px-2.5 py-1 font-sans text-xs font-medium tracking-normal text-[var(--text-primary)] transition hover:bg-[var(--hover-surface)]"
                        >
                          {showOverlays ? "On" : "Off"}
                        </button>
                      </div>

                      <div className="flex items-center justify-between py-2">
                        <span className="text-[var(--text-primary)]">
                          Raster Resolution
                        </span>
                        <select
                          aria-label="Raster DPI"
                          value={dpi}
                          onChange={(e) =>
                            setDpi(Number.parseInt(e.target.value, 10))
                          }
                          className="rounded-lg border border-[var(--divider-strong)] bg-[var(--input-bg)] px-2 py-1 font-mono text-xs text-[var(--text-primary)] focus:outline-none"
                        >
                          <option value={120}>120 DPI</option>
                          <option value={150}>150 DPI</option>
                          <option value={200}>200 DPI</option>
                        </select>
                      </div>

                      <div className="space-y-1.5 pt-2.5 text-[11px] text-[var(--text-muted)]">
                        <div className="flex items-center gap-2">
                          <span className="inline-block h-2.5 w-3.5 rounded-[2px] border-2 border-[#2563EB] bg-[#2563EB]/15" />
                          <span>Active Citation [0, 1] BBox</span>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="inline-block h-2.5 w-3.5 rounded-[2px] border border-dashed border-indigo-500/85 bg-indigo-500/10" />
                          <span>Supporting Span</span>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="inline-block h-2.5 w-3.5 rounded-[2px] bg-slate-950" />
                          <span>Presidio PII Mask</span>
                        </div>
                      </div>
                    </div>
                  </div>
                ) : null}
              </div>

              <span
                className="h-4 w-px shrink-0 bg-[var(--divider-subtle)]"
                aria-hidden="true"
              />
            </>
          ) : null}

          {/* PII Redaction Control: Interactive for pii_officer/admin; Recognizable Locked Indicator Otherwise */}
          {canViewUnredacted ? (
            <button
              type="button"
              disabled={!selectedDocument}
              onClick={() => onToggleUnredacted(!effectiveUnredacted)}
              title={
                effectiveUnredacted
                  ? "Click to restore default black Presidio PII masks"
                  : "Authorized PII role: click to view unredacted page (logged to AuditLog)"
              }
              className={
                effectiveUnredacted
                  ? "g-capsule g-pill-warning inline-flex shrink-0 items-center whitespace-nowrap rounded-full px-3 py-1 text-xs font-semibold"
                  : "icon-trigger inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-2.5 py-1 text-xs font-medium disabled:opacity-40"
              }
            >
              <span>
                {effectiveUnredacted ? "Unredacted (Audited)" : "PII Masked"}
              </span>
            </button>
          ) : (
            <span
              title="Requires pii_officer RBAC role"
              aria-label="PII Masked (requires pii_officer RBAC role)"
              className="inline-flex shrink-0 select-none items-center gap-1.5 whitespace-nowrap rounded-lg border border-[var(--divider-subtle)] px-2.5 py-1 text-xs font-medium text-[var(--text-muted)]"
            >
              <svg
                className="h-3 w-3 shrink-0"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <rect x="4" y="11" width="16" height="9" rx="2" />
                <path d="M8 11V7a4 4 0 0 1 8 0v4" />
              </svg>
              <span>PII Masked</span>
            </span>
          )}
        </div>
      </div>

      {/* Authenticated PDF Raster & Normalized [0, 1] BBox Canvas */}
      <div className="relative flex flex-1 items-start justify-center overflow-auto bg-[var(--pdf-stage-bg)] p-4 sm:p-5">
        {!selectedDocument ? (
          <div className="my-auto max-w-sm text-center">
            <p className="text-sm font-semibold text-[var(--text-primary)]">
              No Document Selected
            </p>
            <p className="mt-1.5 text-xs leading-relaxed text-[var(--text-muted)]">
              Click any inline [1] citation badge or choose a document from the
              Docs popover in the top bar to render its authenticated PDF page.
            </p>
          </div>
        ) : !isPdfReady ? (
          <div className="glass-popover my-auto max-w-md rounded-2xl p-5 text-center">
            <p className="text-sm font-semibold text-[var(--text-primary)]">
              {docStatus === "pending" || docStatus === "processing"
                ? `Ingestion In Progress (${selectedDocument.ingestionStage ?? docStatus})`
                : docStatus === "failed"
                  ? "Ingestion Failed"
                  : "Visual PDF Preview Unavailable"}
            </p>
            <p className="mt-2 text-xs leading-relaxed text-[var(--text-secondary)]">
              {docStatus === "pending" || docStatus === "processing"
                ? "Hatchet is running Docling parsing, local Presidio PII scrubbing, chunking, and Qdrant indexing. This view updates automatically when ready."
                : docStatus === "failed"
                  ? `Processing stopped cleanly (${selectedDocument.failureCode ?? "ingestion_failed"}). Delete this entry to retry uploading.`
                  : `Visual page rasterization applies only to PDF documents. ${formatMimeLabel(docMimeType)} documents are parsed, PII-scrubbed, and searchable in Grounded Q&A.`}
            </p>
          </div>
        ) : renderError ? (
          <div className="glass-popover my-auto max-w-md rounded-2xl p-5">
            <div className="flex items-center gap-2">
              <span className="g-capsule g-pill-danger inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-semibold">
                {renderError.status === 403
                  ? "HTTP 403 Denied"
                  : `HTTP ${renderError.status}`}
              </span>
              <span className="text-xs font-semibold text-[var(--text-primary)]">
                Zero-Trust Policy
              </span>
            </div>
            <p className="mt-2.5 text-xs leading-relaxed text-[var(--text-secondary)]">
              {renderError.message}
            </p>
            {effectiveUnredacted && renderError.status === 403 ? (
              <button
                type="button"
                onClick={() => onToggleUnredacted(false)}
                className="g-capsule g-pill-neutral mt-3 inline-flex items-center rounded-full px-3 py-1 text-xs font-medium"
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
              <div className="glass-popover absolute right-3 top-3 rounded-full px-3 py-1 font-mono text-xs text-[var(--text-secondary)]">
                Rendering Page {currentPage}…
              </div>
            ) : null}
          </div>
        ) : (
          <div className="my-auto text-xs font-medium text-[var(--text-muted)]">
            Decrypting AEAD PDF artifact and rasterizing page {currentPage}…
          </div>
        )}
      </div>
    </aside>
  );
}
