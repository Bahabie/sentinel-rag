"use client";

import React, { useState } from "react";
import { parseAnswerSegments } from "@/lib/api";
import {
  DEMO_PROBE_SCENARIOS,
  type AnswerResponse,
  type CitationMapEntry,
  type DemoPersonaBootstrapItem,
  type DocumentRead,
  type GroundedCitation,
} from "@/lib/types";

export interface QueryAndCorpusPaneProps {
  readonly activePersona: DemoPersonaBootstrapItem | null;
  readonly queryText: string;
  readonly onQueryTextChange: (value: string) => void;
  readonly onSubmitQuery: (overrideQuery?: string) => void;
  readonly isSubmitting: boolean;
  readonly sessionEnabled: boolean;
  readonly onToggleSessionEnabled: (enabled: boolean) => void;
  readonly sessionId: string;
  readonly sessionTurnCount: number;
  readonly onResetSession: () => void;
  readonly useCache: boolean;
  readonly onToggleUseCache: (enabled: boolean) => void;
  readonly answerResponse: AnswerResponse | null;
  readonly answerError: string | null;
  readonly activeCitationIndex: number | null;
  readonly onSelectCitation: (
    citationIndex: number,
    explicitPageNo?: number | null,
  ) => void;
  readonly documents: readonly DocumentRead[];
  readonly documentsLoading: boolean;
  readonly documentsError: string | null;
  readonly onRefreshDocuments: () => void;
  readonly selectedDocumentId: string | null;
  readonly onInspectDocument: (doc: DocumentRead) => void;
}

function resolveCitationArrayIndex(
  citations: readonly GroundedCitation[],
  mapEntry: CitationMapEntry | undefined,
  fallbackOneBased: number,
): number {
  if (mapEntry) {
    const exactMatch = citations.findIndex(
      (c) =>
        c.child_chunk_id === mapEntry.child_chunk_id &&
        c.document_id === mapEntry.document_id,
    );
    if (exactMatch !== -1) {
      return exactMatch;
    }
    const mappedIdx = mapEntry.citation_index - 1;
    if (mappedIdx >= 0 && mappedIdx < citations.length) {
      return mappedIdx;
    }
  }
  const directIdx = fallbackOneBased - 1;
  if (directIdx >= 0 && directIdx < citations.length) {
    return directIdx;
  }
  return -1;
}

export function QueryAndCorpusPane({
  activePersona,
  queryText,
  onQueryTextChange,
  onSubmitQuery,
  isSubmitting,
  sessionEnabled,
  onToggleSessionEnabled,
  sessionId,
  sessionTurnCount,
  onResetSession,
  useCache,
  onToggleUseCache,
  answerResponse,
  answerError,
  activeCitationIndex,
  onSelectCitation,
  documents,
  documentsLoading,
  documentsError,
  onRefreshDocuments,
  selectedDocumentId,
  onInspectDocument,
}: QueryAndCorpusPaneProps): React.JSX.Element {
  const [activeTab, setActiveTab] = useState<"citations" | "documents">(
    "citations",
  );
  const [expandedChunks, setExpandedChunks] = useState<Record<string, boolean>>(
    {},
  );

  const toggleChunkExpanded = (key: string) => {
    setExpandedChunks((prev) => ({
      ...prev,
      [key]: !prev[key],
    }));
  };

  const handleFormSubmit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    onSubmitQuery();
  };

  const handleKeyDown = (event: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
      event.preventDefault();
      onSubmitQuery();
    }
  };

  const citations = answerResponse?.citations ?? [];
  const answerSegments = answerResponse
    ? parseAnswerSegments(answerResponse.answer)
    : [];

  return (
    <section className="flex flex-col gap-4">
      {/* Quick-Probe Scenarios Tailored to seed_demo.py */}
      <div className="border border-slate-800 bg-[#0d1320] p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/90 pb-2">
          <span className="font-mono text-xs font-semibold uppercase tracking-wider text-slate-200">
            Verification Scenarios (Seeded Corpus Probes)
          </span>
          <span className="font-mono text-[11px] text-slate-400">
            Select a probe to execute live retrieval
          </span>
        </div>
        <div className="mt-2.5 grid grid-cols-1 gap-2 sm:grid-cols-2">
          {DEMO_PROBE_SCENARIOS.map((scenario) => (
            <button
              key={scenario.id}
              type="button"
              disabled={!activePersona || isSubmitting}
              onClick={() => {
                onQueryTextChange(scenario.query);
                setActiveTab("citations");
                onSubmitQuery(scenario.query);
              }}
              className="group flex flex-col items-start gap-1 border border-slate-800 bg-[#090d16] p-2.5 text-left transition hover:border-amber-400/70 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <div className="flex w-full items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-100 group-hover:text-amber-300">
                  {scenario.label}
                </span>
                <span className="border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                  {scenario.tag}
                </span>
              </div>
              <span className="line-clamp-2 text-[11px] leading-snug text-slate-400">
                {scenario.note}
              </span>
            </button>
          ))}
        </div>
      </div>

      {/* Query Composer, Session Memory & Semantic Cache Controls */}
      <form
        onSubmit={handleFormSubmit}
        className="border border-slate-800 bg-[#0d1320] p-3.5"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/90 pb-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => onToggleSessionEnabled(!sessionEnabled)}
              className={`border px-2.5 py-1 font-mono text-[11px] uppercase transition ${
                sessionEnabled
                  ? "border-cyan-500/60 bg-cyan-950/50 text-cyan-200"
                  : "border-slate-700 bg-slate-900 text-slate-400 hover:text-slate-200"
              }`}
            >
              Session Memory: {sessionEnabled ? "ON" : "OFF"}
            </button>

            {sessionEnabled ? (
              <>
                <span className="border border-slate-800 bg-[#090d16] px-2 py-1 font-mono text-[11px] text-slate-300">
                  {sessionId
                    ? `ID: ${sessionId.slice(0, 8)} (${sessionTurnCount} ${
                        sessionTurnCount === 1 ? "turn" : "turns"
                      })`
                    : "ID: initializing"}
                </span>
                <button
                  type="button"
                  onClick={onResetSession}
                  className="border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-[11px] text-slate-300 transition hover:border-amber-400/70 hover:text-amber-200"
                >
                  New Session
                </button>
              </>
            ) : null}
          </div>

          <button
            type="button"
            onClick={() => onToggleUseCache(!useCache)}
            className={`border px-2.5 py-1 font-mono text-[11px] uppercase transition ${
              useCache
                ? "border-emerald-500/50 bg-emerald-950/40 text-emerald-300"
                : "border-slate-700 bg-slate-900 text-slate-400 hover:text-slate-200"
            }`}
          >
            Semantic Cache: {useCache ? "ON" : "OFF"}
          </button>
        </div>

        <div className="mt-3">
          <label
            htmlFor="grounded-query-input"
            className="mb-1.5 flex items-center justify-between font-mono text-[11px] uppercase tracking-wider text-slate-400"
          >
            <span>Grounded Answer Query (POST /api/v1/answer)</span>
            <span>Cmd/Ctrl + Enter</span>
          </label>
          <textarea
            id="grounded-query-input"
            rows={3}
            maxLength={4096}
            value={queryText}
            onChange={(e) => onQueryTextChange(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder={
              activePersona
                ? `Ask a grounded question as ${activePersona.user_id} (${activePersona.tenant_name})...`
                : "Waiting for demo persona bootstrap..."
            }
            disabled={!activePersona || isSubmitting}
            className="w-full resize-y border border-slate-700 bg-[#090d16] p-2.5 text-sm text-slate-100 placeholder-slate-500 focus:border-amber-400 focus:outline-none disabled:opacity-50"
          />
        </div>

        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2">
          <span className="font-mono text-[11px] text-slate-400">
            {sessionEnabled && sessionTurnCount > 0
              ? "Follow-up turn: shared @acl_scope_hash cache auto-bypassed"
              : "Pipeline: Qdrant RRF -> OpenFGA BatchCheck -> FORCE RLS -> ONNX Rerank -> Spotlighting"}
          </span>
          <button
            type="submit"
            disabled={!activePersona || isSubmitting || !queryText.trim()}
            className="border border-amber-400 bg-amber-400/15 px-4 py-1.5 font-mono text-xs font-semibold uppercase tracking-wider text-amber-200 transition hover:bg-amber-400/25 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {isSubmitting ? "Synthesizing..." : "Execute Query"}
          </button>
        </div>
      </form>

      {/* API Error Alert */}
      {answerError ? (
        <div
          role="alert"
          className="border border-rose-500/60 bg-rose-950/30 p-3 font-mono text-xs text-rose-200"
        >
          <span className="font-semibold uppercase">Request Rejected: </span>
          <span>{answerError}</span>
        </div>
      ) : null}

      {/* Synthesized Grounded Answer + Monospace Security Telemetry */}
      {answerResponse ? (
        <div className="border border-slate-800 bg-[#0d1320]">
          {/* Telemetry Header */}
          <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 bg-[#090d16] px-3.5 py-2 font-mono text-[11px]">
            <span
              className={`border px-1.5 py-0.5 ${
                answerResponse.cache_hit
                  ? "border-emerald-500/50 bg-emerald-950/50 text-emerald-300"
                  : "border-slate-700 bg-slate-900 text-slate-300"
              }`}
            >
              CACHE_HIT: {answerResponse.cache_hit ? "TRUE" : "FALSE"}
            </span>
            <span className="border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-slate-300">
              ACL_SCOPE: {answerResponse.acl_scope_hash_prefix ?? "BYPASSED"}
            </span>
            <span
              className={`border px-1.5 py-0.5 ${
                answerResponse.spotlighting_applied
                  ? "border-cyan-500/50 bg-cyan-950/50 text-cyan-200"
                  : "border-slate-700 bg-slate-900 text-slate-400"
              }`}
            >
              SPOTLIGHTING:{" "}
              {answerResponse.spotlighting_applied ? "ACTIVE" : "NONE"}
            </span>
            <span className="border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-slate-300">
              MODEL: {answerResponse.synthesizer_model}
            </span>
          </div>

          {/* Confidence / Authorization Refusal Banner */}
          {answerResponse.confidence_refused ? (
            <div className="border-b border-amber-500/40 bg-amber-950/25 px-3.5 py-2.5">
              <p className="font-mono text-xs font-semibold uppercase tracking-wider text-amber-300">
                Fail-Closed Grounding Refusal (Zero Existence Oracle)
              </p>
              <p className="mt-0.5 text-xs text-slate-300">
                No retrieved evidence passed OpenFGA BatchCheck, PostgreSQL
                FORCE RLS, and the cross-encoder confidence threshold for this
                tenant identity.
              </p>
            </div>
          ) : null}

          {/* Grounded Answer Body with Clickable [1], [2] Citation Chips */}
          <div className="p-3.5">
            <div className="whitespace-pre-wrap text-sm leading-relaxed text-slate-100">
              {answerSegments.map((segment, segIdx) => {
                if (segment.kind === "text") {
                  return (
                    <React.Fragment key={segIdx}>{segment.text}</React.Fragment>
                  );
                }
                const mappedEntry =
                  answerResponse.citation_map[segment.indexKey];
                const numericIdx = Number.parseInt(segment.indexKey, 10);
                const resolvedArrayIdx = resolveCitationArrayIndex(
                  citations,
                  mappedEntry,
                  numericIdx,
                );
                const isClickable = resolvedArrayIdx !== -1;
                const isSelected =
                  isClickable && activeCitationIndex === resolvedArrayIdx;

                return (
                  <button
                    key={segIdx}
                    type="button"
                    disabled={!isClickable}
                    title={
                      mappedEntry
                        ? `${mappedEntry.document_title}${
                            mappedEntry.page_no !== null
                              ? ` (Page ${mappedEntry.page_no})`
                              : ""
                          }`
                        : `Citation ${segment.label}`
                    }
                    onClick={() => {
                      if (isClickable) {
                        setActiveTab("citations");
                        onSelectCitation(
                          resolvedArrayIdx,
                          mappedEntry?.page_no ?? null,
                        );
                      }
                    }}
                    className={`mx-0.5 inline-flex items-center border px-1.5 py-0 font-mono text-xs font-semibold transition ${
                      isSelected
                        ? "border-amber-300 bg-amber-400 text-slate-950"
                        : isClickable
                          ? "border-amber-400/70 bg-amber-400/15 text-amber-300 hover:bg-amber-400/30"
                          : "border-slate-700 bg-slate-800 text-slate-400"
                    }`}
                  >
                    {segment.label}
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      ) : null}

      {/* Evidence Citations & Live Authorized Documents Inspector */}
      <div className="border border-slate-800 bg-[#0d1320]">
        <div className="flex items-center justify-between border-b border-slate-800 bg-[#090d16] px-2">
          <div className="flex">
            <button
              type="button"
              onClick={() => setActiveTab("citations")}
              className={`border-b-2 px-3 py-2.5 font-mono text-xs uppercase tracking-wider transition ${
                activeTab === "citations"
                  ? "border-amber-400 text-amber-300"
                  : "border-transparent text-slate-400 hover:text-slate-200"
              }`}
            >
              Citations ({citations.length})
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("documents")}
              className={`border-b-2 px-3 py-2.5 font-mono text-xs uppercase tracking-wider transition ${
                activeTab === "documents"
                  ? "border-amber-400 text-amber-300"
                  : "border-transparent text-slate-400 hover:text-slate-200"
              }`}
            >
              Authorized Documents ({documents.length})
            </button>
          </div>

          {activeTab === "documents" ? (
            <button
              type="button"
              onClick={onRefreshDocuments}
              disabled={documentsLoading || !activePersona}
              className="mr-1.5 border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-[11px] text-slate-300 transition hover:border-slate-500 disabled:opacity-50"
            >
              {documentsLoading ? "Syncing..." : "Refresh List"}
            </button>
          ) : null}
        </div>

        {activeTab === "citations" ? (
          <div className="divide-y divide-slate-800/80">
            {citations.length === 0 ? (
              <div className="p-5 text-center font-mono text-xs text-slate-400">
                {answerResponse
                  ? "Zero authorized citations returned for the last query."
                  : "Execute a grounded query or verification scenario to inspect citations and PDF coordinates."}
              </div>
            ) : (
              citations.map((citation, idx) => {
                const oneBased = idx + 1;
                const chunkKey = `${citation.parent_chunk_id}:${citation.child_chunk_id}`;
                const isExpanded = Boolean(expandedChunks[chunkKey]);
                const isActive = activeCitationIndex === idx;
                const isReferencedInAnswer = Boolean(
                  answerResponse?.citation_map[String(oneBased)],
                );

                return (
                  <div
                    key={chunkKey}
                    className={`p-3.5 transition ${
                      isActive
                        ? "bg-amber-400/[0.06]"
                        : "hover:bg-slate-900/50"
                    }`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() =>
                            onSelectCitation(idx, citation.page_no)
                          }
                          className={`border px-1.5 py-0.5 font-mono text-xs font-semibold ${
                            isActive
                              ? "border-amber-300 bg-amber-400 text-slate-950"
                              : "border-amber-400/60 bg-amber-400/15 text-amber-300 hover:bg-amber-400/25"
                          }`}
                        >
                          [{oneBased}]
                        </button>
                        <span className="text-xs font-semibold text-slate-100">
                          {citation.document_title}
                        </span>
                        <span className="border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                          v{citation.version_num}
                        </span>
                        {citation.page_no !== null ? (
                          <span className="border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-amber-200">
                            PAGE {citation.page_no}
                          </span>
                        ) : null}
                        <span className="border border-slate-800 bg-[#090d16] px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                          SCORE {citation.rerank_score.toFixed(3)}
                        </span>
                        {isReferencedInAnswer ? (
                          <span className="border border-cyan-500/40 bg-cyan-950/40 px-1.5 py-0.5 font-mono text-[10px] text-cyan-200">
                            CITED
                          </span>
                        ) : null}
                      </div>

                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() =>
                            onSelectCitation(idx, citation.page_no)
                          }
                          className="border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-[11px] text-slate-200 transition hover:border-amber-400/70 hover:text-amber-200"
                        >
                          Highlight PDF ({citation.bboxes.length} BBox)
                        </button>
                        <button
                          type="button"
                          onClick={() => toggleChunkExpanded(chunkKey)}
                          className="border border-slate-800 bg-[#090d16] px-2 py-1 font-mono text-[11px] text-slate-400 transition hover:border-slate-600 hover:text-slate-200"
                        >
                          {isExpanded ? "Collapse" : "Parent Context"}
                        </button>
                      </div>
                    </div>

                    {citation.section_path.length > 0 ? (
                      <p className="mt-1.5 font-mono text-[11px] text-slate-400">
                        {citation.section_path.join(" > ")}
                      </p>
                    ) : null}

                    {/* Scrubbed Child Snippet */}
                    <div className="mt-2 border-l-2 border-amber-400/60 bg-[#090d16] px-2.5 py-2 text-xs leading-relaxed text-slate-200">
                      {citation.child_text}
                    </div>

                    {/* Expandable Parent Context & Supporting Sibling Spans */}
                    {isExpanded ? (
                      <div className="mt-2.5 space-y-2 border border-slate-800 bg-[#090d16] p-2.5">
                        <div>
                          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                            Expanded Parent Context (PII-Scrubbed under FORCE
                            RLS)
                          </span>
                          <p className="mt-1 whitespace-pre-wrap text-xs leading-relaxed text-slate-300">
                            {citation.parent_text}
                          </p>
                        </div>

                        {citation.supporting_spans.length > 1 ? (
                          <div className="border-t border-slate-800 pt-2">
                            <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                              Supporting Child Spans (
                              {citation.supporting_spans.length})
                            </span>
                            <div className="mt-1.5 space-y-1.5">
                              {citation.supporting_spans.map((span) => (
                                <div
                                  key={span.child_chunk_id}
                                  className="border border-slate-800/90 bg-[#0d1320] p-2 text-[11px] text-slate-300"
                                >
                                  <div className="mb-1 flex items-center justify-between font-mono text-[10px] text-slate-400">
                                    <span>
                                      SPAN {span.child_chunk_id.slice(0, 8)} |{" "}
                                      PAGE {span.page_no ?? "N/A"} |{" "}
                                      {span.bboxes.length} BBOX
                                    </span>
                                    <span>
                                      SCORE {span.rerank_score.toFixed(3)}
                                    </span>
                                  </div>
                                  <p>{span.child_text}</p>
                                </div>
                              ))}
                            </div>
                          </div>
                        ) : null}
                      </div>
                    ) : null}
                  </div>
                );
              })
            )}
          </div>
        ) : (
          <div className="divide-y divide-slate-800/80">
            {documentsError ? (
              <div className="p-3.5 font-mono text-xs text-rose-300">
                {documentsError}
              </div>
            ) : documentsLoading && documents.length === 0 ? (
              <div className="p-5 text-center font-mono text-xs text-slate-400">
                Loading OpenFGA-authorized documents...
              </div>
            ) : documents.length === 0 ? (
              <div className="p-5 text-center font-mono text-xs text-slate-400">
                No authorized ready documents returned for this persona.
              </div>
            ) : (
              documents.map((doc) => {
                const isSelectedDoc = selectedDocumentId === doc.id;
                return (
                  <div
                    key={doc.id}
                    className={`flex flex-wrap items-center justify-between gap-3 p-3.5 transition ${
                      isSelectedDoc
                        ? "bg-amber-400/[0.06]"
                        : "hover:bg-slate-900/50"
                    }`}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-semibold text-slate-100">
                          {doc.title}
                        </span>
                        <span className="border border-emerald-500/40 bg-emerald-950/40 px-1.5 py-0.5 font-mono text-[10px] uppercase text-emerald-300">
                          {doc.status}
                        </span>
                        {doc.active_version_num !== null ? (
                          <span className="border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                            v{doc.active_version_num}
                          </span>
                        ) : null}
                        {doc.page_count !== null ? (
                          <span className="border border-slate-800 bg-[#090d16] px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                            {doc.page_count}{" "}
                            {doc.page_count === 1 ? "PAGE" : "PAGES"}
                          </span>
                        ) : null}
                      </div>
                      <p className="mt-1 truncate font-mono text-[11px] text-slate-400">
                        {doc.source_uri} | ID {doc.id.slice(0, 8)}
                      </p>
                    </div>

                    <button
                      type="button"
                      onClick={() => onInspectDocument(doc)}
                      className={`border px-2.5 py-1 font-mono text-xs transition ${
                        isSelectedDoc
                          ? "border-amber-400 bg-amber-400/20 text-amber-200"
                          : "border-slate-700 bg-slate-900 text-slate-200 hover:border-amber-400/70 hover:text-amber-200"
                      }`}
                    >
                      {isSelectedDoc ? "Viewing PDF" : "Inspect PDF"}
                    </button>
                  </div>
                );
              })
            )}
          </div>
        )}
      </div>
    </section>
  );
}
