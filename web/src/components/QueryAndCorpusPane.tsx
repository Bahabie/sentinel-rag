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
  type SessionTurnItem,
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
  readonly sessionTurns: readonly SessionTurnItem[];
  readonly focusedTurnId: string | null;
  readonly onFocusTurn: (turnId: string) => void;
  readonly onSelectTurnCitation: (
    turnId: string,
    citationIndex: number,
    explicitPageNo?: number | null,
  ) => void;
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
  sessionTurns,
  focusedTurnId,
  onFocusTurn,
  onSelectTurnCitation,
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

  return (
    <section className="flex flex-col gap-5">
      {/* 1. Verification Scenarios (Seeded Corpus Probes) */}
      <div className="glass-panel rounded-2xl p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--divider-subtle)] pb-3">
          <div className="flex items-center gap-2.5">
            <div className="glass-medallion flex h-8 w-8 shrink-0 items-center justify-center rounded-xl">
              <img
                src="/icons/execute-play.png"
                alt=""
                width={18}
                height={18}
                draggable={false}
                className="h-[18px] w-[18px] select-none object-contain"
              />
            </div>
            <div>
              <h2 className="text-sm font-semibold tracking-tight text-[var(--text-primary)]">
                Verification Scenarios
              </h2>
              <p className="text-xs text-[var(--text-muted)]">
                Seeded corpus probes for live RLS, OpenFGA, Presidio &amp;
                Spotlighting checks
              </p>
            </div>
          </div>
          <span className="g-capsule g-pill-neutral inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium">
            {DEMO_PROBE_SCENARIOS.length} Probes
          </span>
        </div>

        <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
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
              className="glass-well group flex flex-col items-start gap-1.5 rounded-xl p-3 text-left transition hover:-translate-y-[1px] hover:border-blue-500/45 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <div className="flex w-full items-center justify-between gap-2">
                <span className="text-xs font-semibold text-[var(--text-primary)] transition-colors group-hover:text-blue-600">
                  {scenario.label}
                </span>
                <span className="g-capsule g-pill-neutral shrink-0 rounded-full px-2 py-0.5 font-mono text-[11px] font-medium">
                  {scenario.tag}
                </span>
              </div>
              <span className="line-clamp-2 text-xs leading-relaxed text-[var(--text-muted)]">
                {scenario.note}
              </span>
            </button>
          ))}
        </div>
      </div>

      {/* 2. Grounded Answer Query Composer, Session Memory & Semantic Cache Controls */}
      <form onSubmit={handleFormSubmit} className="glass-panel rounded-2xl p-4">
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[var(--divider-subtle)] pb-3">
          <div className="flex items-center gap-2.5">
            <div className="glass-medallion flex h-8 w-8 shrink-0 items-center justify-center rounded-xl">
              <img
                src="/icons/query-search.png"
                alt=""
                width={20}
                height={20}
                draggable={false}
                className="h-5 w-5 select-none object-contain"
              />
            </div>
            <div>
              <h2 className="text-sm font-semibold tracking-tight text-[var(--text-primary)]">
                Grounded Answer Query
              </h2>
              <p className="font-mono text-xs text-[var(--text-muted)]">
                POST /api/v1/answer · Cmd/Ctrl + Enter
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => onToggleSessionEnabled(!sessionEnabled)}
              className={`g-capsule inline-flex items-center rounded-full px-3 py-1 text-xs font-medium hover:-translate-y-[0.5px] ${
                sessionEnabled ? "g-pill-system" : "g-pill-neutral"
              }`}
            >
              Session Memory: {sessionEnabled ? "On" : "Off"}
            </button>

            <button
              type="button"
              onClick={() => onToggleUseCache(!useCache)}
              className={`g-capsule inline-flex items-center rounded-full px-3 py-1 text-xs font-medium hover:-translate-y-[0.5px] ${
                useCache ? "g-pill-positive" : "g-pill-neutral"
              }`}
            >
              Semantic Cache: {useCache ? "On" : "Off"}
            </button>
          </div>
        </div>

        {sessionEnabled ? (
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
            <span className="g-capsule g-pill-neutral inline-flex items-center rounded-full px-2.5 py-0.5 font-mono text-xs">
              <span className="mr-1.5 font-sans text-[var(--text-muted)]">
                Session
              </span>
              {sessionId
                ? `${sessionId.slice(0, 8)} · ${sessionTurnCount} ${
                    sessionTurnCount === 1 ? "turn" : "turns"
                  }`
                : "initializing…"}
            </span>
            <button
              type="button"
              onClick={onResetSession}
              className="g-capsule g-pill-neutral inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium hover:-translate-y-[0.5px]"
            >
              New Session
            </button>
          </div>
        ) : null}

        <div className="mt-3">
          <label htmlFor="grounded-query-input" className="sr-only">
            Grounded Answer Query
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
            className="w-full resize-y rounded-xl border border-[var(--input-border)] bg-[var(--input-bg)] p-3 text-sm leading-relaxed text-[var(--text-primary)] placeholder:text-[var(--input-placeholder)] transition focus:border-[var(--input-focus-border)] focus:outline-none focus:ring-2 focus:ring-[var(--input-focus-ring)] disabled:opacity-50"
          />
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2.5">
          <span className="font-mono text-xs text-[var(--text-muted)]">
            {sessionEnabled && sessionTurnCount > 0
              ? "Follow-up turn: shared @acl_scope_hash cache auto-bypassed"
              : "Qdrant RRF → OpenFGA BatchCheck → FORCE RLS → ONNX Rerank → Spotlighting"}
          </span>
          <button
            type="submit"
            disabled={!activePersona || isSubmitting || !queryText.trim()}
            className="g-capsule g-pill-system inline-flex items-center gap-2 rounded-full px-4 py-1.5 text-xs font-semibold hover:-translate-y-[0.5px] disabled:cursor-not-allowed disabled:opacity-45"
          >
            <img
              src="/icons/execute-play.png"
              alt=""
              width={15}
              height={15}
              draggable={false}
              className="h-[15px] w-[15px] shrink-0 select-none object-contain"
            />
            <span>{isSubmitting ? "Synthesizing…" : "Execute Query"}</span>
          </button>
        </div>
      </form>

      {/* API Error Alert */}
      {answerError ? (
        <div role="alert" className="glass-panel rounded-2xl p-3.5">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="g-capsule g-pill-danger inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-semibold">
              Request Rejected
            </span>
            <span className="text-xs text-[var(--text-primary)]">
              {answerError}
            </span>
          </div>
        </div>
      ) : null}

      {/* 3. Multi-Turn Grounded Q&A Session Thread */}
      {sessionTurns.length > 0 ? (
        <div className="glass-panel rounded-2xl p-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--divider-subtle)] pb-3">
            <div className="flex items-center gap-2.5">
              <div className="glass-medallion flex h-8 w-8 shrink-0 items-center justify-center rounded-xl">
                <img
                  src="/icons/session-chat.png"
                  alt=""
                  width={18}
                  height={18}
                  draggable={false}
                  className="h-[18px] w-[18px] select-none object-contain"
                />
              </div>
              <div>
                <h2 className="text-sm font-semibold tracking-tight text-[var(--text-primary)]">
                  Grounded Session Thread
                </h2>
                <p className="text-xs text-[var(--text-muted)]">
                  {sessionTurns.length}{" "}
                  {sessionTurns.length === 1 ? "turn" : "turns"} recorded in
                  active session memory
                </p>
              </div>
            </div>
            {sessionTurns.length > 1 ? (
              <span className="g-capsule g-pill-neutral inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium">
                Select any turn or citation to inspect PDF
              </span>
            ) : null}
          </div>

          <div className="mt-3.5 space-y-4">
            {sessionTurns.map((turn) => {
              const turnResp = turn.response;
              const turnSegments = parseAnswerSegments(turnResp.answer);
              const isFocusedTurn = turn.turnId === focusedTurnId;

              return (
                <article
                  key={turn.turnId}
                  className={`glass-well rounded-2xl p-3.5 transition ${
                    isFocusedTurn ? "ring-1 ring-blue-500/45" : ""
                  }`}
                >
                  {/* Turn Header & Optical Glass Security Telemetry */}
                  <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-[var(--divider-subtle)]">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-[var(--text-primary)]">
                        Turn {turn.turnNumber} · Grounded Synthesis
                      </span>
                      {sessionTurns.length > 1 ? (
                        <button
                          type="button"
                          onClick={() => {
                            setActiveTab("citations");
                            onFocusTurn(turn.turnId);
                          }}
                          className={`g-capsule inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ${
                            isFocusedTurn ? "g-pill-system" : "g-pill-neutral"
                          }`}
                        >
                          {isFocusedTurn ? "Inspecting" : "Inspect Turn"}
                        </button>
                      ) : null}
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      {turnResp.spotlighting_applied ? (
                        <span className="g-capsule g-pill-system inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium leading-none">
                          <svg
                            className="h-3 w-3 shrink-0 translate-y-[0.5px] text-[var(--icon-ink)]"
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            strokeWidth="2"
                            strokeLinejoin="round"
                          >
                            <path d="M12 4.5l1.85 5.65L19.5 12l-5.65 1.85L12 19.5l-1.85-5.65L4.5 12l5.65-1.85L12 4.5z" />
                          </svg>
                          <span className="leading-4">Spotlighting</span>
                        </span>
                      ) : null}

                      <span
                        className={`g-capsule inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium leading-4 ${
                          turnResp.cache_hit
                            ? "g-pill-positive"
                            : "g-pill-neutral"
                        }`}
                      >
                        {turnResp.cache_hit ? "Cache Hit" : "Live Retrieval"}
                      </span>

                      <span className="g-capsule g-pill-neutral inline-flex items-center rounded-full px-2.5 py-0.5 font-mono text-xs leading-4">
                        <span className="mr-1 font-sans text-[var(--text-muted)]">
                          ACL
                        </span>
                        {turnResp.acl_scope_hash_prefix ?? "BYPASSED"}
                      </span>

                      <span className="g-capsule g-pill-neutral inline-flex items-center rounded-full px-2.5 py-0.5 font-mono text-xs leading-4">
                        {turnResp.synthesizer_model}
                      </span>
                    </div>
                  </div>

                  {/* Submitted Query Prompt Recap */}
                  <div className="mt-2.5 rounded-xl border border-[var(--divider-subtle)] bg-[var(--input-bg)] px-3 py-2 text-xs text-[var(--text-secondary)]">
                    “{turn.query}”
                  </div>

                  {/* Fail-Closed Grounding Refusal Notice */}
                  {turnResp.confidence_refused ? (
                    <div className="mt-2.5 rounded-xl border border-amber-500/35 bg-amber-500/[0.06] px-3 py-2.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="g-capsule g-pill-warning inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-semibold">
                          Fail-Closed Refusal
                        </span>
                        <span className="text-xs font-medium text-[var(--text-primary)]">
                          Zero Existence Oracle Enforced
                        </span>
                      </div>
                      <p className="mt-1.5 text-xs leading-relaxed text-[var(--text-muted)]">
                        No retrieved evidence passed OpenFGA BatchCheck,
                        PostgreSQL FORCE RLS, and the cross-encoder confidence
                        threshold for this tenant identity.
                      </p>
                    </div>
                  ) : null}

                  {/* Synthesized Answer Body with Non-Glassmorphism Flat Cobalt-Blue [k] Micro-Badges */}
                  <div className="mt-3 whitespace-pre-wrap text-sm leading-relaxed text-[var(--text-primary)]">
                    {turnSegments.map((segment, segIdx) => {
                      if (segment.kind === "text") {
                        return (
                          <React.Fragment key={segIdx}>
                            {segment.text}
                          </React.Fragment>
                        );
                      }
                      const mappedEntry =
                        turnResp.citation_map[segment.indexKey];
                      const numericIdx = Number.parseInt(segment.indexKey, 10);
                      const resolvedArrayIdx = resolveCitationArrayIndex(
                        turnResp.citations,
                        mappedEntry,
                        numericIdx,
                      );
                      const isClickable = resolvedArrayIdx !== -1;
                      const isSelected =
                        isFocusedTurn &&
                        isClickable &&
                        activeCitationIndex === resolvedArrayIdx;

                      return (
                        <button
                          key={segIdx}
                          type="button"
                          disabled={!isClickable}
                          data-selected={isSelected ? "true" : "false"}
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
                              onSelectTurnCitation(
                                turn.turnId,
                                resolvedArrayIdx,
                                mappedEntry?.page_no ?? null,
                              );
                            }
                          }}
                          className={`ml-1 inline-flex items-center justify-center px-1.5 py-[1px] text-xs ${
                            isClickable
                              ? "citation-inline-badge cursor-pointer"
                              : "rounded bg-slate-400/30 font-mono font-semibold text-[var(--text-muted)]"
                          }`}
                        >
                          {segment.label}
                        </button>
                      );
                    })}
                  </div>
                </article>
              );
            })}
          </div>
        </div>
      ) : null}

      {/* 4. Evidence Citations & Authorized Documents Inspector */}
      <div className="glass-panel overflow-hidden rounded-2xl">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--divider-subtle)] px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setActiveTab("citations")}
              className={`g-capsule inline-flex items-center gap-2 rounded-full px-3 py-1 text-xs font-semibold ${
                activeTab === "citations" ? "g-pill-system" : "g-pill-neutral"
              }`}
            >
              <img
                src="/icons/citation-layers.png"
                alt=""
                width={15}
                height={15}
                draggable={false}
                className="h-[15px] w-[15px] shrink-0 select-none object-contain"
              />
              <span>Citations ({citations.length})</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTab("documents")}
              className={`g-capsule inline-flex items-center gap-2 rounded-full px-3 py-1 text-xs font-semibold ${
                activeTab === "documents" ? "g-pill-system" : "g-pill-neutral"
              }`}
            >
              <img
                src="/icons/corpus-folder.png"
                alt=""
                width={15}
                height={15}
                draggable={false}
                className="h-[15px] w-[15px] shrink-0 select-none object-contain"
              />
              <span>Authorized Documents ({documents.length})</span>
            </button>
          </div>

          {activeTab === "documents" ? (
            <button
              type="button"
              onClick={onRefreshDocuments}
              disabled={documentsLoading || !activePersona}
              className="g-capsule g-pill-neutral inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium hover:-translate-y-[0.5px] disabled:opacity-50"
            >
              <img
                src="/icons/artifact-sync.png"
                alt=""
                width={14}
                height={14}
                draggable={false}
                className="h-3.5 w-3.5 shrink-0 select-none object-contain"
              />
              <span>{documentsLoading ? "Syncing…" : "Refresh"}</span>
            </button>
          ) : null}
        </div>

        {activeTab === "citations" ? (
          <div className="divide-y divide-[var(--divider-subtle)]">
            {citations.length === 0 ? (
              <div className="flex flex-col items-center justify-center gap-2.5 p-7 text-center">
                <div className="glass-medallion flex h-10 w-10 items-center justify-center rounded-2xl">
                  <img
                    src="/icons/citation-layers.png"
                    alt=""
                    width={22}
                    height={22}
                    draggable={false}
                    className="h-[22px] w-[22px] select-none object-contain"
                  />
                </div>
                <p className="text-xs font-medium text-[var(--text-secondary)]">
                  {answerResponse
                    ? "Zero authorized citations returned for the focused turn."
                    : "Execute a grounded query or verification scenario to inspect citations and PDF coordinates."}
                </p>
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
                    className={`p-4 transition ${
                      isActive ? "bg-blue-500/[0.05]" : ""
                    }`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          data-selected={isActive ? "true" : "false"}
                          onClick={() =>
                            onSelectCitation(idx, citation.page_no)
                          }
                          className="citation-inline-badge inline-flex items-center justify-center px-1.5 py-0.5 text-xs"
                        >
                          [{oneBased}]
                        </button>
                        <span className="text-xs font-semibold text-[var(--text-primary)]">
                          {citation.document_title}
                        </span>
                        <span className="g-capsule g-pill-neutral rounded-full px-2 py-0.5 font-mono text-xs">
                          v{citation.version_num}
                        </span>
                        {citation.page_no !== null ? (
                          <span className="g-capsule g-pill-neutral rounded-full px-2 py-0.5 font-mono text-xs">
                            Page {citation.page_no}
                          </span>
                        ) : null}
                        <span className="g-capsule g-pill-neutral rounded-full px-2 py-0.5 font-mono text-xs">
                          Score {citation.rerank_score.toFixed(3)}
                        </span>
                        {isReferencedInAnswer ? (
                          <span className="g-capsule g-pill-system rounded-full px-2 py-0.5 text-xs font-medium">
                            Cited
                          </span>
                        ) : null}
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() =>
                            onSelectCitation(idx, citation.page_no)
                          }
                          className="g-capsule g-pill-system inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium hover:-translate-y-[0.5px]"
                        >
                          <img
                            src="/icons/grounding-pin.png"
                            alt=""
                            width={14}
                            height={14}
                            draggable={false}
                            className="h-3.5 w-3.5 shrink-0 select-none object-contain"
                          />
                          <span>
                            Highlight PDF ({citation.bboxes.length} BBox)
                          </span>
                        </button>
                        <button
                          type="button"
                          onClick={() => toggleChunkExpanded(chunkKey)}
                          className="g-capsule g-pill-neutral rounded-full px-2.5 py-1 text-xs font-medium hover:-translate-y-[0.5px]"
                        >
                          {isExpanded ? "Collapse" : "Parent Context"}
                        </button>
                      </div>
                    </div>

                    {citation.section_path.length > 0 ? (
                      <p className="mt-2 font-mono text-xs text-[var(--text-muted)]">
                        {citation.section_path.join(" › ")}
                      </p>
                    ) : null}

                    {/* Scrubbed Child Snippet */}
                    <div className="glass-well mt-2.5 rounded-xl border-l-2 border-l-[#2563EB] px-3 py-2.5 text-xs leading-relaxed text-[var(--text-primary)]">
                      {citation.child_text}
                    </div>

                    {/* Expandable Parent Context & Supporting Sibling Spans */}
                    {isExpanded ? (
                      <div className="glass-well mt-2.5 space-y-3 rounded-xl p-3">
                        <div>
                          <span className="text-xs font-semibold text-[var(--text-secondary)]">
                            Expanded Parent Context (PII-Scrubbed under FORCE
                            RLS)
                          </span>
                          <p className="mt-1 whitespace-pre-wrap text-xs leading-relaxed text-[var(--text-muted)]">
                            {citation.parent_text}
                          </p>
                        </div>

                        {citation.supporting_spans.length > 1 ? (
                          <div className="border-t border-[var(--divider-subtle)] pt-2.5">
                            <span className="text-xs font-semibold text-[var(--text-secondary)]">
                              Supporting Child Spans (
                              {citation.supporting_spans.length})
                            </span>
                            <div className="mt-2 space-y-2">
                              {citation.supporting_spans.map((span) => (
                                <div
                                  key={span.child_chunk_id}
                                  className="rounded-xl border border-[var(--divider-subtle)] bg-[var(--input-bg)] p-2.5 text-xs text-[var(--text-secondary)]"
                                >
                                  <div className="mb-1 flex flex-wrap items-center justify-between gap-1 font-mono text-xs text-[var(--text-muted)]">
                                    <span>
                                      Span {span.child_chunk_id.slice(0, 8)} ·
                                      Page {span.page_no ?? "N/A"} ·{" "}
                                      {span.bboxes.length} BBox
                                    </span>
                                    <span>
                                      Score {span.rerank_score.toFixed(3)}
                                    </span>
                                  </div>
                                  <p className="leading-relaxed">
                                    {span.child_text}
                                  </p>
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
          <div className="divide-y divide-[var(--divider-subtle)]">
            {documentsError ? (
              <div className="p-4 text-xs font-medium text-rose-600">
                {documentsError}
              </div>
            ) : documentsLoading && documents.length === 0 ? (
              <div className="p-6 text-center text-xs text-[var(--text-muted)]">
                Loading OpenFGA-authorized documents…
              </div>
            ) : documents.length === 0 ? (
              <div className="p-6 text-center text-xs text-[var(--text-muted)]">
                No authorized ready documents returned for this persona.
              </div>
            ) : (
              documents.map((doc) => {
                const isSelectedDoc = selectedDocumentId === doc.id;
                return (
                  <div
                    key={doc.id}
                    className={`flex flex-wrap items-center justify-between gap-3 p-4 transition ${
                      isSelectedDoc ? "bg-blue-500/[0.05]" : ""
                    }`}
                  >
                    <div className="flex min-w-0 flex-1 items-start gap-3">
                      <div className="glass-medallion mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-xl">
                        <img
                          src="/icons/corpus-folder.png"
                          alt=""
                          width={18}
                          height={18}
                          draggable={false}
                          className="h-[18px] w-[18px] select-none object-contain"
                        />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-xs font-semibold text-[var(--text-primary)]">
                            {doc.title}
                          </span>
                          <span className="g-capsule g-pill-positive rounded-full px-2 py-0.5 text-xs font-medium">
                            {doc.status}
                          </span>
                          {doc.active_version_num !== null ? (
                            <span className="g-capsule g-pill-neutral rounded-full px-2 py-0.5 font-mono text-xs">
                              v{doc.active_version_num}
                            </span>
                          ) : null}
                          {doc.page_count !== null ? (
                            <span className="g-capsule g-pill-neutral rounded-full px-2 py-0.5 font-mono text-xs">
                              {doc.page_count}{" "}
                              {doc.page_count === 1 ? "page" : "pages"}
                            </span>
                          ) : null}
                        </div>
                        <p className="mt-1 truncate font-mono text-xs text-[var(--text-muted)]">
                          {doc.source_uri} · ID {doc.id.slice(0, 8)}
                        </p>
                      </div>
                    </div>

                    <button
                      type="button"
                      onClick={() => onInspectDocument(doc)}
                      className={`g-capsule inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-semibold hover:-translate-y-[0.5px] ${
                        isSelectedDoc ? "g-pill-system" : "g-pill-neutral"
                      }`}
                    >
                      <img
                        src="/icons/grounding-pin.png"
                        alt=""
                        width={14}
                        height={14}
                        draggable={false}
                        className="h-3.5 w-3.5 shrink-0 select-none object-contain"
                      />
                      <span>
                        {isSelectedDoc ? "Viewing PDF" : "Inspect PDF"}
                      </span>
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
