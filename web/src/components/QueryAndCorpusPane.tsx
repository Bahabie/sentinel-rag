"use client";

import React, { useEffect, useRef, useState } from "react";
import { parseFormattedAnswerLines, type AnswerSegment } from "@/lib/api";
import {
  DEMO_PROBE_SCENARIOS,
  type ActiveIdentity,
  type AnswerResponse,
  type CitationMapEntry,
  type ConversationSummary,
  type GroundedCitation,
  type SessionTurnItem,
  type TurnFeedbackRating,
} from "@/lib/types";

type LeftPopoverId = "probes" | "history" | "settings";

export interface QueryAndCorpusPaneProps {
  readonly activePersona: ActiveIdentity | null;
  readonly queryText: string;
  readonly onQueryTextChange: (value: string) => void;
  readonly onSubmitQuery: (overrideQuery?: string) => void;
  readonly onCancelStream: () => void;
  readonly isSubmitting: boolean;
  readonly sessionEnabled: boolean;
  readonly onToggleSessionEnabled: (enabled: boolean) => void;
  readonly sessionId: string;
  readonly sessionTurnCount: number;
  readonly onResetSession: () => void;
  readonly useCache: boolean;
  readonly onToggleUseCache: (enabled: boolean) => void;
  readonly conversations: readonly ConversationSummary[];
  readonly conversationsLoading: boolean;
  readonly onRefreshConversations: () => void;
  readonly onSelectConversation: (conversationId: string) => void;
  readonly onDeleteConversation: (conversationId: string) => void;
  readonly onSubmitFeedback: (
    turnId: string,
    rating: TurnFeedbackRating | null,
    comment?: string | null,
  ) => void;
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
}

function extractPersonaShortName(persona: ActiveIdentity): string {
  const raw = persona.display_name.trim();
  const parenIdx = raw.indexOf("(");
  if (parenIdx > 0) {
    return raw.slice(0, parenIdx).trim();
  }
  return raw || persona.user_id;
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
  onCancelStream,
  isSubmitting,
  sessionEnabled,
  onToggleSessionEnabled,
  sessionId,
  sessionTurnCount,
  onResetSession,
  useCache,
  onToggleUseCache,
  conversations,
  conversationsLoading,
  onRefreshConversations,
  onSelectConversation,
  onDeleteConversation,
  onSubmitFeedback,
  sessionTurns,
  focusedTurnId,
  onFocusTurn,
  onSelectTurnCitation,
  answerResponse,
  answerError,
  activeCitationIndex,
  onSelectCitation,
}: QueryAndCorpusPaneProps): React.JSX.Element {
  const [openPopover, setOpenPopover] = useState<LeftPopoverId | null>(null);
  const [citationsOpen, setCitationsOpen] = useState<boolean>(false);
  const [expandedChunks, setExpandedChunks] = useState<Record<string, boolean>>(
    {},
  );
  const [openCommentTurnId, setOpenCommentTurnId] = useState<string | null>(
    null,
  );
  const [commentDraft, setCommentDraft] = useState<string>("");
  const headerControlsRef = useRef<HTMLDivElement | null>(null);

  const togglePopover = (id: LeftPopoverId) => {
    setOpenPopover((prev) => (prev === id ? null : id));
  };

  // Close any open studio popover and reset collapsed drawer state when switching personas.
  useEffect(() => {
    setOpenPopover(null);
    setCitationsOpen(false);
  }, [activePersona?.persona_key]);

  useEffect(() => {
    if (openPopover === null) {
      return;
    }
    const handlePointerDown = (event: MouseEvent) => {
      if (
        headerControlsRef.current &&
        event.target instanceof Node &&
        !headerControlsRef.current.contains(event.target)
      ) {
        setOpenPopover(null);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpenPopover(null);
      }
    };
    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [openPopover]);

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

  const renderSegments = (
    segments: readonly AnswerSegment[],
    turn: SessionTurnItem,
    isFocusedTurn: boolean,
  ): React.ReactNode => {
    const turnResp = turn.response;
    return segments.map((segment, segIdx) => {
      if (segment.kind === "text") {
        return <React.Fragment key={segIdx}>{segment.text}</React.Fragment>;
      }
      const mappedEntry = turnResp.citation_map[segment.indexKey];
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
              onSelectTurnCitation(
                turn.turnId,
                resolvedArrayIdx,
                mappedEntry?.page_no ?? null,
              );
            }
          }}
          className={`ml-1 mr-0 inline-flex items-center justify-center px-1.5 py-[1px] text-xs ${
            isClickable
              ? "citation-inline-badge cursor-pointer"
              : "rounded bg-slate-400/25 font-mono font-semibold text-[var(--text-muted)]"
          }`}
        >
          {segment.label}
        </button>
      );
    });
  };

  const citations = answerResponse?.citations ?? [];
  const quickStartProbes = DEMO_PROBE_SCENARIOS.slice(0, 3);
  const personaShortName = activePersona
    ? extractPersonaShortName(activePersona)
    : null;

  return (
    <section className="glass-panel flex min-h-[calc(100vh-118px)] flex-col rounded-2xl">
      {/* Compact Hairline Studio Header — Zero Dead Icons */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--divider-subtle)] px-5 py-3.5">
        <div className="flex items-baseline gap-2.5">
          <h1 className="text-sm font-semibold tracking-tight text-[var(--text-primary)]">
            Grounded Q&amp;A
          </h1>
          <span className="font-sans text-xs font-medium text-[var(--text-muted)]">
            {sessionTurns.length === 0
              ? "New Session"
              : `${sessionTurns.length} ${
                  sessionTurns.length === 1 ? "turn" : "turns"
                }`}
          </span>
        </div>

        {/* Interactive Icon Popover Triggers: Probes + Session/Cache Settings */}
        <div ref={headerControlsRef} className="flex items-center gap-1.5">
          {/* 1. Verification Probes Popover (Consistent · Count Separator) */}
          <div className="relative">
            <button
              type="button"
              aria-expanded={openPopover === "probes"}
              data-open={openPopover === "probes" ? "true" : "false"}
              onClick={() => togglePopover("probes")}
              title="Open 5 seeded verification scenarios"
              className="icon-trigger inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium"
            >
              <img
                src="/icons/execute-play.png"
                alt=""
                width={17}
                height={17}
                draggable={false}
                className="h-[17px] w-[17px] shrink-0 select-none object-contain"
              />
              <span>Probes</span>
              <span className="font-mono text-[11px] text-[var(--text-muted)]">
                · {DEMO_PROBE_SCENARIOS.length}
              </span>
            </button>

            {openPopover === "probes" ? (
              <div className="glass-popover absolute right-0 top-full z-30 mt-2 w-[min(92vw,420px)] rounded-2xl p-2.5">
                <div className="border-b border-[var(--divider-subtle)] px-2 pb-2">
                  <p className="text-xs font-semibold text-[var(--text-primary)]">
                    Verification Scenarios
                  </p>
                  <p className="text-[11px] text-[var(--text-muted)]">
                    Select any seeded probe to execute live zero-trust retrieval
                  </p>
                </div>
                <div className="mt-1.5 divide-y divide-[var(--divider-subtle)]">
                  {DEMO_PROBE_SCENARIOS.map((scenario) => (
                    <button
                      key={scenario.id}
                      type="button"
                      disabled={!activePersona || isSubmitting}
                      onClick={() => {
                        setOpenPopover(null);
                        onSubmitQuery(scenario.query);
                      }}
                      className="flex w-full flex-col items-start gap-1 rounded-xl px-2.5 py-2.5 text-left transition hover:bg-[var(--hover-surface)] disabled:opacity-45"
                    >
                      <div className="flex w-full items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-[var(--text-primary)]">
                          {scenario.label}
                        </span>
                        <span className="font-sans text-[10px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                          {scenario.tag}
                        </span>
                      </div>
                      <span className="text-xs leading-relaxed text-[var(--text-muted)]">
                        {scenario.note}
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            ) : null}
          </div>

          {/* 2. Persisted Conversation History Popover */}
          <div className="relative">
            <button
              type="button"
              aria-expanded={openPopover === "history"}
              data-open={openPopover === "history" ? "true" : "false"}
              onClick={() => {
                const opening = openPopover !== "history";
                togglePopover("history");
                if (opening) {
                  onRefreshConversations();
                }
              }}
              title="Open persisted conversation history"
              className="icon-trigger inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium"
            >
              <svg
                className="h-3.5 w-3.5 shrink-0 text-[var(--icon-ink)]"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.8"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8" />
                <path d="M3 3v5h5" />
                <path d="M12 7v5l4 2" />
              </svg>
              <span className="hidden sm:inline">History</span>
              <span className="font-mono text-[11px] text-[var(--text-muted)]">
                · {conversations.length}
              </span>
            </button>

            {openPopover === "history" ? (
              <div className="glass-popover absolute right-0 top-full z-30 mt-2 w-[min(92vw,380px)] rounded-2xl p-2.5">
                <div className="flex items-center justify-between gap-2 border-b border-[var(--divider-subtle)] px-2 pb-2">
                  <div>
                    <p className="text-xs font-semibold text-[var(--text-primary)]">
                      Conversation History
                    </p>
                    <p className="text-[11px] text-[var(--text-muted)]">
                      FORCE RLS persisted threads · live ACL re-check on load
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={onRefreshConversations}
                    className="rounded-lg px-2 py-1 text-[11px] font-medium text-[var(--text-muted)] transition hover:bg-[var(--hover-surface)] hover:text-[var(--text-primary)]"
                  >
                    {conversationsLoading ? "…" : "Refresh"}
                  </button>
                </div>

                <div className="mt-1.5 max-h-72 divide-y divide-[var(--divider-subtle)] overflow-y-auto">
                  {conversations.length === 0 ? (
                    <p className="px-2 py-4 text-center text-xs text-[var(--text-muted)]">
                      No saved conversations yet for this user.
                    </p>
                  ) : (
                    conversations.map((conv) => (
                      <div
                        key={conv.id}
                        className="flex items-center justify-between gap-2 rounded-xl px-2 py-2 transition hover:bg-[var(--hover-surface)]"
                      >
                        <button
                          type="button"
                          onClick={() => {
                            setOpenPopover(null);
                            onSelectConversation(conv.id);
                          }}
                          className="min-w-0 flex-1 text-left"
                        >
                          <p className="truncate text-xs font-medium text-[var(--text-primary)]">
                            {conv.title}
                          </p>
                          <p className="font-mono text-[10px] text-[var(--text-muted)]">
                            {conv.turn_count}{" "}
                            {conv.turn_count === 1 ? "turn" : "turns"} ·{" "}
                            {conv.id.slice(0, 8)}
                            {conv.id === sessionId ? " · Active" : ""}
                          </p>
                        </button>
                        <button
                          type="button"
                          title="Delete conversation"
                          onClick={() => onDeleteConversation(conv.id)}
                          className="shrink-0 rounded-lg px-2 py-1 text-[11px] font-medium text-[var(--text-muted)] transition hover:bg-rose-500/10 hover:text-rose-600"
                        >
                          Delete
                        </button>
                      </div>
                    ))
                  )}
                </div>
              </div>
            ) : null}
          </div>

          {/* 3. Session Memory & Semantic Cache Popover */}
          <div className="relative">
            <button
              type="button"
              aria-expanded={openPopover === "settings"}
              data-open={openPopover === "settings" ? "true" : "false"}
              onClick={() => togglePopover("settings")}
              title="Session memory and semantic cache settings"
              className="icon-trigger inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium"
            >
              <img
                src="/icons/session-chat.png"
                alt=""
                width={17}
                height={17}
                draggable={false}
                className="h-[17px] w-[17px] shrink-0 select-none object-contain"
              />
              <span className="hidden sm:inline">
                {sessionEnabled ? "Session" : "Stateless"}
              </span>
            </button>

            {openPopover === "settings" ? (
              <div className="glass-popover absolute right-0 top-full z-30 mt-2 w-[min(92vw,340px)] rounded-2xl p-4">
                <div className="border-b border-[var(--divider-subtle)] pb-2.5">
                  <p className="text-xs font-semibold text-[var(--text-primary)]">
                    Session &amp; Cache Controls
                  </p>
                  <p className="text-[11px] text-[var(--text-muted)]">
                    Redis pure-hex session memory &amp; @acl_scope_hash cache
                  </p>
                </div>

                <div className="mt-3 divide-y divide-[var(--divider-subtle)] text-xs">
                  <div className="flex items-center justify-between gap-3 py-2.5">
                    <div>
                      <p className="font-medium text-[var(--text-primary)]">
                        Session Memory
                      </p>
                      <p className="text-[11px] text-[var(--text-muted)]">
                        Multi-turn context with live OpenFGA re-check
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => onToggleSessionEnabled(!sessionEnabled)}
                      className="rounded-lg border border-[var(--divider-strong)] px-2.5 py-1 font-sans text-xs font-medium tracking-normal text-[var(--text-primary)] transition hover:bg-[var(--hover-surface)]"
                    >
                      {sessionEnabled ? "On" : "Off"}
                    </button>
                  </div>

                  <div className="flex items-center justify-between gap-3 py-2.5">
                    <div>
                      <p className="font-medium text-[var(--text-primary)]">
                        Semantic Cache
                      </p>
                      <p className="text-[11px] text-[var(--text-muted)]">
                        Auto-bypassed on multi-turn follow-ups
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => onToggleUseCache(!useCache)}
                      className="rounded-lg border border-[var(--divider-strong)] px-2.5 py-1 font-sans text-xs font-medium tracking-normal text-[var(--text-primary)] transition hover:bg-[var(--hover-surface)]"
                    >
                      {useCache ? "On" : "Off"}
                    </button>
                  </div>

                  {sessionEnabled ? (
                    <div className="flex items-center justify-between gap-2 pt-3">
                      <span className="font-mono text-[11px] text-[var(--text-muted)]">
                        {sessionId
                          ? `ID ${sessionId.slice(0, 8)} · ${sessionTurnCount}t`
                          : "Initializing…"}
                      </span>
                      <button
                        type="button"
                        onClick={() => {
                          onResetSession();
                          setCitationsOpen(false);
                          setOpenPopover(null);
                        }}
                        className="primary-cta inline-flex items-center rounded-full px-3 py-1 font-sans text-xs font-semibold"
                      >
                        New Session
                      </button>
                    </div>
                  ) : null}
                </div>
              </div>
            ) : null}
          </div>
        </div>
      </div>

      {/* Main Thread Body — Top-Anchored Spatial Continuity Between 0-Turn & Turn 1 */}
      <div className="flex-1 px-5 py-5">
        {answerError ? (
          <div
            role="alert"
            className="mb-4 flex items-center gap-2.5 border-b border-rose-500/25 pb-3 text-xs"
          >
            <span className="g-capsule g-pill-danger shrink-0 rounded-full px-2.5 py-0.5 font-semibold">
              Rejected
            </span>
            <span className="text-[var(--text-primary)]">{answerError}</span>
          </div>
        ) : null}

        {sessionTurns.length === 0 ? (
          /* Top-Anchored Cohesive Glass Empty State — Auto-disappears once Turn 1 is submitted */
          <div>
            {/* Subtle Intentional Isolated Session Context Line */}
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--divider-subtle)] pb-3 text-xs">
              <span className="inline-flex items-center gap-2 text-[var(--text-secondary)]">
                <svg
                  className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="1.8"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                >
                  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                </svg>
                {activePersona && personaShortName ? (
                  <span>
                    Isolated session for{" "}
                    <strong className="font-semibold text-[var(--text-primary)]">
                      {personaShortName}
                    </strong>{" "}
                    <span className="font-sans text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                      · {activePersona.tenant_name}
                    </span>
                  </span>
                ) : (
                  <span>Initializing isolated tenant session…</span>
                )}
              </span>

              {sessionEnabled && sessionId ? (
                <span className="font-mono text-[11px] text-[var(--text-muted)]">
                  Session {sessionId.slice(0, 8)}
                </span>
              ) : null}
            </div>

            <div className="mt-4">
              <h2 className="text-sm font-semibold tracking-tight text-[var(--text-primary)]">
                Ask a grounded question across authorized documents
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-[var(--text-muted)]">
                Every query runs Qdrant hybrid RRF, live OpenFGA BatchCheck,
                PostgreSQL FORCE RLS hydration, ONNX reranking, and Spotlighting
                synthesis. Open{" "}
                <button
                  type="button"
                  onClick={() => setOpenPopover("probes")}
                  className="font-medium text-[#2563EB] underline-offset-2 hover:underline"
                >
                  Probes · {DEMO_PROBE_SCENARIOS.length}
                </button>{" "}
                for all seeded verification scenarios, or select a quick-start
                prompt:
              </p>

              {/* Cohesive Porcelain-Glass Interactive Quick-Start Rows */}
              <div className="mt-4 space-y-2.5">
                {quickStartProbes.map((probe) => (
                  <button
                    key={probe.id}
                    type="button"
                    disabled={!activePersona || isSubmitting}
                    onClick={() => onSubmitQuery(probe.query)}
                    className="glass-prompt-row group flex w-full items-center justify-between gap-3 rounded-xl px-4 py-3 text-left disabled:cursor-not-allowed disabled:opacity-45"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-semibold text-[var(--text-primary)]">
                          {probe.label}
                        </span>
                        <span className="font-sans text-[10px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                          · {probe.tag}
                        </span>
                      </div>
                      <p className="mt-0.5 line-clamp-1 text-xs text-[var(--text-muted)]">
                        {probe.note}
                      </p>
                    </div>

                    <svg
                      className="h-4 w-4 shrink-0 text-[var(--text-subtle)] transition-all group-hover:translate-x-0.5 group-hover:text-[var(--text-primary)]"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="1.8"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    >
                      <path d="M5 12h14" />
                      <path d="m13 6 6 6-6 6" />
                    </svg>
                  </button>
                ))}
              </div>
            </div>
          </div>
        ) : (
          /* Clean Multi-Turn Thread Separated Purely by 1px Hairlines */
          <div className="divide-y divide-[var(--divider-subtle)]">
            {sessionTurns.map((turn) => {
              const turnResp = turn.response;
              const formattedLines = parseFormattedAnswerLines(turnResp.answer);
              const isFocusedTurn = turn.turnId === focusedTurnId;

              return (
                <article
                  key={turn.turnId}
                  className="py-4 first:pt-0 last:pb-0"
                >
                  {/* Quiet Monospace Turn Header & Accurate Zero-Trust Cache/ACL Readout */}
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-[var(--text-primary)]">
                        Turn {turn.turnNumber}
                      </span>
                      {sessionTurns.length > 1 ? (
                        <button
                          type="button"
                          onClick={() => onFocusTurn(turn.turnId)}
                          className={`text-xs font-medium transition ${
                            isFocusedTurn
                              ? "text-[#2563EB]"
                              : "text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                          }`}
                        >
                          {isFocusedTurn ? "· Active" : "· Inspect"}
                        </button>
                      ) : null}
                    </div>

                    <div className="flex flex-wrap items-center gap-2.5 text-xs text-[var(--text-muted)]">
                      {turnResp.spotlighting_applied ? (
                        <span className="inline-flex items-center gap-1 font-medium text-[var(--text-secondary)]">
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
                          <span>Spotlighting</span>
                        </span>
                      ) : null}

                      {turnResp.cache_hit ? (
                        <span className="font-sans text-[11px] font-medium">
                          Cache Hit
                        </span>
                      ) : (
                        <span className="font-sans text-[11px] font-medium">
                          Direct Retrieval
                        </span>
                      )}

                      {turnResp.acl_scope_hash_prefix !== null ? (
                        <span className="font-mono text-[11px]">
                          ACL {turnResp.acl_scope_hash_prefix}
                        </span>
                      ) : (
                        <span className="font-sans text-[11px] font-medium">
                          Cache Bypassed
                        </span>
                      )}

                      <span className="hidden font-mono text-[11px] sm:inline">
                        {turnResp.synthesizer_model}
                      </span>
                    </div>
                  </div>

                  {/* Asked Question Recap */}
                  <p className="mt-2 border-l-2 border-[var(--divider-strong)] pl-3 text-xs leading-relaxed text-[var(--text-muted)]">
                    {turn.query}
                  </p>

                  {/* Fail-Closed Grounding Refusal (Restrained Amber Only When Refused) */}
                  {turn.accessRevoked ? (
                    <div className="mt-3 flex flex-wrap items-center gap-2.5">
                      <span className="g-capsule g-pill-warning inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-semibold">
                        Access Revoked
                      </span>
                      <span className="text-xs text-[var(--text-muted)]">
                        Historical answer withheld by live OpenFGA &amp; FORCE
                        RLS check.
                      </span>
                    </div>
                  ) : turnResp.confidence_refused ? (
                    <div className="mt-3 flex flex-wrap items-center gap-2.5">
                      <span className="g-capsule g-pill-warning inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-semibold">
                        Fail-Closed Refusal
                      </span>
                      <span className="text-xs text-[var(--text-muted)]">
                        Zero existence oracle enforced — no evidence passed
                        OpenFGA, FORCE RLS, and confidence thresholds.
                      </span>
                    </div>
                  ) : null}

                  {/* Synthesized Answer Body: Clean Prose + Structured Extractive Table Lines + Flush [1]. Badges */}
                  <div className="mt-3 space-y-2 text-sm leading-relaxed text-[var(--text-primary)]">
                    {turn.isStreaming && !turnResp.answer ? (
                      <p className="font-mono text-xs text-[var(--text-muted)]">
                        Streaming Spotlighting-verified response…
                      </p>
                    ) : null}
                    {formattedLines.map((lineItem, lineIdx) => {
                      if (lineItem.segments.length === 0) {
                        return null;
                      }
                      if (lineItem.isTableRow) {
                        return (
                          <div
                            key={lineIdx}
                            className="overflow-x-auto rounded-lg border border-[var(--divider-subtle)] bg-[var(--input-bg)] px-3 py-1.5 font-mono text-xs leading-relaxed text-[var(--text-primary)]"
                          >
                            {renderSegments(
                              lineItem.segments,
                              turn,
                              isFocusedTurn,
                            )}
                          </div>
                        );
                      }
                      return (
                        <p key={lineIdx} className="whitespace-pre-wrap">
                          {renderSegments(
                            lineItem.segments,
                            turn,
                            isFocusedTurn,
                          )}
                        </p>
                      );
                    })}
                    {turn.isStreaming && turnResp.answer ? (
                      <span
                        aria-hidden="true"
                        className="inline-block h-3.5 w-1.5 animate-pulse rounded-sm bg-[#2563EB] align-middle"
                      />
                    ) : null}
                  </div>

                  {/* Per-Turn Feedback (Thumbs Up / Down + Optional PII-Scrubbed Comment) */}
                  {turn.persistedTurnId && !turn.isStreaming ? (
                    <div className="mt-3 flex flex-col gap-2">
                      <div className="flex items-center gap-1.5 text-[11px]">
                        <button
                          type="button"
                          aria-label="Helpful answer"
                          onClick={() => {
                            const next: TurnFeedbackRating | null =
                              turn.feedbackRating === 1 ? null : 1;
                            onSubmitFeedback(
                              turn.persistedTurnId ?? "",
                              next,
                              next === null ? null : turn.feedbackComment,
                            );
                          }}
                          className={`inline-flex items-center gap-1 rounded-lg border px-2 py-0.5 transition ${
                            turn.feedbackRating === 1
                              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700"
                              : "border-[var(--divider-subtle)] text-[var(--text-muted)] hover:bg-[var(--hover-surface)] hover:text-[var(--text-primary)]"
                          }`}
                        >
                          <span aria-hidden="true">▲</span>
                          <span>Helpful</span>
                        </button>
                        <button
                          type="button"
                          aria-label="Needs improvement"
                          onClick={() => {
                            const next: TurnFeedbackRating | null =
                              turn.feedbackRating === -1 ? null : -1;
                            onSubmitFeedback(
                              turn.persistedTurnId ?? "",
                              next,
                              next === null ? null : turn.feedbackComment,
                            );
                            if (next === -1) {
                              setOpenCommentTurnId(turn.persistedTurnId ?? null);
                              setCommentDraft(turn.feedbackComment ?? "");
                            }
                          }}
                          className={`inline-flex items-center gap-1 rounded-lg border px-2 py-0.5 transition ${
                            turn.feedbackRating === -1
                              ? "border-rose-500/40 bg-rose-500/10 text-rose-700"
                              : "border-[var(--divider-subtle)] text-[var(--text-muted)] hover:bg-[var(--hover-surface)] hover:text-[var(--text-primary)]"
                          }`}
                        >
                          <span aria-hidden="true">▼</span>
                          <span>Issue</span>
                        </button>
                        {turn.feedbackRating !== null &&
                        turn.feedbackRating !== undefined ? (
                          <button
                            type="button"
                            onClick={() => {
                              const targetId = turn.persistedTurnId ?? "";
                              if (openCommentTurnId === targetId) {
                                setOpenCommentTurnId(null);
                              } else {
                                setOpenCommentTurnId(targetId);
                                setCommentDraft(turn.feedbackComment ?? "");
                              }
                            }}
                            className="ml-1 text-[11px] text-[var(--text-muted)] underline-offset-2 hover:underline"
                          >
                            {turn.feedbackComment ? "Edit note" : "Add note"}
                          </button>
                        ) : null}
                      </div>

                      {openCommentTurnId === turn.persistedTurnId &&
                      turn.feedbackRating ? (
                        <div className="flex items-center gap-2">
                          <input
                            type="text"
                            maxLength={1000}
                            value={commentDraft}
                            onChange={(e) => setCommentDraft(e.target.value)}
                            placeholder="Optional note (PII scrubbed before saving)…"
                            className="min-w-0 flex-1 rounded-lg border border-[var(--input-border)] bg-[var(--input-bg)] px-2.5 py-1 text-xs text-[var(--text-primary)] focus:border-[var(--input-focus-border)] focus:outline-none"
                          />
                          <button
                            type="button"
                            onClick={() => {
                              onSubmitFeedback(
                                turn.persistedTurnId ?? "",
                                turn.feedbackRating ?? 1,
                                commentDraft,
                              );
                              setOpenCommentTurnId(null);
                            }}
                            className="primary-cta rounded-full px-3 py-1 text-[11px] font-semibold"
                          >
                            Save
                          </button>
                        </div>
                      ) : null}
                    </div>
                  ) : null}
                </article>
              );
            })}
          </div>
        )}
      </div>

      {/* Inline Collapsible Citations & Parent Context Drawer (Collapsed by Default) */}
      {answerResponse ? (
        <div className="border-t border-[var(--divider-subtle)]">
          <button
            type="button"
            aria-expanded={citationsOpen}
            onClick={() => setCitationsOpen((open) => !open)}
            className="flex w-full items-center justify-between gap-2 px-5 py-3 text-left text-xs font-medium text-[var(--text-secondary)] transition hover:bg-[var(--hover-surface)] hover:text-[var(--text-primary)]"
          >
            <span className="inline-flex items-center gap-2">
              <img
                src="/icons/citation-layers.png"
                alt=""
                width={17}
                height={17}
                draggable={false}
                className="h-[17px] w-[17px] shrink-0 select-none object-contain"
              />
              <span className="font-semibold text-[var(--text-primary)]">
                Citations · {citations.length}
              </span>
              <span className="text-[var(--text-muted)]">
                Parent context &amp; [0, 1] coordinates
              </span>
            </span>
            <svg
              className={`h-4 w-4 text-[var(--text-muted)] transition-transform ${
                citationsOpen ? "rotate-180" : ""
              }`}
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.8"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="m6 9 6 6 6-6" />
            </svg>
          </button>

          {citationsOpen ? (
            <div className="max-h-96 divide-y divide-[var(--divider-subtle)] overflow-y-auto border-t border-[var(--divider-subtle)] px-5">
              {citations.length === 0 ? (
                <p className="py-4 text-xs text-[var(--text-muted)]">
                  Zero authorized citations returned for the focused turn.
                </p>
              ) : (
                citations.map((citation, idx) => {
                  const oneBased = idx + 1;
                  const chunkKey = `${citation.parent_chunk_id}:${citation.child_chunk_id}`;
                  const isExpanded = Boolean(expandedChunks[chunkKey]);
                  const isActive = activeCitationIndex === idx;

                  return (
                    <div key={chunkKey} className="py-3.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            data-selected={isActive ? "true" : "false"}
                            onClick={() =>
                              onSelectCitation(idx, citation.page_no)
                            }
                            className="citation-inline-badge inline-flex items-center justify-center px-1.5 py-[1px] text-xs"
                          >
                            [{oneBased}]
                          </button>
                          <span className="text-xs font-semibold text-[var(--text-primary)]">
                            {citation.document_title}
                          </span>
                          <span className="font-mono text-[11px] text-[var(--text-muted)]">
                            v{citation.version_num}
                            {citation.page_no !== null
                              ? ` · p.${citation.page_no}`
                              : ""}
                            {` · ${citation.rerank_score.toFixed(3)}`}
                          </span>
                        </div>

                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() =>
                              onSelectCitation(idx, citation.page_no)
                            }
                            className="icon-trigger inline-flex items-center gap-1 rounded-lg px-2 py-1 text-xs font-medium"
                          >
                            <img
                              src="/icons/grounding-pin.png"
                              alt=""
                              width={14}
                              height={14}
                              draggable={false}
                              className="h-3.5 w-3.5 shrink-0 select-none object-contain"
                            />
                            <span>Highlight · {citation.bboxes.length}</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => toggleChunkExpanded(chunkKey)}
                            className="rounded-lg px-2 py-1 text-xs font-medium text-[var(--text-muted)] transition hover:bg-[var(--hover-surface)] hover:text-[var(--text-primary)]"
                          >
                            {isExpanded ? "Hide Parent" : "Parent Context"}
                          </button>
                        </div>
                      </div>

                      {citation.section_path.length > 0 ? (
                        <p className="mt-1 font-mono text-[11px] text-[var(--text-muted)]">
                          {citation.section_path.join(" › ")}
                        </p>
                      ) : null}

                      <p className="mt-2 border-l-2 border-[#2563EB] pl-3 text-xs leading-relaxed text-[var(--text-secondary)]">
                        {citation.child_text}
                      </p>

                      {isExpanded ? (
                        <div className="mt-2.5 border-t border-[var(--divider-subtle)] pt-2.5">
                          <p className="text-[11px] font-medium text-[var(--text-muted)]">
                            Expanded Parent Context (PII-Scrubbed under FORCE
                            RLS)
                          </p>
                          <p className="mt-1 whitespace-pre-wrap text-xs leading-relaxed text-[var(--text-secondary)]">
                            {citation.parent_text}
                          </p>
                        </div>
                      ) : null}
                    </div>
                  );
                })
              )}
            </div>
          ) : null}
        </div>
      ) : null}

      {/* Integrated Bottom Query Composer (Separated Purely by 1px Hairline) */}
      <form
        onSubmit={handleFormSubmit}
        className="border-t border-[var(--divider-subtle)] p-4 sm:px-5"
      >
        <label htmlFor="grounded-query-input" className="sr-only">
          Grounded Answer Query
        </label>
        <textarea
          id="grounded-query-input"
          rows={2}
          maxLength={4096}
          value={queryText}
          onChange={(e) => onQueryTextChange(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder={
            activePersona
              ? `Ask a grounded question as ${activePersona.user_id}…`
              : "Waiting for demo persona bootstrap…"
          }
          disabled={!activePersona || isSubmitting}
          className="w-full resize-none rounded-xl border border-[var(--input-border)] bg-[var(--input-bg)] px-3.5 py-2.5 text-sm leading-relaxed text-[var(--text-primary)] placeholder:text-[var(--input-placeholder)] transition focus:border-[var(--input-focus-border)] focus:outline-none focus:ring-2 focus:ring-[var(--input-focus-ring)] disabled:opacity-50"
        />

        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2">
          <span className="font-mono text-[11px] text-[var(--text-muted)]">
            {sessionEnabled && sessionTurnCount > 0
              ? "Follow-up turn · shared cache auto-bypassed · SSE · ⌘↵"
              : "POST /api/v1/answer/stream · ⌘↵ to execute"}
          </span>
          <div className="flex items-center gap-2">
            {isSubmitting ? (
              <button
                type="button"
                onClick={onCancelStream}
                className="rounded-full border border-[var(--divider-strong)] px-3.5 py-1.5 text-xs font-semibold text-[var(--text-primary)] transition hover:bg-[var(--hover-surface)]"
              >
                Stop
              </button>
            ) : null}
            <button
              type="submit"
              disabled={!activePersona || isSubmitting || !queryText.trim()}
              className="primary-cta inline-flex items-center rounded-full px-4 py-1.5 text-xs font-semibold disabled:cursor-not-allowed disabled:opacity-45"
            >
              {isSubmitting ? "Streaming…" : "Execute Query"}
            </button>
          </div>
        </div>
      </form>
    </section>
  );
}
