"use client";

import React, { useEffect, useRef, useState } from "react";
import { SentinelBrandLockup } from "@/components/SentinelBrandLockup";
import {
  hasDocumentUploadRole,
  type ActiveIdentity,
  type DocumentRead,
  type WorkbenchTheme,
} from "@/lib/types";

type HeaderPopoverId = "persona" | "claims" | "acl" | "documents" | "system";

export interface TopSecurityBarProps {
  readonly theme: WorkbenchTheme;
  readonly onToggleTheme: (theme: WorkbenchTheme) => void;
  readonly authMode: "static" | "oidc" | null;
  readonly bootstrapStatus: "loading" | "ready" | "error";
  readonly bootstrapError: string | null;
  readonly personas: readonly ActiveIdentity[];
  readonly activePersona: ActiveIdentity | null;
  readonly onSelectPersona: (personaKey: string) => void;
  readonly onRefreshBootstrap: () => void;
  readonly onOpenTenantModal: () => void;
  readonly onSignOut: () => void;
  readonly partnerViewerGranted: boolean;
  readonly revocableTargetUserId: string;
  readonly canToggleAcl: boolean;
  readonly aclToggling: boolean;
  readonly aclStatusNote: string | null;
  readonly onTogglePartnerAcl: () => void;
  readonly documents: readonly DocumentRead[];
  readonly documentsLoading: boolean;
  readonly documentsError: string | null;
  readonly onRefreshDocuments: () => void;
  readonly selectedDocumentId: string | null;
  readonly onInspectDocument: (doc: DocumentRead) => void;
  readonly onOpenUploadModal: () => void;
  readonly onOpenShareModal: (doc: DocumentRead) => void;
  readonly onOpenDeleteModal: (doc: DocumentRead) => void;
  readonly showSeedReminder: boolean;
}

function formatDocumentStatusBadge(doc: DocumentRead): {
  label: string;
  tone: string;
} {
  if (doc.status === "ready") {
    return { label: "Ready", tone: "text-emerald-600" };
  }
  if (doc.status === "failed") {
    return {
      label: doc.failure_code ? `Failed · ${doc.failure_code}` : "Failed",
      tone: "text-rose-600",
    };
  }
  if (doc.status === "processing") {
    const stage = doc.ingestion_stage;
    const label =
      stage === "parsing"
        ? "Parsing"
        : stage === "scrubbing"
          ? "Scrubbing"
          : stage === "indexing"
            ? "Indexing"
            : "Processing";
    return { label, tone: "text-[#2563EB]" };
  }
  return { label: "Queued", tone: "text-amber-600" };
}

function extractPersonaShortName(persona: ActiveIdentity): string {
  const raw = persona.display_name.trim();
  const parenIdx = raw.indexOf("(");
  if (parenIdx > 0) {
    return raw.slice(0, parenIdx).trim();
  }
  return raw || persona.user_id;
}

function extractPersonaRoleSummary(persona: ActiveIdentity): string {
  const raw = persona.display_name.trim();
  const start = raw.indexOf("(");
  const end = raw.lastIndexOf(")");
  if (start !== -1 && end > start + 1) {
    return raw.slice(start + 1, end).trim();
  }
  return persona.roles.join(", ");
}

function extractPersonaInitials(shortName: string): string {
  const parts = shortName
    .split(/\s+/)
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  const first = parts[0]?.[0] ?? "S";
  const second = parts[1]?.[0] ?? parts[0]?.[1] ?? "";
  return `${first}${second}`.toUpperCase();
}

export function TopSecurityBar({
  theme,
  onToggleTheme,
  authMode,
  bootstrapStatus,
  bootstrapError,
  personas,
  activePersona,
  onSelectPersona,
  onRefreshBootstrap,
  onOpenTenantModal,
  onSignOut,
  partnerViewerGranted,
  revocableTargetUserId,
  canToggleAcl,
  aclToggling,
  aclStatusNote,
  onTogglePartnerAcl,
  documents,
  documentsLoading,
  documentsError,
  onRefreshDocuments,
  selectedDocumentId,
  onInspectDocument,
  onOpenUploadModal,
  onOpenShareModal,
  onOpenDeleteModal,
  showSeedReminder,
}: TopSecurityBarProps): React.JSX.Element {
  const [openPopover, setOpenPopover] = useState<HeaderPopoverId | null>(null);
  const [copiedTenantUuid, setCopiedTenantUuid] = useState<boolean>(false);
  const dockRef = useRef<HTMLDivElement | null>(null);

  const togglePopover = (id: HeaderPopoverId) => {
    setOpenPopover((prev) => (prev === id ? null : id));
  };

  // Close any open header popover immediately when active persona changes.
  useEffect(() => {
    setOpenPopover(null);
  }, [activePersona?.persona_key]);

  useEffect(() => {
    if (openPopover === null) {
      return;
    }
    const handlePointerDown = (event: MouseEvent) => {
      if (
        dockRef.current &&
        event.target instanceof Node &&
        !dockRef.current.contains(event.target)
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

  useEffect(() => {
    if (!copiedTenantUuid) {
      return;
    }
    const timer = window.setTimeout(() => {
      setCopiedTenantUuid(false);
    }, 1600);
    return () => window.clearTimeout(timer);
  }, [copiedTenantUuid]);

  const handleCopyTenantUuid = () => {
    if (!activePersona || typeof navigator === "undefined" || !navigator.clipboard) {
      return;
    }
    void navigator.clipboard.writeText(activePersona.tenant_id).then(() => {
      setCopiedTenantUuid(true);
    });
  };

  const activeShortName = activePersona
    ? extractPersonaShortName(activePersona)
    : "Bootstrapping";
  const activeInitials = activePersona
    ? extractPersonaInitials(activeShortName)
    : "SR";
  const hasInProgressDocs = documents.some(
    (doc) => doc.status === "pending" || doc.status === "processing",
  );
  const canUploadDocs = activePersona
    ? hasDocumentUploadRole(activePersona.roles)
    : false;

  return (
    <header className="glass-header sticky top-0 z-40">
      {/* Single Unified ~58px Executive Top Bar */}
      <div className="mx-auto flex min-h-[58px] max-w-[1720px] flex-wrap items-center justify-between gap-3 px-4 py-2 lg:px-6">
        {/* Left: Original Glassmorphism Vector Brand Emblem & Two-Tone Wordmark Lockup */}
        <SentinelBrandLockup />

        {/* Right: Structured Identity + Interactive Glass Icon Popover Dock */}
        <div
          ref={dockRef}
          className="flex flex-wrap items-center gap-1.5 sm:gap-2"
        >
          {/* 1. Demo Persona Switcher (Demo Mode) or Authenticated Identity Pill (OIDC Mode) */}
          {authMode === "oidc" && activePersona ? (
            <div className="inline-flex items-center gap-2 rounded-full border border-[var(--divider-strong)] bg-[var(--input-bg)] p-1 pr-2.5 text-xs">
              <span className="persona-avatar inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-xs font-semibold tracking-tight">
                {activeInitials}
              </span>
              <span className="max-w-[160px] truncate font-mono font-medium text-[var(--text-primary)]">
                {activePersona.user_id}
              </span>
              <span
                className="persona-divider h-3.5 w-px shrink-0"
                aria-hidden="true"
              />
              <span className="persona-scope hidden shrink-0 rounded-full px-2 py-0.5 font-sans text-[11px] font-medium uppercase tracking-wide sm:inline">
                {activePersona.tenant_name}
              </span>
              <button
                type="button"
                onClick={onSignOut}
                className="ml-0.5 rounded-full px-2 py-0.5 text-[11px] font-medium text-rose-600 transition hover:bg-rose-500/10"
              >
                Sign out
              </button>
            </div>
          ) : personas.length > 0 && activePersona ? (
            <div className="relative">
              <button
                type="button"
                aria-haspopup="listbox"
                aria-expanded={openPopover === "persona"}
                data-active={openPopover === "persona" ? "true" : "false"}
                onClick={() => togglePopover("persona")}
                className="persona-control inline-flex max-w-full min-w-0 items-center gap-2 rounded-full p-1 pr-2.5 text-xs"
              >
                <span className="persona-avatar inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-xs font-semibold tracking-tight">
                  {activeInitials}
                </span>
                <span className="truncate font-semibold tracking-tight">
                  {activeShortName}
                </span>
                <span
                  className="persona-divider h-3.5 w-px shrink-0"
                  aria-hidden="true"
                />
                <span className="persona-scope hidden shrink-0 rounded-full px-2 py-0.5 font-sans text-[11px] font-medium uppercase tracking-wide sm:inline">
                  {activePersona.tenant_name}
                </span>
                <svg
                  className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                >
                  <path d="m7 15 5 5 5-5" />
                  <path d="m7 9 5-5 5 5" />
                </svg>
              </button>

              {openPopover === "persona" ? (
                <div
                  role="listbox"
                  aria-label="Select demo persona"
                  className="glass-popover absolute right-0 top-full z-50 mt-2.5 w-[min(92vw,380px)] rounded-2xl p-2"
                >
                  <div className="px-2.5 py-1.5 text-xs font-medium text-[var(--text-muted)]">
                    Switch Verified Demo Identity
                  </div>
                  <div className="divide-y divide-[var(--divider-subtle)]">
                    {personas.map((persona) => {
                      const isSelected =
                        activePersona.persona_key === persona.persona_key;
                      const shortName = extractPersonaShortName(persona);
                      const roleSummary = extractPersonaRoleSummary(persona);
                      const initials = extractPersonaInitials(shortName);

                      return (
                        <button
                          key={persona.persona_key}
                          type="button"
                          role="option"
                          aria-selected={isSelected}
                          onClick={() => {
                            setOpenPopover(null);
                            onSelectPersona(persona.persona_key);
                          }}
                          className={`flex w-full items-start gap-2.5 rounded-xl px-2.5 py-2.5 text-left transition ${
                            isSelected
                              ? "bg-[var(--active-surface)]"
                              : "hover:bg-[var(--hover-surface)]"
                          }`}
                        >
                          <span className="persona-avatar mt-0.5 inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-full text-xs font-semibold">
                            {initials}
                          </span>
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="text-xs font-semibold text-[var(--text-primary)]">
                                {shortName}
                              </span>
                              <span className="font-sans text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                                {persona.tenant_name}
                              </span>
                            </div>
                            <p className="mt-0.5 truncate text-xs text-[var(--text-muted)]">
                              {roleSummary}
                            </p>
                            <p className="mt-0.5 truncate font-mono text-[11px] text-[var(--text-subtle)]">
                              {persona.user_id}
                            </p>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ) : null}
            </div>
          ) : null}

          {/* 2. Distinct Borderless Security Claims / JWT Inspector Trigger */}
          {activePersona ? (
            <div className="relative">
              <button
                type="button"
                aria-expanded={openPopover === "claims"}
                data-open={openPopover === "claims" ? "true" : "false"}
                onClick={() => togglePopover("claims")}
                title="Inspect verified JWT claims, full Tenant UUID, and RBAC scopes"
                className="icon-trigger inline-flex items-center gap-1.5 rounded-lg px-2 py-1.5 text-xs font-medium"
              >
                <img
                  src="/icons/security-lock.png"
                  alt=""
                  width={18}
                  height={18}
                  draggable={false}
                  className="h-[18px] w-[18px] shrink-0 select-none object-contain"
                />
                <span className="hidden md:inline">Claims</span>
                <span className="hidden font-mono text-[11px] text-[var(--text-muted)] lg:inline">
                  · {activePersona.roles.length}
                </span>
              </button>

              {openPopover === "claims" ? (
                <div className="glass-popover absolute right-0 top-full z-50 mt-2.5 w-[min(92vw,390px)] rounded-2xl p-4">
                  <div className="flex items-center justify-between border-b border-[var(--divider-subtle)] pb-2.5">
                    <span className="text-xs font-semibold text-[var(--text-primary)]">
                      Verified Security Passport
                    </span>
                    <span className="font-sans text-[11px] font-medium text-[var(--text-muted)]">
                      In-Memory JWT
                    </span>
                  </div>

                  <dl className="mt-3 divide-y divide-[var(--divider-subtle)] text-xs">
                    <div className="flex items-center justify-between gap-3 py-2">
                      <dt className="text-[var(--text-muted)]">Principal</dt>
                      <dd className="truncate font-mono text-[var(--text-primary)]">
                        {activePersona.user_id}
                      </dd>
                    </div>

                    <div className="py-2">
                      <div className="flex items-center justify-between gap-2">
                        <dt className="text-[var(--text-muted)]">
                          Tenant UUID
                        </dt>
                        <button
                          type="button"
                          onClick={handleCopyTenantUuid}
                          className="rounded px-1.5 py-0.5 text-[11px] font-medium text-[var(--text-secondary)] transition hover:bg-[var(--hover-surface)] hover:text-[var(--text-primary)]"
                        >
                          {copiedTenantUuid ? "Copied" : "Copy"}
                        </button>
                      </div>
                      <dd className="mt-1 break-all font-mono text-[11px] text-[var(--text-primary)]">
                        {activePersona.tenant_id}
                      </dd>
                    </div>

                    <div className="flex items-start justify-between gap-3 py-2">
                      <dt className="text-[var(--text-muted)]">RBAC Scopes</dt>
                      <dd className="flex flex-wrap justify-end gap-1.5">
                        {activePersona.roles.map((role) => (
                          <span
                            key={role}
                            className="rounded-md border border-[var(--divider-strong)] px-2 py-0.5 font-mono text-[11px] text-[var(--text-secondary)]"
                          >
                            {role}
                          </span>
                        ))}
                      </dd>
                    </div>

                    <div className="flex items-center justify-between gap-3 pt-2">
                      <dt className="text-[var(--text-muted)]">Storage</dt>
                      <dd className="text-[var(--text-secondary)]">
                        React memory only (zero cookies/storage)
                      </dd>
                    </div>
                  </dl>
                </div>
              ) : null}
            </div>
          ) : null}

          <span
            className="mx-0.5 hidden h-5 w-px bg-[var(--divider-subtle)] sm:inline-block"
            aria-hidden="true"
          />

          {/* Tenant & Members Management Modal Trigger */}
          {activePersona ? (
            <button
              type="button"
              onClick={onOpenTenantModal}
              title="Manage tenant overview, member directory, and OpenFGA groups"
              className="icon-trigger inline-flex items-center gap-1.5 rounded-lg px-2 py-1.5 text-xs font-medium"
            >
              <img
                src="/icons/tenant-personas.png"
                alt=""
                width={18}
                height={18}
                draggable={false}
                className="h-[18px] w-[18px] shrink-0 select-none object-contain"
              />
              <span className="hidden lg:inline">Tenant</span>
            </button>
          ) : null}

          {/* 3. OpenFGA 0-ms Partner Tuple Control Popover (Demo Mode Only) */}
          {authMode !== "oidc" ? (
          <div className="relative">
            <button
              type="button"
              aria-expanded={openPopover === "acl"}
              data-open={openPopover === "acl" ? "true" : "false"}
              onClick={() => togglePopover("acl")}
              title="OpenFGA 0-ms Partner Tuple Control (Restricted M&A Memo)"
              className="icon-trigger relative inline-flex items-center gap-1.5 rounded-lg px-2 py-1.5 text-xs font-medium"
            >
              <img
                src="/icons/acl-toggle.png"
                alt=""
                width={18}
                height={18}
                draggable={false}
                className="h-[18px] w-[18px] shrink-0 select-none object-contain"
              />
              <span className="hidden lg:inline">ACL</span>
              {!partnerViewerGranted ? (
                <span
                  className="h-1.5 w-1.5 rounded-full bg-rose-500"
                  title="Partner viewer access currently revoked"
                />
              ) : null}
            </button>

            {openPopover === "acl" ? (
              <div className="glass-popover absolute right-0 top-full z-50 mt-2.5 w-[min(92vw,360px)] rounded-2xl p-4">
                <div className="flex items-center justify-between border-b border-[var(--divider-subtle)] pb-2.5">
                  <div>
                    <p className="text-xs font-semibold text-[var(--text-primary)]">
                      OpenFGA 0-ms Tuple Control
                    </p>
                    <p className="text-[11px] text-[var(--text-muted)]">
                      Restricted M&amp;A Memo · relation: viewer
                    </p>
                  </div>
                  <span
                    className={`text-xs font-medium ${
                      partnerViewerGranted
                        ? "text-[var(--text-secondary)]"
                        : "text-rose-600"
                    }`}
                  >
                    {partnerViewerGranted ? "Granted" : "Revoked"}
                  </span>
                </div>

                <div className="mt-3 space-y-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[var(--text-muted)]">Principal</span>
                    <span className="font-mono text-[var(--text-primary)]">
                      {revocableTargetUserId || "alex.mercer@partner.example"}
                    </span>
                  </div>

                  {aclStatusNote ? (
                    <p className="text-xs font-medium text-[#2563EB]">
                      {aclStatusNote}
                    </p>
                  ) : null}

                  <button
                    type="button"
                    onClick={onTogglePartnerAcl}
                    disabled={
                      !canToggleAcl ||
                      aclToggling ||
                      bootstrapStatus !== "ready"
                    }
                    className={`g-capsule mt-1 flex w-full items-center justify-center gap-1.5 rounded-full px-3.5 py-2 text-xs font-semibold disabled:cursor-not-allowed disabled:opacity-45 ${
                      partnerViewerGranted ? "g-pill-danger" : "g-pill-neutral"
                    }`}
                  >
                    <span>
                      {aclToggling
                        ? "Updating OpenFGA Tuple…"
                        : partnerViewerGranted
                          ? "Revoke Partner ACL"
                          : "Grant Partner ACL"}
                    </span>
                  </button>
                </div>
              </div>
            ) : null}
          </div>
          ) : null}

          {/* 4. Authorized Documents Popover */}
          <div className="relative">
            <button
              type="button"
              aria-expanded={openPopover === "documents"}
              data-open={openPopover === "documents" ? "true" : "false"}
              onClick={() => togglePopover("documents")}
              title="Authorized Documents (OpenFGA ListObjects + FORCE RLS)"
              className="icon-trigger inline-flex items-center gap-1.5 rounded-lg px-2 py-1.5 text-xs font-medium"
            >
              <img
                src="/icons/corpus-folder.png"
                alt=""
                width={18}
                height={18}
                draggable={false}
                className="h-[18px] w-[18px] shrink-0 select-none object-contain"
              />
              <span className="hidden lg:inline">Docs</span>
              <span className="font-mono text-[11px] text-[var(--text-muted)]">
                <span className="mr-1 hidden lg:inline">·</span>
                {documents.length}
              </span>
              {hasInProgressDocs ? (
                <span
                  className="h-1.5 w-1.5 animate-pulse rounded-full bg-[#2563EB]"
                  title="Document ingestion in progress"
                />
              ) : null}
            </button>

            {openPopover === "documents" ? (
              <div className="glass-popover absolute right-0 top-full z-50 mt-2.5 w-[min(92vw,440px)] rounded-2xl p-3">
                <div className="flex items-center justify-between gap-2 border-b border-[var(--divider-subtle)] px-1 pb-2.5">
                  <div>
                    <p className="text-xs font-semibold text-[var(--text-primary)]">
                      Authorized Documents ({documents.length})
                    </p>
                    <p className="text-[11px] text-[var(--text-muted)]">
                      Live OpenFGA scope under PostgreSQL FORCE RLS
                    </p>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {canUploadDocs ? (
                      <button
                        type="button"
                        onClick={() => {
                          setOpenPopover(null);
                          onOpenUploadModal();
                        }}
                        className="primary-cta rounded-full px-2.5 py-1 text-xs font-semibold"
                      >
                        Upload
                      </button>
                    ) : null}
                    <button
                      type="button"
                      onClick={onRefreshDocuments}
                      disabled={documentsLoading || !activePersona}
                      className="rounded-lg px-2 py-1 text-xs font-medium text-[var(--text-secondary)] transition hover:bg-[var(--hover-surface)] hover:text-[var(--text-primary)] disabled:opacity-45"
                    >
                      {documentsLoading ? "Syncing…" : "Refresh"}
                    </button>
                  </div>
                </div>

                <div className="mt-2 max-h-80 divide-y divide-[var(--divider-subtle)] overflow-y-auto">
                  {documentsError ? (
                    <p className="p-2 text-xs text-rose-600">
                      {documentsError}
                    </p>
                  ) : documents.length === 0 ? (
                    <p className="p-4 text-center text-xs text-[var(--text-muted)]">
                      No authorized documents for this persona.
                    </p>
                  ) : (
                    documents.map((doc) => {
                      const isSelected = selectedDocumentId === doc.id;
                      const badge = formatDocumentStatusBadge(doc);
                      const isReady = doc.status === "ready";
                      return (
                        <div
                          key={doc.id}
                          className={`flex flex-col gap-1.5 rounded-xl px-2.5 py-2.5 transition ${
                            isSelected
                              ? "bg-[var(--active-surface)]"
                              : "hover:bg-[var(--hover-surface)]"
                          }`}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <button
                              type="button"
                              onClick={() => {
                                onInspectDocument(doc);
                                setOpenPopover(null);
                              }}
                              className="min-w-0 flex-1 text-left"
                            >
                              <p className="truncate text-xs font-semibold text-[var(--text-primary)]">
                                {doc.title}
                              </p>
                              <p className="mt-0.5 truncate font-mono text-[11px] text-[var(--text-muted)]">
                                {doc.active_version_num !== null
                                  ? `v${doc.active_version_num}`
                                  : "v—"}
                                {doc.page_count !== null
                                  ? ` · ${doc.page_count} ${
                                      doc.page_count === 1 ? "page" : "pages"
                                    }`
                                  : ""}
                                {` · ${doc.id.slice(0, 8)}`}
                              </p>
                            </button>
                            <span
                              className={`shrink-0 text-[11px] font-semibold ${badge.tone}`}
                            >
                              {badge.label}
                            </span>
                          </div>

                          <div className="flex items-center justify-end gap-1.5 text-[11px]">
                            <button
                              type="button"
                              onClick={() => {
                                onInspectDocument(doc);
                                setOpenPopover(null);
                              }}
                              className={`rounded-md px-2 py-0.5 font-medium transition hover:bg-[var(--hover-surface)] ${
                                isSelected
                                  ? "text-[#2563EB]"
                                  : "text-[var(--text-secondary)]"
                              }`}
                            >
                              {isSelected
                                ? "Viewing"
                                : isReady
                                  ? "Inspect"
                                  : "Status"}
                            </button>
                            {doc.status !== "deleted" ? (
                              <>
                                <button
                                  type="button"
                                  onClick={() => {
                                    setOpenPopover(null);
                                    onOpenShareModal(doc);
                                  }}
                                  className="rounded-md px-2 py-0.5 font-medium text-[var(--text-secondary)] transition hover:bg-[var(--hover-surface)] hover:text-[var(--text-primary)]"
                                >
                                  Share
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    setOpenPopover(null);
                                    onOpenDeleteModal(doc);
                                  }}
                                  className="rounded-md px-2 py-0.5 font-medium text-rose-600 transition hover:bg-rose-500/10"
                                >
                                  Delete
                                </button>
                              </>
                            ) : null}
                          </div>
                        </div>
                      );
                    })
                  )}
                </div>
              </div>
            ) : null}
          </div>

          {/* 5. System & Token Health Popover */}
          <div className="relative">
            <button
              type="button"
              aria-label={`System and Token Health: ${
                bootstrapStatus === "ready"
                  ? "Connected"
                  : bootstrapStatus === "loading"
                    ? "Connecting"
                    : "Offline"
              }`}
              aria-expanded={openPopover === "system"}
              data-open={openPopover === "system" ? "true" : "false"}
              onClick={() => togglePopover("system")}
              title={`System & Token Health: ${
                bootstrapStatus === "ready"
                  ? "Connected (In-Memory JWT — click to inspect or refresh)"
                  : bootstrapStatus === "loading"
                    ? "Connecting to Sentinel RAG API…"
                    : "Offline — click for token refresh & setup details"
              }`}
              className="icon-trigger relative inline-flex items-center gap-1.5 rounded-lg px-2 py-1.5 text-xs font-medium"
            >
              <img
                src="/icons/artifact-sync.png"
                alt=""
                width={18}
                height={18}
                draggable={false}
                className="h-[18px] w-[18px] shrink-0 select-none object-contain"
              />
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  bootstrapStatus === "ready"
                    ? "bg-emerald-500"
                    : bootstrapStatus === "loading"
                      ? "bg-slate-400"
                      : "bg-rose-500"
                }`}
              />
            </button>

            {openPopover === "system" ? (
              <div className="glass-popover absolute right-0 top-full z-50 mt-2.5 w-[min(92vw,340px)] rounded-2xl p-4">
                <div className="flex items-center justify-between border-b border-[var(--divider-subtle)] pb-2.5">
                  <span className="text-xs font-semibold text-[var(--text-primary)]">
                    API &amp; Token Status
                  </span>
                  <span
                    className={`text-xs font-medium ${
                      bootstrapStatus === "error"
                        ? "text-rose-600"
                        : "text-[var(--text-secondary)]"
                    }`}
                  >
                    {bootstrapStatus === "ready"
                      ? "Connected"
                      : bootstrapStatus === "loading"
                        ? "Connecting"
                        : "Offline"}
                  </span>
                </div>

                <div className="mt-3 space-y-2.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="text-[var(--text-muted)]">
                      Credential Mode
                    </span>
                    <span className="font-sans font-medium text-[var(--text-primary)]">
                      In-Memory JWT
                    </span>
                  </div>

                  {bootstrapError ? (
                    <p className="text-xs text-rose-600">{bootstrapError}</p>
                  ) : null}

                  <button
                    type="button"
                    onClick={() => {
                      onRefreshBootstrap();
                      setOpenPopover(null);
                    }}
                    disabled={bootstrapStatus === "loading"}
                    className="g-capsule g-pill-neutral mt-1 flex w-full items-center justify-center rounded-full px-3 py-1.5 text-xs font-medium disabled:opacity-45"
                  >
                    {bootstrapStatus === "loading"
                      ? "Refreshing Tokens…"
                      : "Refresh Demo Tokens"}
                  </button>
                </div>
              </div>
            ) : null}
          </div>

          <span
            className="mx-0.5 h-5 w-px bg-[var(--divider-subtle)]"
            aria-hidden="true"
          />

          {/* 6. Single Minimalist Sun / Moon Theme Toggle Button */}
          <button
            type="button"
            onClick={() =>
              onToggleTheme(theme === "porcelain" ? "midnight" : "porcelain")
            }
            aria-label={
              theme === "porcelain"
                ? "Switch to Executive Midnight theme"
                : "Switch to Daylight Porcelain theme"
            }
            title={
              theme === "porcelain"
                ? "Switch to Executive Midnight"
                : "Switch to Daylight Porcelain"
            }
            className="icon-trigger inline-flex h-8 w-8 items-center justify-center rounded-lg"
          >
            {theme === "porcelain" ? (
              <svg
                className="h-4 w-4"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.8"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z" />
              </svg>
            ) : (
              <svg
                className="h-4 w-4"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.8"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <circle cx="12" cy="12" r="4" />
                <path d="M12 2v2" />
                <path d="M12 20v2" />
                <path d="m4.93 4.93 1.41 1.41" />
                <path d="m17.66 17.66 1.41 1.41" />
                <path d="M2 12h2" />
                <path d="M20 12h2" />
                <path d="m6.34 17.66-1.41 1.41" />
                <path d="m19.07 4.93-1.41 1.41" />
              </svg>
            )}
          </button>
        </div>
      </div>

      {/* Slim Offline / Unseeded Setup Callout (Only Shown When Action Is Required) */}
      {bootstrapStatus === "error" || showSeedReminder ? (
        <div className="border-t border-[var(--divider-subtle)] px-4 py-2.5 lg:px-6">
          <div className="mx-auto flex max-w-[1720px] flex-col gap-2 lg:flex-row lg:items-center lg:justify-between">
            <div className="text-xs text-[var(--text-secondary)]">
              <span className="font-semibold text-amber-700">
                {bootstrapStatus === "error"
                  ? "API Offline — "
                  : "Demo Corpus Not Seeded — "}
              </span>
              <span>
                {bootstrapError ??
                  "Run scripts/seed_demo.py and start the API with ENABLE_LOCAL_DEMO_ROUTES=true."}
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <code className="rounded-lg border border-[var(--divider-subtle)] bg-[var(--input-bg)] px-2.5 py-1 font-mono text-[11px] text-[var(--text-primary)]">
                uv run python scripts/seed_demo.py &amp;&amp;
                ENABLE_LOCAL_DEMO_ROUTES=true uv run uvicorn
                backend.app.main:app --port 8000
              </code>
              <button
                type="button"
                onClick={onRefreshBootstrap}
                className="primary-cta rounded-full px-3 py-1 text-xs font-medium"
              >
                Retry
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </header>
  );
}
