"use client";

import React, { useEffect, useRef, useState } from "react";
import type { DemoPersonaBootstrapItem, WorkbenchTheme } from "@/lib/types";

export interface TopSecurityBarProps {
  readonly theme: WorkbenchTheme;
  readonly onToggleTheme: (theme: WorkbenchTheme) => void;
  readonly bootstrapStatus: "loading" | "ready" | "error";
  readonly bootstrapError: string | null;
  readonly personas: readonly DemoPersonaBootstrapItem[];
  readonly activePersona: DemoPersonaBootstrapItem | null;
  readonly onSelectPersona: (personaKey: string) => void;
  readonly onRefreshBootstrap: () => void;
  readonly partnerViewerGranted: boolean;
  readonly revocableTargetUserId: string;
  readonly canToggleAcl: boolean;
  readonly aclToggling: boolean;
  readonly aclStatusNote: string | null;
  readonly onTogglePartnerAcl: () => void;
  readonly showSeedReminder: boolean;
}

function extractPersonaShortName(persona: DemoPersonaBootstrapItem): string {
  const raw = persona.display_name.trim();
  const parenIdx = raw.indexOf("(");
  if (parenIdx > 0) {
    return raw.slice(0, parenIdx).trim();
  }
  return raw || persona.user_id;
}

function extractPersonaRoleSummary(persona: DemoPersonaBootstrapItem): string {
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
  bootstrapStatus,
  bootstrapError,
  personas,
  activePersona,
  onSelectPersona,
  onRefreshBootstrap,
  partnerViewerGranted,
  revocableTargetUserId,
  canToggleAcl,
  aclToggling,
  aclStatusNote,
  onTogglePartnerAcl,
  showSeedReminder,
}: TopSecurityBarProps): React.JSX.Element {
  const [personaMenuOpen, setPersonaMenuOpen] = useState<boolean>(false);
  const switcherRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!personaMenuOpen) {
      return;
    }
    const handlePointerDown = (event: MouseEvent) => {
      if (
        switcherRef.current &&
        event.target instanceof Node &&
        !switcherRef.current.contains(event.target)
      ) {
        setPersonaMenuOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setPersonaMenuOpen(false);
      }
    };
    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [personaMenuOpen]);

  const activeShortName = activePersona
    ? extractPersonaShortName(activePersona)
    : "Bootstrapping";
  const activeInitials = activePersona
    ? extractPersonaInitials(activeShortName)
    : "SR";

  return (
    <header className="glass-header sticky top-0 z-40">
      {/* Tier 1: Brand Identity, Zero-Trust Status, Live 0-ms OpenFGA Control & Theme Switch */}
      <div className="mx-auto flex max-w-[1720px] flex-col gap-3 px-4 py-3 lg:flex-row lg:items-center lg:justify-between lg:px-5">
        {/* Left: Brand Crest + Pure Typography Connection & Security Capsules */}
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-2.5 pr-1">
            <div className="glass-medallion flex h-9 w-9 shrink-0 items-center justify-center rounded-xl">
              <img
                src="/icons/security-lock.png"
                alt=""
                width={22}
                height={22}
                draggable={false}
                className="h-[22px] w-[22px] select-none object-contain"
              />
            </div>
            <div className="flex flex-col">
              <span className="text-sm font-semibold tracking-tight text-[var(--text-primary)]">
                Sentinel-RAG
              </span>
              <span className="text-[11px] font-medium text-[var(--text-muted)]">
                Zero-Trust Grounding Workbench
              </span>
            </div>
          </div>

          {/* Connection Status Capsule (Pure Typography — No Status Dot) */}
          <span
            className={`g-capsule inline-flex items-center rounded-full px-3 py-1 text-xs font-medium ${
              bootstrapStatus === "ready"
                ? "g-pill-positive"
                : bootstrapStatus === "loading"
                  ? "g-pill-neutral"
                  : "g-pill-danger"
            }`}
          >
            {bootstrapStatus === "ready"
              ? "Connected"
              : bootstrapStatus === "loading"
                ? "Connecting"
                : "Offline"}
          </span>

          <span className="g-capsule g-pill-neutral inline-flex items-center rounded-full px-3 py-1 text-xs font-medium">
            In-Memory JWT
          </span>

          <button
            type="button"
            onClick={onRefreshBootstrap}
            disabled={bootstrapStatus === "loading"}
            className="g-capsule g-pill-neutral inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium hover:-translate-y-[0.5px] disabled:cursor-not-allowed disabled:opacity-50"
          >
            <img
              src="/icons/artifact-sync.png"
              alt=""
              width={15}
              height={15}
              draggable={false}
              className="h-[15px] w-[15px] shrink-0 select-none object-contain"
            />
            <span>Refresh Tokens</span>
          </button>
        </div>

        {/* Right: Live 0-ms OpenFGA Partner Tuple Control + 1-Click Dual-Theme Toggle */}
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="glass-well flex flex-wrap items-center gap-2.5 rounded-2xl px-3 py-1.5 sm:rounded-full">
            <div className="glass-medallion flex h-7 w-7 shrink-0 items-center justify-center rounded-lg">
              <img
                src="/icons/acl-toggle.png"
                alt=""
                width={18}
                height={18}
                draggable={false}
                className="h-[18px] w-[18px] select-none object-contain"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="font-medium text-[var(--text-primary)]">
                OpenFGA 0-ms Tuple
              </span>
              <span
                className="hidden font-mono text-xs text-[var(--text-muted)] xl:inline"
                title="Restricted M&A Memo viewer relation principal"
              >
                {revocableTargetUserId || "alex.mercer@partner.example"}
              </span>
              <span
                className={`g-capsule inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ${
                  partnerViewerGranted ? "g-pill-positive" : "g-pill-danger"
                }`}
              >
                {partnerViewerGranted ? "Viewer Granted" : "Viewer Revoked"}
              </span>
              {aclStatusNote ? (
                <span className="g-capsule g-pill-system inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium">
                  {aclStatusNote}
                </span>
              ) : null}
            </div>

            <button
              type="button"
              onClick={onTogglePartnerAcl}
              disabled={
                !canToggleAcl || aclToggling || bootstrapStatus !== "ready"
              }
              className={`g-capsule ml-auto inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-semibold hover:-translate-y-[0.5px] disabled:cursor-not-allowed disabled:opacity-45 ${
                partnerViewerGranted ? "g-pill-danger" : "g-pill-positive"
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
                <path d="M18.36 6.64a9 9 0 1 1-12.73 0" />
                <line x1="12" y1="2" x2="12" y2="12" />
              </svg>
              <span>
                {aclToggling
                  ? "Updating…"
                  : partnerViewerGranted
                    ? "Revoke Partner ACL"
                    : "Grant Partner ACL"}
              </span>
            </button>
          </div>

          {/* 1-Click Dual-Theme Switcher (Daylight Porcelain Default | Executive Midnight) */}
          <div
            role="group"
            aria-label="Color theme"
            className="glass-well inline-flex items-center rounded-full p-0.5"
          >
            <button
              type="button"
              aria-pressed={theme === "porcelain"}
              onClick={() => onToggleTheme("porcelain")}
              className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium transition ${
                theme === "porcelain"
                  ? "g-capsule g-pill-system font-semibold"
                  : "text-[var(--text-muted)] hover:text-[var(--text-primary)]"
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
              <span>Porcelain</span>
            </button>
            <button
              type="button"
              aria-pressed={theme === "midnight"}
              onClick={() => onToggleTheme("midnight")}
              className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium transition ${
                theme === "midnight"
                  ? "g-capsule g-pill-system font-semibold"
                  : "text-[var(--text-muted)] hover:text-[var(--text-primary)]"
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
                <path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z" />
              </svg>
              <span>Midnight</span>
            </button>
          </div>
        </div>
      </div>

      {/* Tier 2: Structured Enterprise Persona Switcher & Verified JWT Identity Passport */}
      {personas.length > 0 && activePersona ? (
        <div className="border-t border-[var(--divider-subtle)]">
          <div className="mx-auto flex max-w-[1720px] flex-col gap-2.5 px-4 py-2.5 lg:flex-row lg:items-center lg:justify-between lg:px-5">
            {/* Left: Structured Persona Switcher Dropdown + Attached Dual-Personas Icon */}
            <div className="flex flex-wrap items-center gap-2.5 min-w-0">
              <div className="flex items-center gap-2">
                <div className="glass-medallion flex h-7 w-7 shrink-0 items-center justify-center rounded-lg">
                  <img
                    src="/icons/tenant-personas.png"
                    alt=""
                    width={18}
                    height={18}
                    draggable={false}
                    className="h-[18px] w-[18px] select-none object-contain"
                  />
                </div>
                <span className="text-xs font-medium text-[var(--text-muted)]">
                  Active Identity
                </span>
              </div>

              <div ref={switcherRef} className="relative max-w-full min-w-0">
                <button
                  type="button"
                  aria-haspopup="listbox"
                  aria-expanded={personaMenuOpen}
                  data-active={personaMenuOpen ? "true" : "false"}
                  onClick={() => setPersonaMenuOpen((open) => !open)}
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
                  <span className="persona-scope shrink-0 rounded-full px-2 py-0.5 font-mono text-xs font-medium">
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

                {/* Frosted Glass Enterprise Persona Menu */}
                {personaMenuOpen ? (
                  <div
                    role="listbox"
                    aria-label="Select demo persona"
                    className="glass-panel absolute left-0 top-full z-50 mt-2 w-[min(92vw,420px)] rounded-2xl p-2"
                  >
                    <div className="px-2.5 py-1.5 text-xs font-medium text-[var(--text-muted)]">
                      Switch Verified Demo Identity &amp; Tenant Scope
                    </div>
                    <div className="space-y-1">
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
                              setPersonaMenuOpen(false);
                              onSelectPersona(persona.persona_key);
                            }}
                            className={`flex w-full items-start gap-2.5 rounded-xl px-2.5 py-2 text-left transition ${
                              isSelected
                                ? "glass-well"
                                : "hover:bg-slate-500/10"
                            }`}
                          >
                            <span className="persona-avatar mt-0.5 inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-full text-xs font-semibold tracking-tight">
                              {initials}
                            </span>
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center justify-between gap-1.5">
                                <span className="text-xs font-semibold text-[var(--text-primary)]">
                                  {shortName}
                                </span>
                                <span className="persona-scope rounded-full px-2 py-0.5 font-mono text-xs font-medium">
                                  {persona.tenant_name}
                                </span>
                              </div>
                              <p className="mt-0.5 truncate text-xs text-[var(--text-muted)]">
                                {roleSummary}
                              </p>
                              <p className="mt-0.5 truncate font-mono text-xs text-[var(--text-subtle)]">
                                {persona.user_id} · [{persona.roles.join(", ")}]
                              </p>
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                ) : null}
              </div>
            </div>

            {/* Right: Verified JWT Claims Passport (Tenant UUID, Principal, RBAC Roles) */}
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="g-capsule g-pill-neutral inline-flex items-center rounded-full px-2.5 py-0.5 font-mono text-xs">
                <span className="mr-1.5 font-sans text-[var(--text-muted)]">
                  Actor
                </span>
                <span>{activePersona.user_id}</span>
              </span>

              <span className="g-capsule g-pill-neutral inline-flex items-center rounded-full px-2.5 py-0.5 font-mono text-xs">
                <span className="mr-1.5 font-sans text-[var(--text-muted)]">
                  Tenant
                </span>
                <span>{activePersona.tenant_id.slice(0, 8)}…</span>
              </span>

              <div className="flex flex-wrap items-center gap-1.5">
                {activePersona.roles.map((role) => (
                  <span
                    key={role}
                    className="g-capsule g-pill-system inline-flex items-center rounded-full px-2.5 py-0.5 font-mono text-xs font-medium"
                  >
                    {role}
                  </span>
                ))}
              </div>
            </div>
          </div>
        </div>
      ) : null}

      {/* Graceful Offline / Local Demo Bootstrap Instructions */}
      {bootstrapStatus === "error" || showSeedReminder ? (
        <div className="border-t border-[var(--divider-subtle)]">
          <div className="mx-auto max-w-[1720px] px-4 py-3 lg:px-5">
            <div className="glass-panel rounded-2xl p-4">
              <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
                <div className="flex items-start gap-3">
                  <div className="glass-medallion flex h-9 w-9 shrink-0 items-center justify-center rounded-xl">
                    <img
                      src="/icons/artifact-sync.png"
                      alt=""
                      width={20}
                      height={20}
                      draggable={false}
                      className="h-5 w-5 select-none object-contain"
                    />
                  </div>
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-semibold text-[var(--text-primary)]">
                        {bootstrapStatus === "error"
                          ? "Local Demo Bootstrap Unavailable"
                          : "Demo Corpus Not Detected in Active Tenant"}
                      </span>
                      <span className="g-capsule g-pill-warning inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium">
                        Action Required
                      </span>
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-[var(--text-muted)]">
                      {bootstrapError ??
                        "No seeded demo PDFs were returned for PROJECT-FALCON. Run the idempotent demo seeder and start the local API with demo routes enabled:"}
                    </p>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={onRefreshBootstrap}
                  className="g-capsule g-pill-system inline-flex items-center gap-1.5 self-start rounded-full px-3.5 py-1.5 text-xs font-semibold hover:-translate-y-[0.5px]"
                >
                  <img
                    src="/icons/artifact-sync.png"
                    alt=""
                    width={15}
                    height={15}
                    draggable={false}
                    className="h-[15px] w-[15px] shrink-0 select-none object-contain"
                  />
                  <span>Retry Connection</span>
                </button>
              </div>

              <pre className="glass-well mt-3 overflow-x-auto rounded-xl p-3 font-mono text-xs leading-relaxed text-[var(--text-primary)]">
                {`uv run python scripts/seed_demo.py
ENABLE_LOCAL_DEMO_ROUTES=true uv run uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
pnpm --dir web dev`}
              </pre>
            </div>
          </div>
        </div>
      ) : null}
    </header>
  );
}
