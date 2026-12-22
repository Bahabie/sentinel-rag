"use client";

import React from "react";
import type { DemoPersonaBootstrapItem } from "@/lib/types";

export interface TopSecurityBarProps {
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

function getTenantBadgeClasses(tenantName: string): string {
  if (tenantName === "PROJECT-FALCON") {
    return "border-cyan-500/50 bg-cyan-950/50 text-cyan-200";
  }
  if (tenantName === "PROJECT-ORION") {
    return "border-amber-500/50 bg-amber-950/40 text-amber-200";
  }
  return "border-slate-600 bg-slate-800 text-slate-200";
}

export function TopSecurityBar({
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
  return (
    <header className="border-b border-slate-800 bg-[#0c111d]">
      {/* Primary Security Telemetry & OpenFGA Live Revocation Bar */}
      <div className="mx-auto flex max-w-[1720px] flex-col gap-3 px-4 py-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2.5">
            <span className="inline-block h-2.5 w-2.5 bg-amber-400" />
            <span className="font-mono text-sm font-semibold tracking-wider text-slate-100">
              SENTINEL-RAG
            </span>
          </div>
          <span className="border border-slate-700/80 bg-slate-900/90 px-2 py-0.5 font-mono text-[11px] tracking-wide text-slate-300">
            ZERO-TRUST WORKBENCH
          </span>
          <span
            className={`border px-2 py-0.5 font-mono text-[11px] uppercase tracking-wide ${
              bootstrapStatus === "ready"
                ? "border-emerald-500/40 bg-emerald-950/40 text-emerald-300"
                : bootstrapStatus === "loading"
                  ? "border-slate-600 bg-slate-900 text-slate-300"
                  : "border-rose-500/50 bg-rose-950/40 text-rose-300"
            }`}
          >
            API:{" "}
            {bootstrapStatus === "ready"
              ? "CONNECTED"
              : bootstrapStatus === "loading"
                ? "BOOTSTRAPPING"
                : "OFFLINE / LOCKED"}
          </span>
          <span className="border border-slate-800 bg-slate-950/80 px-2 py-0.5 font-mono text-[11px] text-slate-400">
            JWT: IN-MEMORY ONLY
          </span>
          <button
            type="button"
            onClick={onRefreshBootstrap}
            disabled={bootstrapStatus === "loading"}
            className="border border-slate-700 bg-slate-900 px-2.5 py-0.5 font-mono text-[11px] text-slate-300 transition hover:border-slate-500 hover:text-white disabled:cursor-not-allowed disabled:opacity-50"
          >
            Refresh Tokens
          </button>
        </div>

        {/* Live 0-ms OpenFGA ReBAC Revocation Control */}
        <div className="flex flex-wrap items-center gap-2.5 border border-slate-800 bg-[#090d16] px-3 py-1.5">
          <div className="flex flex-col">
            <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
              OpenFGA 0-ms Tuple Control | Restricted M&amp;A Memo
            </span>
            <div className="flex flex-wrap items-center gap-2 pt-0.5">
              <span className="font-mono text-xs text-slate-300">
                {revocableTargetUserId || "alex.mercer@partner.example"}
              </span>
              <span
                className={`border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider ${
                  partnerViewerGranted
                    ? "border-emerald-500/50 bg-emerald-950/50 text-emerald-300"
                    : "border-rose-500/50 bg-rose-950/50 text-rose-300"
                }`}
              >
                VIEWER: {partnerViewerGranted ? "GRANTED" : "REVOKED"}
              </span>
              {aclStatusNote ? (
                <span className="font-mono text-[11px] text-amber-300">
                  {aclStatusNote}
                </span>
              ) : null}
            </div>
          </div>

          <button
            type="button"
            onClick={onTogglePartnerAcl}
            disabled={!canToggleAcl || aclToggling || bootstrapStatus !== "ready"}
            className={`ml-auto border px-3 py-1.5 font-mono text-xs font-semibold uppercase tracking-wider transition disabled:cursor-not-allowed disabled:opacity-45 ${
              partnerViewerGranted
                ? "border-rose-500/70 bg-rose-950/60 text-rose-200 hover:border-rose-400 hover:bg-rose-900/60"
                : "border-emerald-500/70 bg-emerald-950/60 text-emerald-200 hover:border-emerald-400 hover:bg-emerald-900/60"
            }`}
          >
            {aclToggling
              ? "Updating Tuple..."
              : partnerViewerGranted
                ? "Revoke Access"
                : "Grant Access"}
          </button>
        </div>
      </div>

      {/* Persona Switcher & Active Security Context */}
      {personas.length > 0 ? (
        <div className="border-t border-slate-800/90 bg-[#090d16]/75">
          <div className="mx-auto flex max-w-[1720px] flex-col gap-2.5 px-4 py-2.5 xl:flex-row xl:items-center xl:justify-between">
            <div className="flex flex-wrap items-center gap-2">
              <span className="mr-1 font-mono text-[11px] uppercase tracking-wider text-slate-400">
                Active Persona:
              </span>
              {personas.map((persona) => {
                const isSelected =
                  activePersona?.persona_key === persona.persona_key;
                return (
                  <button
                    key={persona.persona_key}
                    type="button"
                    onClick={() => onSelectPersona(persona.persona_key)}
                    className={`flex items-center gap-2 border px-3 py-1.5 text-left transition ${
                      isSelected
                        ? "border-amber-400 bg-amber-400/10 text-slate-100"
                        : "border-slate-800 bg-[#0d1320] text-slate-300 hover:border-slate-600 hover:text-white"
                    }`}
                  >
                    <span
                      className={`border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${getTenantBadgeClasses(
                        persona.tenant_name,
                      )}`}
                    >
                      {persona.tenant_name}
                    </span>
                    <span className="text-xs font-medium">
                      {persona.user_id}
                    </span>
                    <span className="font-mono text-[10px] text-slate-400">
                      [{persona.roles.join(", ")}]
                    </span>
                  </button>
                );
              })}
            </div>

            {activePersona ? (
              <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-400">
                <span>TENANT_UUID:</span>
                <span className="border border-slate-800 bg-slate-950 px-1.5 py-0.5 text-slate-300">
                  {activePersona.tenant_id.slice(0, 8)}...
                </span>
                <span>ACTOR:</span>
                <span className="border border-slate-800 bg-slate-950 px-1.5 py-0.5 text-slate-200">
                  {activePersona.user_id}
                </span>
                <span>RBAC:</span>
                {activePersona.roles.map((role) => (
                  <span
                    key={role}
                    className="border border-slate-700 bg-slate-900 px-1.5 py-0.5 uppercase text-amber-300"
                  >
                    {role}
                  </span>
                ))}
              </div>
            ) : null}
          </div>
        </div>
      ) : null}

      {/* Graceful Offline / Local Demo Bootstrap Instructions */}
      {bootstrapStatus === "error" || showSeedReminder ? (
        <div className="border-t border-amber-500/40 bg-amber-950/20">
          <div className="mx-auto max-w-[1720px] px-4 py-3">
            <div className="flex flex-col gap-2 lg:flex-row lg:items-start lg:justify-between">
              <div>
                <p className="font-mono text-xs font-semibold uppercase tracking-wider text-amber-300">
                  {bootstrapStatus === "error"
                    ? "Local Demo Bootstrap Unavailable"
                    : "Demo Corpus Not Detected in Active Tenant"}
                </p>
                <p className="mt-1 text-xs text-slate-300">
                  {bootstrapError ??
                    "No seeded demo PDFs were returned for PROJECT-FALCON. Run the idempotent demo seeder and start the local API with demo routes enabled:"}
                </p>
              </div>
              <button
                type="button"
                onClick={onRefreshBootstrap}
                className="self-start border border-amber-400/70 bg-amber-400/10 px-3 py-1 font-mono text-xs text-amber-200 transition hover:bg-amber-400/20"
              >
                Retry Connection
              </button>
            </div>
            <pre className="mt-2.5 overflow-x-auto border border-slate-800 bg-[#070a11] p-2.5 font-mono text-xs leading-relaxed text-slate-200">
              {`uv run python scripts/seed_demo.py
ENABLE_LOCAL_DEMO_ROUTES=true uv run uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
pnpm --dir web dev`}
            </pre>
          </div>
        </div>
      ) : null}
    </header>
  );
}
