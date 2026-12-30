"use client";

import React, { useEffect, useState } from "react";
import { ApiClientError, fetchAuditLogs } from "@/lib/api";
import type {
  AuditLogCategory,
  AuditLogListResponse,
  AuditLogQueryParams,
  AuditLogRead,
} from "@/lib/types";

type TimeWindowPreset = "all" | "1h" | "24h" | "7d";

const PAGE_LIMIT = 25;

const CATEGORY_OPTIONS: readonly {
  readonly value: AuditLogCategory | "all";
  readonly label: string;
}[] = [
  { value: "all", label: "All" },
  { value: "authz", label: "Authz" },
  { value: "pii", label: "PII" },
  { value: "documents", label: "Documents" },
  { value: "tenant", label: "Tenant" },
  { value: "sessions", label: "Sessions" },
];

const TIME_WINDOW_MS: Record<Exclude<TimeWindowPreset, "all">, number> = {
  "1h": 60 * 60 * 1000,
  "24h": 24 * 60 * 60 * 1000,
  "7d": 7 * 24 * 60 * 60 * 1000,
};

function badgeForAction(action: string): { label: string; className: string } {
  if (
    action.endsWith(".deny") ||
    action.endsWith(".failed") ||
    action.endsWith("_blocked")
  ) {
    return {
      label: "Security Event",
      className:
        "border-rose-500/30 bg-rose-500/10 text-rose-600",
    };
  }
  if (
    action.startsWith("pii.") ||
    action === "document.page.render_unredacted"
  ) {
    return {
      label: "PII",
      className:
        "border-amber-500/30 bg-amber-500/10 text-amber-700",
    };
  }
  if (
    action.startsWith("tenant.") ||
    action.startsWith("document.share.") ||
    action.startsWith("document.upload.") ||
    action === "document.deleted" ||
    action.startsWith("demo.acl.")
  ) {
    return {
      label: "Mutation",
      className:
        "border-[#2563EB]/30 bg-[#2563EB]/10 text-[#2563EB]",
    };
  }
  return {
    label: "Event",
    className:
      "border-[var(--divider-strong)] bg-[var(--active-surface)] text-[var(--text-secondary)]",
  };
}

function formatTimestamp(iso: string): string {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return iso;
  }
  return parsed.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, "Z");
}

function truncateId(value: string): string {
  if (value.length <= 14) {
    return value;
  }
  return `${value.slice(0, 8)}…${value.slice(-4)}`;
}

export interface AuditLogPanelProps {
  readonly token: string;
  readonly tenantId: string;
}

export function AuditLogPanel({
  token,
  tenantId,
}: AuditLogPanelProps): React.JSX.Element {
  const [category, setCategory] = useState<AuditLogCategory | "all">("all");
  const [timeWindow, setTimeWindow] = useState<TimeWindowPreset>("all");
  const [actorInput, setActorInput] = useState<string>("");
  const [actionInput, setActionInput] = useState<string>("");
  const [docInput, setDocInput] = useState<string>("");

  const [appliedActor, setAppliedActor] = useState<string>("");
  const [appliedAction, setAppliedAction] = useState<string>("");
  const [appliedDoc, setAppliedDoc] = useState<string>("");
  const [offset, setOffset] = useState<number>(0);
  const [refreshNonce, setRefreshNonce] = useState<number>(0);

  const [data, setData] = useState<AuditLogListResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  useEffect(() => {
    setOffset(0);
    setExpandedId(null);
  }, [tenantId]);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(null);

    const params: AuditLogQueryParams = {
      limit: PAGE_LIMIT,
      offset,
      ...(category !== "all" ? { category } : {}),
      ...(appliedActor ? { actor_id: appliedActor } : {}),
      ...(appliedDoc ? { document_id: appliedDoc } : {}),
      ...(appliedAction
        ? appliedAction.endsWith("*")
          ? { action_prefix: appliedAction.slice(0, -1) }
          : { action: appliedAction }
        : {}),
      ...(timeWindow !== "all"
        ? {
            since: new Date(
              Date.now() - TIME_WINDOW_MS[timeWindow],
            ).toISOString(),
          }
        : {}),
    };

    void fetchAuditLogs(token, params, { signal: controller.signal })
      .then((res) => {
        if (!controller.signal.aborted) {
          setData(res);
        }
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) {
          return;
        }
        setError(
          err instanceof ApiClientError
            ? err.message
            : "Unable to load audit logs.",
        );
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      });

    return () => controller.abort();
  }, [
    token,
    tenantId,
    category,
    timeWindow,
    appliedActor,
    appliedAction,
    appliedDoc,
    offset,
    refreshNonce,
  ]);

  const handleApplyFilters = (e: React.FormEvent) => {
    e.preventDefault();
    setOffset(0);
    setExpandedId(null);
    setAppliedActor(actorInput.trim());
    setAppliedAction(actionInput.trim());
    setAppliedDoc(docInput.trim());
  };

  const handleResetFilters = () => {
    setCategory("all");
    setTimeWindow("all");
    setActorInput("");
    setActionInput("");
    setDocInput("");
    setAppliedActor("");
    setAppliedAction("");
    setAppliedDoc("");
    setOffset(0);
    setExpandedId(null);
  };

  const items: readonly AuditLogRead[] = data?.items ?? [];
  const total = data?.total ?? 0;
  const startIdx = total === 0 ? 0 : offset + 1;
  const endIdx = Math.min(offset + items.length, total);

  return (
    <div className="space-y-3">
      {/* Category Pills + Time Window + Refresh */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1">
          {CATEGORY_OPTIONS.map((opt) => {
            const active = category === opt.value;
            return (
              <button
                key={opt.value}
                type="button"
                onClick={() => {
                  setCategory(opt.value);
                  setOffset(0);
                }}
                className={`rounded-full px-3 py-1 text-xs font-medium transition ${
                  active
                    ? "bg-[#2563EB] text-white"
                    : "border border-[var(--divider-subtle)] text-[var(--text-secondary)] hover:bg-[var(--hover-surface)]"
                }`}
              >
                {opt.label}
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-2">
          <div className="relative inline-flex items-center">
            <select
              aria-label="Audit log time window"
              value={timeWindow}
              onChange={(e) => {
                const val = e.target.value as TimeWindowPreset;
                setTimeWindow(val);
                setOffset(0);
              }}
              className="appearance-none rounded-lg border border-[var(--divider-strong)] bg-[var(--input-bg)] py-1 pl-2.5 pr-7 text-xs font-medium text-[var(--text-primary)] transition hover:border-[var(--text-muted)] focus:border-[#2563EB] focus:outline-none"
            >
              <option value="all">All time</option>
              <option value="1h">Last 1h</option>
              <option value="24h">Last 24h</option>
              <option value="7d">Last 7d</option>
            </select>
            <svg
              aria-hidden="true"
              className="pointer-events-none absolute right-2 h-3.5 w-3.5 text-[var(--text-muted)]"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="m6 9 6 6 6-6" />
            </svg>
          </div>
          <button
            type="button"
            onClick={() => setRefreshNonce((n) => n + 1)}
            disabled={loading}
            className="rounded-lg border border-[var(--divider-subtle)] px-2.5 py-1 text-xs font-medium text-[var(--text-secondary)] transition hover:bg-[var(--hover-surface)] hover:text-[var(--text-primary)] disabled:opacity-45"
          >
            {loading ? "Syncing…" : "Refresh"}
          </button>
        </div>
      </div>

      {/* Text Filters */}
      <form
        onSubmit={handleApplyFilters}
        className="grid grid-cols-1 gap-2 rounded-2xl border border-[var(--divider-subtle)] bg-[var(--input-bg)] p-3 sm:grid-cols-12"
      >
        <input
          type="text"
          value={actorInput}
          onChange={(e) => setActorInput(e.target.value)}
          placeholder="actor_id (exact)"
          className="rounded-lg border border-[var(--divider-strong)] bg-transparent px-2.5 py-1.5 font-mono text-xs text-[var(--text-primary)] focus:border-[#2563EB] focus:outline-none sm:col-span-3"
        />
        <input
          type="text"
          value={actionInput}
          onChange={(e) => setActionInput(e.target.value)}
          placeholder="action or prefix* (e.g. pii.*)"
          className="rounded-lg border border-[var(--divider-strong)] bg-transparent px-2.5 py-1.5 font-mono text-xs text-[var(--text-primary)] focus:border-[#2563EB] focus:outline-none sm:col-span-4"
        />
        <input
          type="text"
          value={docInput}
          onChange={(e) => setDocInput(e.target.value)}
          placeholder="document_id (UUID)"
          className="rounded-lg border border-[var(--divider-strong)] bg-transparent px-2.5 py-1.5 font-mono text-xs text-[var(--text-primary)] focus:border-[#2563EB] focus:outline-none sm:col-span-3"
        />
        <div className="flex items-center justify-end gap-1.5 sm:col-span-2">
          <button
            type="submit"
            disabled={loading}
            className="primary-cta rounded-full px-3 py-1.5 text-xs font-semibold disabled:opacity-45"
          >
            Apply
          </button>
          <button
            type="button"
            onClick={handleResetFilters}
            className="rounded-full border border-[var(--divider-subtle)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:bg-[var(--hover-surface)]"
          >
            Reset
          </button>
        </div>
      </form>

      {error ? (
        <p className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600">
          {error}
        </p>
      ) : null}

      {/* Audit Entries */}
      <div className="divide-y divide-[var(--divider-subtle)] rounded-2xl border border-[var(--divider-subtle)] bg-[var(--input-bg)]">
        {loading && items.length === 0 ? (
          <p className="py-8 text-center text-xs text-[var(--text-muted)]">
            Loading audit trail…
          </p>
        ) : items.length === 0 ? (
          <p className="py-8 text-center text-xs text-[var(--text-muted)]">
            No audit log entries match the selected filters.
          </p>
        ) : (
          items.map((entry) => {
            const badge = badgeForAction(entry.action);
            const isExpanded = expandedId === entry.id;
            return (
              <div key={entry.id} className="px-3.5 py-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 flex-wrap items-center gap-2">
                    <span
                      className={`inline-flex shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${badge.className}`}
                    >
                      {badge.label}
                    </span>
                    <span className="truncate font-mono text-xs font-medium text-[var(--text-primary)]">
                      {entry.action}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-[11px] text-[var(--text-muted)]">
                      {formatTimestamp(entry.created_at)}
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedId((prev) =>
                          prev === entry.id ? null : entry.id,
                        )
                      }
                      className="rounded-md px-2 py-0.5 text-[11px] font-medium text-[#2563EB] transition hover:bg-[#2563EB]/10"
                    >
                      {isExpanded ? "Hide" : "Details"}
                    </button>
                  </div>
                </div>

                <div className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-0.5 text-[11px] text-[var(--text-secondary)]">
                  <span>
                    Actor:{" "}
                    <span className="font-mono text-[var(--text-primary)]">
                      {entry.actor_id}
                    </span>
                  </span>
                  {entry.document_id ? (
                    <span title={entry.document_id}>
                      Doc:{" "}
                      <span className="font-mono text-[var(--text-primary)]">
                        {truncateId(entry.document_id)}
                      </span>
                    </span>
                  ) : null}
                  {entry.ip_address ? (
                    <span>
                      IP:{" "}
                      <span className="font-mono text-[var(--text-primary)]">
                        {entry.ip_address}
                      </span>
                    </span>
                  ) : null}
                </div>

                {isExpanded ? (
                  <pre className="mt-2 max-h-52 overflow-auto rounded-xl border border-[var(--divider-subtle)] bg-[var(--bg-canvas-top)] p-2.5 font-mono text-[11px] text-[var(--text-primary)]">
                    {JSON.stringify(entry.details_json, null, 2)}
                  </pre>
                ) : null}
              </div>
            );
          })
        )}
      </div>

      {/* Pagination */}
      <div className="flex items-center justify-between text-xs text-[var(--text-muted)]">
        <span className="font-mono text-[11px]">
          Showing {startIdx}–{endIdx} of {total}
        </span>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={loading || offset === 0}
            onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_LIMIT))}
            className="rounded-full border border-[var(--divider-subtle)] px-3 py-1 text-xs font-medium text-[var(--text-secondary)] hover:bg-[var(--hover-surface)] disabled:opacity-40"
          >
            Previous
          </button>
          <button
            type="button"
            disabled={loading || !data?.has_more}
            onClick={() => setOffset((prev) => prev + PAGE_LIMIT)}
            className="rounded-full border border-[var(--divider-subtle)] px-3 py-1 text-xs font-medium text-[var(--text-secondary)] hover:bg-[var(--hover-surface)] disabled:opacity-40"
          >
            Next
          </button>
        </div>
      </div>
    </div>
  );
}
