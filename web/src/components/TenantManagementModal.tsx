"use client";

import React, { useCallback, useEffect, useState } from "react";
import { AuditLogPanel } from "@/components/AuditLogPanel";
import {
  ApiClientError,
  addTenantGroupMember,
  createTenantGroup,
  createTenantMember,
  deleteTenantGroup,
  deleteTenantMember,
  fetchTenantGroups,
  fetchTenantMembers,
  fetchTenantSummary,
  removeTenantGroupMember,
  updateTenantMember,
} from "@/lib/api";
import {
  ASSIGNABLE_ROLES,
  type ActiveIdentity,
  type TenantGroupRead,
  type TenantMemberRead,
  type TenantSummary,
} from "@/lib/types";

type TenantModalTab = "overview" | "members" | "groups" | "audit";

export interface TenantManagementModalProps {
  readonly open: boolean;
  readonly activeIdentity: ActiveIdentity | null;
  readonly onClose: () => void;
  readonly onDirectoryChanged: () => void;
}

export function TenantManagementModal({
  open,
  activeIdentity,
  onClose,
  onDirectoryChanged,
}: TenantManagementModalProps): React.JSX.Element | null {
  const [tab, setTab] = useState<TenantModalTab>("overview");
  const [summary, setSummary] = useState<TenantSummary | null>(null);
  const [members, setMembers] = useState<readonly TenantMemberRead[]>([]);
  const [groups, setGroups] = useState<readonly TenantGroupRead[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [mutating, setMutating] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<boolean>(false);

  // Add Member form state
  const [newUserId, setNewUserId] = useState<string>("");
  const [newDisplayName, setNewDisplayName] = useState<string>("");
  const [newEmail, setNewEmail] = useState<string>("");
  const [newRoles, setNewRoles] = useState<readonly string[]>(["analyst"]);
  const [newStatus, setNewStatus] = useState<"invited" | "active">("active");

  // Create Group form state
  const [newGroupId, setNewGroupId] = useState<string>("");
  const [newGroupName, setNewGroupName] = useState<string>("");
  const [groupMemberPick, setGroupMemberPick] = useState<Record<string, string>>({});

  const token = activeIdentity?.access_token ?? null;
  const isAdmin = Boolean(activeIdentity?.roles.includes("admin"));

  useEffect(() => {
    if (!isAdmin && tab === "audit") {
      setTab("overview");
    }
  }, [isAdmin, tab]);

  const loadDirectory = useCallback(async () => {
    if (!token) {
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const [s, m, g] = await Promise.all([
        fetchTenantSummary(token),
        fetchTenantMembers(token),
        fetchTenantGroups(token),
      ]);
      setSummary(s);
      setMembers(m);
      setGroups(g);
    } catch (err: unknown) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : "Unable to load tenant directory.",
      );
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    if (!open) {
      return;
    }
    setNotice(null);
    setError(null);
    void loadDirectory();
  }, [open, loadDirectory]);

  useEffect(() => {
    if (!open) {
      return;
    }
    const handleKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        onClose();
      }
    };
    document.addEventListener("keydown", handleKey);
    return () => document.removeEventListener("keydown", handleKey);
  }, [open, onClose]);

  useEffect(() => {
    if (!copiedId) {
      return;
    }
    const timer = window.setTimeout(() => setCopiedId(false), 1500);
    return () => window.clearTimeout(timer);
  }, [copiedId]);

  if (!open || !activeIdentity) {
    return null;
  }

  const toggleNewRole = (role: string) => {
    setNewRoles((prev) =>
      prev.includes(role)
        ? prev.length > 1
          ? prev.filter((r) => r !== role)
          : prev
        : [...prev, role],
    );
  };

  const handleAddMember = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || !newUserId.trim() || !newDisplayName.trim()) {
      return;
    }
    setMutating(true);
    setError(null);
    setNotice(null);
    try {
      await createTenantMember(token, {
        user_id: newUserId,
        display_name: newDisplayName,
        email: newEmail.trim() || null,
        roles: newRoles,
        status: newStatus,
      });
      setNewUserId("");
      setNewDisplayName("");
      setNewEmail("");
      setNewRoles(["analyst"]);
      setNotice("Member added and synced with OpenFGA.");
      await loadDirectory();
      onDirectoryChanged();
    } catch (err: unknown) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : "Failed to add tenant member.",
      );
    } finally {
      setMutating(false);
    }
  };

  const handleToggleSuspend = async (member: TenantMemberRead) => {
    if (!token) {
      return;
    }
    const nextStatus = member.status === "suspended" ? "active" : "suspended";
    setMutating(true);
    setError(null);
    setNotice(null);
    try {
      await updateTenantMember(token, member.id, { status: nextStatus });
      setNotice(
        nextStatus === "suspended"
          ? `${member.user_id} suspended (0-ms enforcement).`
          : `${member.user_id} re-activated.`,
      );
      await loadDirectory();
      onDirectoryChanged();
    } catch (err: unknown) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : "Failed to update member status.",
      );
    } finally {
      setMutating(false);
    }
  };

  const handleToggleMemberAdmin = async (member: TenantMemberRead) => {
    if (!token) {
      return;
    }
    const hasAdmin = member.roles.includes("admin");
    const nextRoles = hasAdmin
      ? member.roles.filter((r) => r !== "admin")
      : [...member.roles, "admin"];
    if (nextRoles.length === 0) {
      setError("Member must retain at least one role.");
      return;
    }
    setMutating(true);
    setError(null);
    setNotice(null);
    try {
      await updateTenantMember(token, member.id, { roles: nextRoles });
      setNotice(`Updated roles for ${member.user_id}.`);
      await loadDirectory();
      onDirectoryChanged();
    } catch (err: unknown) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : "Failed to update member roles.",
      );
    } finally {
      setMutating(false);
    }
  };

  const handleRemoveMember = async (member: TenantMemberRead) => {
    if (!token) {
      return;
    }
    setMutating(true);
    setError(null);
    setNotice(null);
    try {
      await deleteTenantMember(token, member.id);
      setNotice(`Removed ${member.user_id}.`);
      await loadDirectory();
      onDirectoryChanged();
    } catch (err: unknown) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : "Failed to remove member.",
      );
    } finally {
      setMutating(false);
    }
  };

  const handleCreateGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || !newGroupId.trim() || !newGroupName.trim()) {
      return;
    }
    setMutating(true);
    setError(null);
    setNotice(null);
    try {
      await createTenantGroup(token, {
        group_id: newGroupId,
        name: newGroupName,
      });
      setNewGroupId("");
      setNewGroupName("");
      setNotice("Group created.");
      await loadDirectory();
      onDirectoryChanged();
    } catch (err: unknown) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : "Failed to create group.",
      );
    } finally {
      setMutating(false);
    }
  };

  const handleDeleteGroup = async (group: TenantGroupRead) => {
    if (!token) {
      return;
    }
    setMutating(true);
    setError(null);
    setNotice(null);
    try {
      await deleteTenantGroup(token, group.id);
      setNotice(`Deleted group ${group.group_id}.`);
      await loadDirectory();
      onDirectoryChanged();
    } catch (err: unknown) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : "Failed to delete group.",
      );
    } finally {
      setMutating(false);
    }
  };

  const handleAddGroupMember = async (group: TenantGroupRead) => {
    const memberId = groupMemberPick[group.id];
    if (!token || !memberId) {
      return;
    }
    setMutating(true);
    setError(null);
    setNotice(null);
    try {
      await addTenantGroupMember(token, group.id, memberId);
      setGroupMemberPick((prev) => ({ ...prev, [group.id]: "" }));
      setNotice(`Added member to ${group.group_id}.`);
      await loadDirectory();
      onDirectoryChanged();
    } catch (err: unknown) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : "Failed to add member to group.",
      );
    } finally {
      setMutating(false);
    }
  };

  const handleRemoveGroupMember = async (
    group: TenantGroupRead,
    memberId: string,
  ) => {
    if (!token) {
      return;
    }
    setMutating(true);
    setError(null);
    setNotice(null);
    try {
      await removeTenantGroupMember(token, group.id, memberId);
      setNotice(`Removed member from ${group.group_id}.`);
      await loadDirectory();
      onDirectoryChanged();
    } catch (err: unknown) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : "Failed to remove member from group.",
      );
    } finally {
      setMutating(false);
    }
  };

  const handleCopyTenantId = () => {
    if (typeof navigator === "undefined" || !navigator.clipboard) {
      return;
    }
    void navigator.clipboard.writeText(activeIdentity.tenant_id).then(() => {
      setCopiedId(true);
    });
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Tenant and member management"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/40 p-4 backdrop-blur-sm"
      onClick={(e) => {
        if (e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div
        className={`glass-popover flex max-h-[88vh] w-full flex-col rounded-3xl p-6 ${
          tab === "audit" ? "max-w-4xl" : "max-w-3xl"
        }`}
      >
        <div className="flex items-start justify-between gap-3 border-b border-[var(--divider-subtle)] pb-3">
          <div>
            <h2 className="text-base font-semibold text-[var(--text-primary)]">
              Tenant &amp; Members
            </h2>
            <p className="mt-0.5 text-xs text-[var(--text-muted)]">
              {summary?.name ?? activeIdentity.tenant_name} · FORCE RLS &amp; OpenFGA synchronized
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg px-2.5 py-1 text-xs font-medium text-[var(--text-secondary)] transition hover:bg-[var(--hover-surface)]"
          >
            Close
          </button>
        </div>

        {/* Tabs */}
        <div className="mt-3 flex flex-wrap items-center gap-1 border-b border-[var(--divider-subtle)] pb-2">
          {(isAdmin
            ? (["overview", "members", "groups", "audit"] as const)
            : (["overview", "members", "groups"] as const)
          ).map((id) => {
            const active = tab === id;
            const label =
              id === "overview"
                ? "Overview"
                : id === "members"
                  ? `Members (${members.length})`
                  : id === "groups"
                    ? `Groups (${groups.length})`
                    : "Audit Log";
            return (
              <button
                key={id}
                type="button"
                onClick={() => {
                  setTab(id);
                  setError(null);
                  setNotice(null);
                }}
                className={`rounded-full px-3.5 py-1.5 text-xs font-semibold transition ${
                  active
                    ? "bg-[var(--active-surface)] text-[var(--text-primary)]"
                    : "text-[var(--text-muted)] hover:bg-[var(--hover-surface)] hover:text-[var(--text-primary)]"
                }`}
              >
                {label}
              </button>
            );
          })}
        </div>

        {error ? (
          <p className="mt-3 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600">
            {error}
          </p>
        ) : null}
        {notice ? (
          <p className="mt-3 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700">
            {notice}
          </p>
        ) : null}

        <div className="mt-4 flex-1 overflow-y-auto pr-1">
          {loading && !summary ? (
            <p className="py-8 text-center text-xs text-[var(--text-muted)]">
              Loading tenant directory…
            </p>
          ) : tab === "overview" ? (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                {[
                  { label: "Members", value: summary?.member_count ?? 0 },
                  { label: "Active", value: summary?.active_member_count ?? 0 },
                  { label: "Groups", value: summary?.group_count ?? 0 },
                  { label: "Documents", value: summary?.document_count ?? 0 },
                ].map((stat) => (
                  <div
                    key={stat.label}
                    className="rounded-2xl border border-[var(--divider-subtle)] bg-[var(--input-bg)] p-3"
                  >
                    <p className="text-[11px] font-medium text-[var(--text-muted)]">
                      {stat.label}
                    </p>
                    <p className="mt-1 font-mono text-lg font-semibold text-[var(--text-primary)]">
                      {stat.value}
                    </p>
                  </div>
                ))}
              </div>

              <dl className="divide-y divide-[var(--divider-subtle)] rounded-2xl border border-[var(--divider-subtle)] bg-[var(--input-bg)] px-4 text-xs">
                <div className="flex items-center justify-between py-2.5">
                  <dt className="text-[var(--text-muted)]">Tenant Name</dt>
                  <dd className="font-semibold text-[var(--text-primary)]">
                    {summary?.name ?? activeIdentity.tenant_name}
                  </dd>
                </div>
                <div className="flex items-center justify-between py-2.5">
                  <dt className="text-[var(--text-muted)]">Slug</dt>
                  <dd className="font-mono text-[var(--text-primary)]">
                    {summary?.slug ?? "—"}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2 py-2.5">
                  <dt className="text-[var(--text-muted)]">Tenant UUID</dt>
                  <dd className="flex items-center gap-2">
                    <span className="font-mono text-[11px] text-[var(--text-primary)]">
                      {activeIdentity.tenant_id}
                    </span>
                    <button
                      type="button"
                      onClick={handleCopyTenantId}
                      className="rounded px-1.5 py-0.5 text-[11px] font-medium text-[var(--text-secondary)] hover:bg-[var(--hover-surface)]"
                    >
                      {copiedId ? "Copied" : "Copy"}
                    </button>
                  </dd>
                </div>
                <div className="flex items-center justify-between py-2.5">
                  <dt className="text-[var(--text-muted)]">Status</dt>
                  <dd className="font-semibold text-emerald-600">
                    {summary?.is_active === false ? "Suspended" : "Active"}
                  </dd>
                </div>
              </dl>

              <p className="text-[11px] leading-relaxed text-[var(--text-muted)]">
                Tenant creation and suspension remain operator-only via{" "}
                <code className="rounded bg-[var(--input-bg)] px-1.5 py-0.5 font-mono text-[var(--text-primary)]">
                  python -m backend.app.cli.tenants
                </code>{" "}
                so <code className="font-mono">public.tenants</code> stays read-only for the runtime DB role.
              </p>
            </div>
          ) : tab === "members" ? (
            <div className="space-y-4">
              <div className="divide-y divide-[var(--divider-subtle)] rounded-2xl border border-[var(--divider-subtle)] bg-[var(--input-bg)] px-3">
                {members.length === 0 ? (
                  <p className="py-4 text-center text-xs text-[var(--text-muted)]">
                    No members recorded yet.
                  </p>
                ) : (
                  members.map((member) => (
                    <div
                      key={member.id}
                      className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <span className="truncate font-semibold text-[var(--text-primary)]">
                            {member.display_name}
                          </span>
                          <span
                            className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                              member.status === "active"
                                ? "bg-emerald-500/15 text-emerald-700"
                                : member.status === "suspended"
                                  ? "bg-rose-500/15 text-rose-600"
                                  : "bg-amber-500/15 text-amber-700"
                            }`}
                          >
                            {member.status}
                          </span>
                        </div>
                        <p className="mt-0.5 truncate font-mono text-[11px] text-[var(--text-muted)]">
                          {member.user_id}
                        </p>
                        <div className="mt-1 flex flex-wrap gap-1">
                          {member.roles.map((r) => (
                            <span
                              key={r}
                              className="rounded border border-[var(--divider-strong)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-secondary)]"
                            >
                              {r}
                            </span>
                          ))}
                        </div>
                      </div>
                      {isAdmin ? (
                        <div className="flex items-center gap-1.5 text-[11px]">
                          <button
                            type="button"
                            disabled={mutating}
                            onClick={() => void handleToggleMemberAdmin(member)}
                            className="rounded-md px-2 py-1 font-medium text-[var(--text-secondary)] hover:bg-[var(--hover-surface)] disabled:opacity-45"
                          >
                            {member.roles.includes("admin") ? "Demote" : "Make Admin"}
                          </button>
                          <button
                            type="button"
                            disabled={mutating}
                            onClick={() => void handleToggleSuspend(member)}
                            className="rounded-md px-2 py-1 font-medium text-amber-700 hover:bg-amber-500/10 disabled:opacity-45"
                          >
                            {member.status === "suspended" ? "Activate" : "Suspend"}
                          </button>
                          <button
                            type="button"
                            disabled={mutating}
                            onClick={() => void handleRemoveMember(member)}
                            className="rounded-md px-2 py-1 font-medium text-rose-600 hover:bg-rose-500/10 disabled:opacity-45"
                          >
                            Remove
                          </button>
                        </div>
                      ) : null}
                    </div>
                  ))
                )}
              </div>

              {isAdmin ? (
                <form
                  onSubmit={(e) => void handleAddMember(e)}
                  className="space-y-3 rounded-2xl border border-[var(--divider-subtle)] bg-[var(--input-bg)] p-4"
                >
                  <p className="text-xs font-semibold text-[var(--text-primary)]">
                    Invite / Add Member
                  </p>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                    <input
                      type="text"
                      required
                      value={newUserId}
                      onChange={(e) => setNewUserId(e.target.value)}
                      placeholder="user_id (e.g. jane@acme.example)"
                      className="rounded-xl border border-[var(--divider-strong)] bg-transparent px-3 py-1.5 font-mono text-xs text-[var(--text-primary)] focus:border-[#2563EB] focus:outline-none"
                    />
                    <input
                      type="text"
                      required
                      value={newDisplayName}
                      onChange={(e) => setNewDisplayName(e.target.value)}
                      placeholder="Display name"
                      className="rounded-xl border border-[var(--divider-strong)] bg-transparent px-3 py-1.5 text-xs text-[var(--text-primary)] focus:border-[#2563EB] focus:outline-none"
                    />
                    <input
                      type="email"
                      value={newEmail}
                      onChange={(e) => setNewEmail(e.target.value)}
                      placeholder="Email (optional)"
                      className="rounded-xl border border-[var(--divider-strong)] bg-transparent px-3 py-1.5 text-xs text-[var(--text-primary)] focus:border-[#2563EB] focus:outline-none"
                    />
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap gap-1.5">
                      {ASSIGNABLE_ROLES.map((role) => {
                        const selected = newRoles.includes(role);
                        return (
                          <button
                            key={role}
                            type="button"
                            onClick={() => toggleNewRole(role)}
                            className={`rounded-full border px-2 py-0.5 font-mono text-[10px] transition ${
                              selected
                                ? "border-[#2563EB] bg-[#2563EB]/15 text-[#2563EB]"
                                : "border-[var(--divider-strong)] text-[var(--text-muted)]"
                            }`}
                          >
                            {role}
                          </button>
                        );
                      })}
                    </div>
                    <div className="flex items-center gap-2">
                      <div className="relative inline-flex items-center">
                        <select
                          aria-label="Member initial status"
                          value={newStatus}
                          onChange={(e) =>
                            setNewStatus(e.target.value as "invited" | "active")
                          }
                          className="appearance-none rounded-lg border border-[var(--divider-strong)] bg-[var(--input-bg)] py-1 pl-2.5 pr-7 text-xs font-medium text-[var(--text-primary)] transition hover:border-[var(--text-muted)] focus:border-[#2563EB] focus:outline-none"
                        >
                          <option value="active">active</option>
                          <option value="invited">invited</option>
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
                        type="submit"
                        disabled={mutating}
                        className="primary-cta rounded-full px-3.5 py-1.5 text-xs font-semibold disabled:opacity-45"
                      >
                        Add Member
                      </button>
                    </div>
                  </div>
                </form>
              ) : null}
            </div>
          ) : tab === "audit" && isAdmin && token ? (
            <AuditLogPanel token={token} tenantId={activeIdentity.tenant_id} />
          ) : (
            <div className="space-y-4">
              <div className="space-y-2.5">
                {groups.length === 0 ? (
                  <p className="rounded-2xl border border-[var(--divider-subtle)] bg-[var(--input-bg)] py-4 text-center text-xs text-[var(--text-muted)]">
                    No groups created yet.
                  </p>
                ) : (
                  groups.map((group) => {
                    const availableMembers = members.filter(
                      (m) => !group.member_ids.includes(m.id),
                    );
                    return (
                      <div
                        key={group.id}
                        className="rounded-2xl border border-[var(--divider-subtle)] bg-[var(--input-bg)] p-3.5 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <div>
                            <p className="font-semibold text-[var(--text-primary)]">
                              {group.name}
                            </p>
                            <p className="font-mono text-[11px] text-[var(--text-muted)]">
                              group:{group.group_id} · {group.member_ids.length} member(s)
                            </p>
                          </div>
                          {isAdmin ? (
                            <button
                              type="button"
                              disabled={mutating}
                              onClick={() => void handleDeleteGroup(group)}
                              className="rounded-md px-2 py-1 text-[11px] font-medium text-rose-600 hover:bg-rose-500/10 disabled:opacity-45"
                            >
                              Delete Group
                            </button>
                          ) : null}
                        </div>

                        <div className="mt-2.5 flex flex-wrap gap-1.5">
                          {group.member_ids.length === 0 ? (
                            <span className="text-[11px] text-[var(--text-muted)]">
                              No members yet.
                            </span>
                          ) : (
                            group.member_ids.map((mid, idx) => {
                              const label = group.member_user_ids[idx] ?? mid.slice(0, 8);
                              return (
                                <span
                                  key={mid}
                                  className="inline-flex items-center gap-1 rounded-full border border-[var(--divider-strong)] px-2.5 py-0.5 font-mono text-[11px] text-[var(--text-secondary)]"
                                >
                                  {label}
                                  {isAdmin ? (
                                    <button
                                      type="button"
                                      disabled={mutating}
                                      onClick={() =>
                                        void handleRemoveGroupMember(group, mid)
                                      }
                                      aria-label={`Remove ${label} from ${group.group_id}`}
                                      className="ml-0.5 text-rose-500 hover:text-rose-700"
                                    >
                                      ×
                                    </button>
                                  ) : null}
                                </span>
                              );
                            })
                          )}
                        </div>

                        {isAdmin && availableMembers.length > 0 ? (
                          <div className="mt-2.5 flex items-center gap-2">
                            <div className="relative flex-1">
                              <select
                                value={groupMemberPick[group.id] ?? ""}
                                onChange={(e) =>
                                  setGroupMemberPick((prev) => ({
                                    ...prev,
                                    [group.id]: e.target.value,
                                  }))
                                }
                                className="w-full appearance-none rounded-lg border border-[var(--divider-strong)] bg-[var(--input-bg)] py-1 pl-2.5 pr-7 text-xs font-medium text-[var(--text-primary)] transition hover:border-[var(--text-muted)] focus:border-[#2563EB] focus:outline-none"
                              >
                                <option value="">Select member to add…</option>
                                {availableMembers.map((m) => (
                                  <option key={m.id} value={m.id}>
                                    {m.display_name} ({m.user_id})
                                  </option>
                                ))}
                              </select>
                              <svg
                                aria-hidden="true"
                                className="pointer-events-none absolute right-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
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
                              disabled={mutating || !groupMemberPick[group.id]}
                              onClick={() => void handleAddGroupMember(group)}
                              className="g-capsule g-pill-neutral rounded-full px-3 py-1 text-xs font-medium disabled:opacity-45"
                            >
                              Add
                            </button>
                          </div>
                        ) : null}
                      </div>
                    );
                  })
                )}
              </div>

              {isAdmin ? (
                <form
                  onSubmit={(e) => void handleCreateGroup(e)}
                  className="flex flex-wrap items-center gap-2 rounded-2xl border border-[var(--divider-subtle)] bg-[var(--input-bg)] p-3.5"
                >
                  <input
                    type="text"
                    required
                    value={newGroupId}
                    onChange={(e) => setNewGroupId(e.target.value)}
                    placeholder="group_id (e.g. legal-review)"
                    className="flex-1 rounded-xl border border-[var(--divider-strong)] bg-transparent px-3 py-1.5 font-mono text-xs text-[var(--text-primary)] focus:border-[#2563EB] focus:outline-none"
                  />
                  <input
                    type="text"
                    required
                    value={newGroupName}
                    onChange={(e) => setNewGroupName(e.target.value)}
                    placeholder="Display name"
                    className="flex-1 rounded-xl border border-[var(--divider-strong)] bg-transparent px-3 py-1.5 text-xs text-[var(--text-primary)] focus:border-[#2563EB] focus:outline-none"
                  />
                  <button
                    type="submit"
                    disabled={mutating}
                    className="primary-cta rounded-full px-3.5 py-1.5 text-xs font-semibold disabled:opacity-45"
                  >
                    Create Group
                  </button>
                </form>
              ) : null}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
