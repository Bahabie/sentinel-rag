"use client";

import React, { useEffect, useRef, useState } from "react";
import {
  ApiClientError,
  deleteDocument,
  fetchDocumentDetail,
  fetchDocumentShares,
  grantDocumentShare,
  revokeDocumentShare,
  uploadDocument,
} from "@/lib/api";
import type {
  ActiveIdentity,
  DocumentDeleteResponse,
  DocumentDetail,
  DocumentRead,
  DocumentShareEntry,
  DocumentUploadResponse,
  SharePrincipalType,
  ShareRelation,
  TenantGroupRead,
  TenantMemberRead,
} from "@/lib/types";

export type DocumentModalState =
  | { readonly mode: "upload" }
  | { readonly mode: "share"; readonly doc: DocumentRead }
  | { readonly mode: "delete"; readonly doc: DocumentRead };

export interface DocumentLifecycleModalProps {
  readonly modal: DocumentModalState | null;
  readonly token: string | null;
  readonly activePersona: ActiveIdentity | null;
  readonly sameTenantPersonas: readonly ActiveIdentity[];
  readonly tenantMembers?: readonly TenantMemberRead[];
  readonly tenantGroups?: readonly TenantGroupRead[];
  readonly onClose: () => void;
  readonly onUploaded: (created: DocumentUploadResponse) => void;
  readonly onDeleted: (result: DocumentDeleteResponse) => void;
  readonly onSharesChanged: (documentId: string) => void;
}

const ALLOWED_EXTENSIONS = [
  ".pdf",
  ".docx",
  ".pptx",
  ".xlsx",
  ".html",
  ".htm",
  ".md",
  ".markdown",
  ".txt",
] as const;
const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;

function validateClientFile(file: File): string | null {
  const lowerName = file.name.toLowerCase();
  const allowed = ALLOWED_EXTENSIONS.some((ext) => lowerName.endsWith(ext));
  if (!allowed) {
    return "Unsupported file type. Choose a PDF, DOCX, PPTX, XLSX, HTML, Markdown, or text file.";
  }
  if (file.size <= 0) {
    return "Selected file is empty.";
  }
  if (file.size > MAX_UPLOAD_BYTES) {
    return "Selected file exceeds the 50 MiB upload limit.";
  }
  return null;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KiB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export function DocumentLifecycleModal({
  modal,
  token,
  activePersona,
  sameTenantPersonas,
  tenantMembers = [],
  tenantGroups = [],
  onClose,
  onUploaded,
  onDeleted,
  onSharesChanged,
}: DocumentLifecycleModalProps): React.JSX.Element | null {
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Upload state
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [titleInput, setTitleInput] = useState<string>("");
  const [doOcr, setDoOcr] = useState<boolean>(false);
  const [isDragging, setIsDragging] = useState<boolean>(false);
  const [isUploading, setIsUploading] = useState<boolean>(false);
  const [uploadError, setUploadError] = useState<string | null>(null);

  // Share state
  const [detail, setDetail] = useState<DocumentDetail | null>(null);
  const [shares, setShares] = useState<readonly DocumentShareEntry[]>([]);
  const [shareLoading, setShareLoading] = useState<boolean>(false);
  const [shareMutating, setShareMutating] = useState<boolean>(false);
  const [shareError, setShareError] = useState<string | null>(null);
  const [shareNotice, setShareNotice] = useState<string | null>(null);
  const [principalType, setPrincipalType] =
    useState<SharePrincipalType>("user");
  const [principalId, setPrincipalId] = useState<string>("");
  const [relation, setRelation] = useState<ShareRelation>("viewer");

  // Delete state
  const [isDeleting, setIsDeleting] = useState<boolean>(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  // Reset transient modal form state when modal changes
  useEffect(() => {
    setSelectedFile(null);
    setTitleInput("");
    setDoOcr(false);
    setIsDragging(false);
    setIsUploading(false);
    setUploadError(null);
    setDetail(null);
    setShares([]);
    setShareLoading(false);
    setShareMutating(false);
    setShareError(null);
    setShareNotice(null);
    setPrincipalType("user");
    setPrincipalId("");
    setRelation("viewer");
    setIsDeleting(false);
    setDeleteError(null);
  }, [modal]);

  // Close on Escape
  useEffect(() => {
    if (!modal) {
      return;
    }
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !isUploading && !isDeleting) {
        onClose();
      }
    };
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [modal, isUploading, isDeleting, onClose]);

  // Fetch live detail & shares when opening share modal
  useEffect(() => {
    if (!modal || modal.mode !== "share" || !token) {
      return;
    }
    const controller = new AbortController();
    setShareLoading(true);
    setShareError(null);

    Promise.all([
      fetchDocumentDetail(token, modal.doc.id, { signal: controller.signal }),
      fetchDocumentShares(token, modal.doc.id, { signal: controller.signal }),
    ])
      .then(([docDetail, shareList]) => {
        if (controller.signal.aborted) {
          return;
        }
        setDetail(docDetail);
        setShares(shareList.shares);
        setShareLoading(false);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) {
          return;
        }
        setShareLoading(false);
        if (err instanceof ApiClientError) {
          setShareError(err.message);
        } else {
          setShareError("Unable to load document sharing state.");
        }
      });

    return () => controller.abort();
  }, [modal, token]);

  if (!modal) {
    return null;
  }

  const handleFilePick = (file: File | null) => {
    if (!file) {
      return;
    }
    const error = validateClientFile(file);
    if (error) {
      setSelectedFile(null);
      setUploadError(error);
      return;
    }
    setUploadError(null);
    setSelectedFile(file);
    if (!file.name.toLowerCase().endsWith(".pdf")) {
      setDoOcr(false);
    }
  };

  const handleUploadSubmit = async (
    event: React.FormEvent<HTMLFormElement>,
  ) => {
    event.preventDefault();
    if (!token || !selectedFile) {
      setUploadError(
        "Select a PDF, DOCX, PPTX, XLSX, HTML, Markdown, or text file to upload.",
      );
      return;
    }
    const validationErr = validateClientFile(selectedFile);
    if (validationErr) {
      setUploadError(validationErr);
      return;
    }

    const isPdf = selectedFile.name.toLowerCase().endsWith(".pdf");
    setIsUploading(true);
    setUploadError(null);
    try {
      const created = await uploadDocument(token, selectedFile, {
        title: titleInput.trim() || undefined,
        doOcr: isPdf && doOcr ? true : undefined,
      });
      onUploaded(created);
      onClose();
    } catch (err: unknown) {
      if (err instanceof ApiClientError) {
        setUploadError(err.message);
      } else {
        setUploadError("Document upload failed.");
      }
    } finally {
      setIsUploading(false);
    }
  };

  const handleGrantShare = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!token || modal.mode !== "share") {
      return;
    }
    const cleanedPrincipal = principalId.trim();
    if (!cleanedPrincipal) {
      setShareError("Enter a principal identifier.");
      return;
    }

    setShareMutating(true);
    setShareError(null);
    setShareNotice(null);
    try {
      await grantDocumentShare(token, modal.doc.id, {
        principal_type: principalType,
        principal_id: cleanedPrincipal,
        relation,
      });
      const updated = await fetchDocumentShares(token, modal.doc.id);
      setShares(updated.shares);
      setPrincipalId("");
      setShareNotice(`Granted ${relation} access to ${cleanedPrincipal}.`);
      onSharesChanged(modal.doc.id);
    } catch (err: unknown) {
      if (err instanceof ApiClientError) {
        setShareError(err.message);
      } else {
        setShareError("Failed to grant share.");
      }
    } finally {
      setShareMutating(false);
    }
  };

  const handleRevokeShare = async (entry: DocumentShareEntry) => {
    if (!token || modal.mode !== "share") {
      return;
    }
    setShareMutating(true);
    setShareError(null);
    setShareNotice(null);
    try {
      await revokeDocumentShare(token, modal.doc.id, {
        principal_type: entry.principal_type,
        principal_id: entry.principal_id,
        relation: entry.relation,
      });
      const updated = await fetchDocumentShares(token, modal.doc.id);
      setShares(updated.shares);
      setShareNotice(
        `Revoked ${entry.relation} access from ${entry.principal_id}.`,
      );
      onSharesChanged(modal.doc.id);
    } catch (err: unknown) {
      if (err instanceof ApiClientError) {
        setShareError(err.message);
      } else {
        setShareError("Failed to revoke share.");
      }
    } finally {
      setShareMutating(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!token || modal.mode !== "delete") {
      return;
    }
    setIsDeleting(true);
    setDeleteError(null);
    try {
      const result = await deleteDocument(token, modal.doc.id);
      onDeleted(result);
      onClose();
    } catch (err: unknown) {
      if (err instanceof ApiClientError) {
        setDeleteError(err.message);
      } else {
        setDeleteError("Failed to delete document.");
      }
    } finally {
      setIsDeleting(false);
    }
  };

  const ownerCount = shares.filter((s) => s.relation === "owner").length;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={
        modal.mode === "upload"
          ? "Upload Document"
          : modal.mode === "share"
            ? "Manage Document Sharing"
            : "Delete Document"
      }
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/45 p-4 backdrop-blur-sm"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget && !isUploading && !isDeleting) {
          onClose();
        }
      }}
    >
      <div className="glass-popover w-full max-w-lg rounded-2xl p-5 shadow-2xl">
        {/* Modal Header */}
        <div className="flex items-start justify-between gap-3 border-b border-[var(--divider-subtle)] pb-3">
          <div className="min-w-0">
            <h2 className="text-sm font-semibold tracking-tight text-[var(--text-primary)]">
              {modal.mode === "upload"
                ? "Upload Document"
                : modal.mode === "share"
                  ? "Manage Sharing"
                  : "Delete & Tombstone"}
            </h2>
            <p className="mt-0.5 truncate text-xs text-[var(--text-muted)]">
              {modal.mode === "upload"
                ? `Tenant-isolated ingestion via Hatchet (${activePersona?.tenant_name ?? "Active Tenant"})`
                : modal.doc.title}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={isUploading || isDeleting}
            aria-label="Close modal"
            className="icon-trigger inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-lg text-xs disabled:opacity-40"
          >
            ✕
          </button>
        </div>

        {/* Upload Body */}
        {modal.mode === "upload" ? (
          <form onSubmit={(e) => void handleUploadSubmit(e)} className="mt-4 space-y-4">
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragging(true);
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={(e) => {
                e.preventDefault();
                setIsDragging(false);
                const dropped = e.dataTransfer.files[0] ?? null;
                handleFilePick(dropped);
              }}
              onClick={() => fileInputRef.current?.click()}
              className={`cursor-pointer rounded-xl border border-dashed p-5 text-center transition ${
                isDragging
                  ? "border-[#2563EB] bg-[#2563EB]/10"
                  : "border-[var(--divider-strong)] bg-[var(--input-bg)] hover:bg-[var(--hover-surface)]"
              }`}
            >
              <input
                ref={fileInputRef}
                type="file"
                accept=".pdf,.docx,.pptx,.xlsx,.html,.htm,.md,.markdown,.txt,application/pdf,application/vnd.openxmlformats-officedocument.wordprocessingml.document,application/vnd.openxmlformats-officedocument.presentationml.presentation,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet,text/html,text/markdown,text/plain"
                className="hidden"
                onChange={(e) => {
                  const chosen = e.target.files?.[0] ?? null;
                  handleFilePick(chosen);
                }}
              />
              {selectedFile ? (
                <div className="space-y-1">
                  <p className="truncate text-xs font-semibold text-[var(--text-primary)]">
                    {selectedFile.name}
                  </p>
                  <p className="font-mono text-[11px] text-[var(--text-muted)]">
                    {formatBytes(selectedFile.size)} · Click to replace
                  </p>
                </div>
              ) : (
                <div className="space-y-1">
                  <p className="text-xs font-medium text-[var(--text-primary)]">
                    Drop a PDF, Office, HTML, Markdown, or text file here
                  </p>
                  <p className="text-[11px] text-[var(--text-muted)]">
                    PDF, DOCX, PPTX, XLSX, HTML, MD, TXT · Max 50 MiB · Presidio PII-scrubbed
                  </p>
                </div>
              )}
            </div>

            {selectedFile?.name.toLowerCase().endsWith(".pdf") ? (
              <label className="flex cursor-pointer items-center gap-2 rounded-xl border border-[var(--divider-subtle)] bg-[var(--input-bg)] px-3 py-2 text-xs text-[var(--text-secondary)]">
                <input
                  type="checkbox"
                  checked={doOcr}
                  onChange={(e) => setDoOcr(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-[var(--divider-strong)] accent-[#2563EB]"
                />
                <span>Enable OCR (for scanned PDFs)</span>
              </label>
            ) : null}

            <div>
              <label
                htmlFor="doc-upload-title"
                className="block text-xs font-medium text-[var(--text-secondary)]"
              >
                Title (optional)
              </label>
              <input
                id="doc-upload-title"
                type="text"
                maxLength={512}
                value={titleInput}
                onChange={(e) => setTitleInput(e.target.value)}
                placeholder="Defaults to sanitized filename"
                className="mt-1 w-full rounded-xl border border-[var(--divider-strong)] bg-[var(--input-bg)] px-3 py-2 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-subtle)] focus:border-[#2563EB] focus:outline-none"
              />
            </div>

            {uploadError ? (
              <p className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600">
                {uploadError}
              </p>
            ) : null}

            <div className="flex items-center justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={onClose}
                disabled={isUploading}
                className="g-capsule g-pill-neutral rounded-full px-3.5 py-1.5 text-xs font-medium disabled:opacity-45"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={!selectedFile || isUploading || !token}
                className="primary-cta rounded-full px-4 py-1.5 text-xs font-semibold disabled:cursor-not-allowed disabled:opacity-45"
              >
                {isUploading ? "Queueing Ingestion…" : "Upload & Ingest"}
              </button>
            </div>
          </form>
        ) : null}

        {/* Share Body */}
        {modal.mode === "share" ? (
          <div className="mt-4 space-y-4">
            {shareLoading ? (
              <p className="py-4 text-center text-xs text-[var(--text-muted)]">
                Loading live OpenFGA permissions…
              </p>
            ) : shareError && !detail ? (
              <div className="space-y-3">
                <p className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600">
                  {shareError}
                </p>
                <div className="flex justify-end">
                  <button
                    type="button"
                    onClick={onClose}
                    className="g-capsule g-pill-neutral rounded-full px-3.5 py-1.5 text-xs font-medium"
                  >
                    Close
                  </button>
                </div>
              </div>
            ) : (
              <>
                <div className="space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-semibold text-[var(--text-primary)]">
                      Active Shares ({shares.length})
                    </span>
                    <span className="font-mono text-[11px] text-[var(--text-muted)]">
                      OpenFGA schema 1.1
                    </span>
                  </div>

                  <div className="max-h-48 divide-y divide-[var(--divider-subtle)] overflow-y-auto rounded-xl border border-[var(--divider-subtle)] bg-[var(--input-bg)] px-3">
                    {shares.length === 0 ? (
                      <p className="py-3 text-center text-xs text-[var(--text-muted)]">
                        No direct shares configured.
                      </p>
                    ) : (
                      shares.map((entry) => {
                        const isLastOwner =
                          entry.relation === "owner" && ownerCount <= 1;
                        return (
                          <div
                            key={`${entry.principal_type}:${entry.principal_id}:${entry.relation}`}
                            className="flex items-center justify-between gap-2 py-2.5 text-xs"
                          >
                            <div className="min-w-0 flex-1">
                              <p className="truncate font-mono text-[var(--text-primary)]">
                                {entry.principal_id}
                              </p>
                              <p className="text-[11px] text-[var(--text-muted)]">
                                {entry.principal_type} · {entry.relation}
                              </p>
                            </div>
                            <button
                              type="button"
                              disabled={shareMutating || isLastOwner}
                              title={
                                isLastOwner
                                  ? "Cannot revoke the last remaining owner"
                                  : `Revoke ${entry.relation} access`
                              }
                              onClick={() => void handleRevokeShare(entry)}
                              className="g-capsule g-pill-danger shrink-0 rounded-full px-2.5 py-1 text-[11px] font-semibold disabled:cursor-not-allowed disabled:opacity-40"
                            >
                              {isLastOwner ? "Owner" : "Revoke"}
                            </button>
                          </div>
                        );
                      })
                    )}
                  </div>
                </div>

                {/* Grant New Share Form */}
                <form
                  onSubmit={(e) => void handleGrantShare(e)}
                  className="space-y-2.5 border-t border-[var(--divider-subtle)] pt-3"
                >
                  <p className="text-xs font-semibold text-[var(--text-primary)]">
                    Grant Access
                  </p>

                  {principalType === "user" ? (
                    (() => {
                      const userSuggestions =
                        tenantMembers.length > 0
                          ? tenantMembers
                              .filter((m) => m.status !== "suspended")
                              .map((m) => m.user_id)
                          : sameTenantPersonas.map((p) => p.user_id);
                      return userSuggestions.length > 0 ? (
                        <div className="flex flex-wrap gap-1.5">
                          {userSuggestions.map((uid) => (
                            <button
                              key={uid}
                              type="button"
                              onClick={() => setPrincipalId(uid)}
                              className="rounded-md border border-[var(--divider-strong)] px-2 py-0.5 font-mono text-[11px] text-[var(--text-secondary)] transition hover:bg-[var(--hover-surface)] hover:text-[var(--text-primary)]"
                            >
                              {uid}
                            </button>
                          ))}
                        </div>
                      ) : null;
                    })()
                  ) : tenantGroups.length > 0 ? (
                    <div className="flex flex-wrap gap-1.5">
                      {tenantGroups.map((g) => (
                        <button
                          key={g.id}
                          type="button"
                          onClick={() => setPrincipalId(g.group_id)}
                          className="rounded-md border border-[var(--divider-strong)] px-2 py-0.5 font-mono text-[11px] text-[var(--text-secondary)] transition hover:bg-[var(--hover-surface)] hover:text-[var(--text-primary)]"
                        >
                          {g.group_id}
                        </button>
                      ))}
                    </div>
                  ) : null}

                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-12">
                    <select
                      aria-label="Principal type"
                      value={principalType}
                      onChange={(e) =>
                        setPrincipalType(e.target.value as SharePrincipalType)
                      }
                      className="rounded-xl border border-[var(--divider-strong)] bg-[var(--input-bg)] px-2.5 py-2 text-xs text-[var(--text-primary)] sm:col-span-3"
                    >
                      <option value="user">user</option>
                      <option value="group">group</option>
                    </select>
                    <input
                      type="text"
                      value={principalId}
                      onChange={(e) => setPrincipalId(e.target.value)}
                      placeholder={
                        principalType === "user"
                          ? "user@tenant.example"
                          : "engineering"
                      }
                      className="rounded-xl border border-[var(--divider-strong)] bg-[var(--input-bg)] px-3 py-2 font-mono text-xs text-[var(--text-primary)] placeholder:text-[var(--text-subtle)] focus:border-[#2563EB] focus:outline-none sm:col-span-6"
                    />
                    <select
                      aria-label="Relation"
                      value={relation}
                      onChange={(e) =>
                        setRelation(e.target.value as ShareRelation)
                      }
                      className="rounded-xl border border-[var(--divider-strong)] bg-[var(--input-bg)] px-2.5 py-2 text-xs text-[var(--text-primary)] sm:col-span-3"
                    >
                      <option value="viewer">viewer</option>
                      <option value="editor">editor</option>
                      <option value="owner">owner</option>
                    </select>
                  </div>

                  {shareError ? (
                    <p className="text-xs text-rose-600">{shareError}</p>
                  ) : null}
                  {shareNotice ? (
                    <p className="text-xs font-medium text-[#2563EB]">
                      {shareNotice}
                    </p>
                  ) : null}

                  <div className="flex items-center justify-end gap-2 pt-1">
                    <button
                      type="button"
                      onClick={onClose}
                      className="g-capsule g-pill-neutral rounded-full px-3.5 py-1.5 text-xs font-medium"
                    >
                      Done
                    </button>
                    <button
                      type="submit"
                      disabled={shareMutating || !principalId.trim()}
                      className="primary-cta rounded-full px-4 py-1.5 text-xs font-semibold disabled:opacity-45"
                    >
                      {shareMutating ? "Updating…" : "Grant Share"}
                    </button>
                  </div>
                </form>
              </>
            )}
          </div>
        ) : null}

        {/* Delete Confirmation Body */}
        {modal.mode === "delete" ? (
          <div className="mt-4 space-y-4">
            <div className="rounded-xl border border-rose-500/25 bg-rose-500/10 p-3.5 text-xs leading-relaxed text-[var(--text-primary)]">
              <p className="font-semibold text-rose-600">
                Permanent DOCUMENT_DELETED Tombstone
              </p>
              <p className="mt-1 text-[var(--text-secondary)]">
                Deleting this document immediately writes an immutable tombstone
                preventing resurrection, erases its encrypted PII vault entries,
                removes staged and PDF artifacts, purges Qdrant vectors, and
                revokes all OpenFGA share tuples.
              </p>
            </div>

            {deleteError ? (
              <p className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600">
                {deleteError}
              </p>
            ) : null}

            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={onClose}
                disabled={isDeleting}
                className="g-capsule g-pill-neutral rounded-full px-3.5 py-1.5 text-xs font-medium disabled:opacity-45"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={isDeleting}
                onClick={() => void handleConfirmDelete()}
                className="g-capsule g-pill-danger rounded-full px-4 py-1.5 text-xs font-semibold disabled:opacity-45"
              >
                {isDeleting ? "Deleting…" : "Delete & Tombstone"}
              </button>
            </div>
          </div>
        ) : null}
      </div>
    </div>
  );
}
