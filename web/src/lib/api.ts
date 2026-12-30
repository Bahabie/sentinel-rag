/**
 * Zero-trust typed API client for Sentinel RAG Phase 4B Workbench.
 *
 * Security invariants:
 * - Never persists JWTs to localStorage, sessionStorage, IndexedDB, or cookies.
 * - Never passes bearer tokens in URL query parameters or <img src> attributes.
 * - Sanitizes all HTTP / network error surfaces so raw stack traces or internal URLs are never echoed.
 */

import type {
  AnswerRequest,
  AnswerResponse,
  AnswerStreamDeltaEvent,
  AnswerStreamErrorEvent,
  AnswerStreamMetaEvent,
  AuditLogListResponse,
  AuditLogQueryParams,
  AuthConfigResponse,
  ContextResponse,
  ConversationDeleteResponse,
  ConversationDetailResponse,
  ConversationSummary,
  DemoAclToggleRequest,
  DemoAclToggleResponse,
  DemoBootstrapResponse,
  DocumentDeleteResponse,
  DocumentDetail,
  DocumentRead,
  DocumentShareGrantRequest,
  DocumentShareListResponse,
  DocumentShareMutationResponse,
  DocumentUploadResponse,
  SharePrincipalType,
  ShareRelation,
  TenantGroupCreateRequest,
  TenantGroupDeleteResponse,
  TenantGroupMemberMutationResponse,
  TenantGroupRead,
  TenantMemberCreateRequest,
  TenantMemberDeleteResponse,
  TenantMemberRead,
  TenantMemberUpdateRequest,
  TenantSummary,
  TurnFeedbackDeleteResponse,
  TurnFeedbackRating,
  TurnFeedbackRead,
} from "./types";

const DEFAULT_API_BASE_URL = "http://127.0.0.1:8000";
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const NIL_UUID = "00000000-0000-0000-0000-000000000000";

export type ApiErrorCode =
  | "unauthorized"
  | "forbidden"
  | "not_found"
  | "conflict"
  | "payload_too_large"
  | "validation"
  | "rate_limited"
  | "unavailable"
  | "network"
  | "unknown";

export class ApiClientError extends Error {
  public readonly status: number;
  public readonly code: ApiErrorCode;
  public readonly retryAfterSeconds: number | null;

  public constructor(params: {
    message: string;
    status: number;
    code: ApiErrorCode;
    retryAfterSeconds?: number | null;
  }) {
    super(params.message);
    this.name = "ApiClientError";
    this.status = params.status;
    this.code = params.code;
    this.retryAfterSeconds = params.retryAfterSeconds ?? null;
  }
}

export function getApiBaseUrl(): string {
  const configured = process.env.NEXT_PUBLIC_API_BASE_URL?.trim();
  if (
    configured &&
    (configured.startsWith("http://") || configured.startsWith("https://"))
  ) {
    return configured.replace(/\/+$/, "");
  }
  return DEFAULT_API_BASE_URL;
}

function parseRetryAfterSeconds(headerValue: string | null): number | null {
  if (!headerValue) {
    return null;
  }
  const parsed = Number.parseInt(headerValue.trim(), 10);
  if (Number.isFinite(parsed) && parsed > 0 && parsed <= 3600) {
    return parsed;
  }
  return null;
}

function sanitizeServerDetail(rawDetail: unknown): string | null {
  if (typeof rawDetail !== "string") {
    return null;
  }
  const singleLine = rawDetail.replace(/\s+/g, " ").trim();
  if (!singleLine || singleLine.length > 220) {
    return null;
  }
  // Never surface anything resembling a Python traceback or internal connection URI.
  if (
    /traceback|file "|postgresql:\/\/|redis:\/\/|rediss:\/\/|secret|password/i.test(
      singleLine,
    )
  ) {
    return null;
  }
  return singleLine;
}

async function toApiClientError(response: Response): Promise<ApiClientError> {
  const status = response.status;
  const retryAfterSeconds = parseRetryAfterSeconds(
    response.headers.get("Retry-After"),
  );

  let serverDetail: string | null = null;
  const contentType = response.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    try {
      const body: unknown = await response.json();
      if (typeof body === "object" && body !== null && "detail" in body) {
        serverDetail = sanitizeServerDetail(
          (body as { detail?: unknown }).detail,
        );
      }
    } catch {
      serverDetail = null;
    }
  }

  switch (status) {
    case 401:
      return new ApiClientError({
        status,
        code: "unauthorized",
        message:
          serverDetail ??
          "Session token expired or rejected (HTTP 401). Refresh demo credentials.",
      });
    case 403:
      return new ApiClientError({
        status,
        code: "forbidden",
        message:
          serverDetail ??
          "Access denied by zero-trust RBAC or OpenFGA authorization policy (HTTP 403).",
      });
    case 404:
      return new ApiClientError({
        status,
        code: "not_found",
        message:
          serverDetail ??
          "Requested endpoint or authorized document artifact was not found (HTTP 404).",
      });
    case 409:
      return new ApiClientError({
        status,
        code: "conflict",
        message:
          serverDetail ??
          "Request conflicted with existing document state (HTTP 409).",
      });
    case 413:
      return new ApiClientError({
        status,
        code: "payload_too_large",
        message:
          serverDetail ??
          "PDF page exceeds bounded rasterization limits (HTTP 413).",
      });
    case 422:
      return new ApiClientError({
        status,
        code: "validation",
        message:
          serverDetail ??
          "Request payload failed strict boundary validation (HTTP 422).",
      });
    case 429:
      return new ApiClientError({
        status,
        code: "rate_limited",
        retryAfterSeconds: retryAfterSeconds ?? 1,
        message:
          retryAfterSeconds !== null
            ? `Tenant concurrency gate saturated (HTTP 429). Retry after ${retryAfterSeconds}s.`
            : (serverDetail ??
              "Tenant concurrency gate saturated (HTTP 429). Retry shortly."),
      });
    case 503:
      return new ApiClientError({
        status,
        code: "unavailable",
        retryAfterSeconds,
        message:
          serverDetail ??
          "Backend retrieval or rendering service is temporarily unavailable (HTTP 503).",
      });
    default:
      return new ApiClientError({
        status,
        code: "unknown",
        message: `Request failed with HTTP ${status}.`,
      });
  }
}

function isAbortError(error: unknown): boolean {
  return (
    (error instanceof DOMException && error.name === "AbortError") ||
    (error instanceof Error && error.name === "AbortError")
  );
}

async function performRequest(
  path: string,
  init: RequestInit,
): Promise<Response> {
  const url = `${getApiBaseUrl()}${path}`;
  let response: Response;
  try {
    response = await fetch(url, {
      ...init,
      cache: "no-store",
      credentials: "omit",
    });
  } catch (error: unknown) {
    if (isAbortError(error)) {
      throw error;
    }
    throw new ApiClientError({
      status: 0,
      code: "network",
      message:
        "Unable to reach Sentinel RAG API at " +
        getApiBaseUrl() +
        ". Verify the FastAPI server is running with ENABLE_LOCAL_DEMO_ROUTES=true.",
    });
  }

  if (!response.ok) {
    throw await toApiClientError(response);
  }
  return response;
}

export async function fetchAuthConfig(options?: {
  signal?: AbortSignal;
}): Promise<AuthConfigResponse> {
  const response = await performRequest("/api/v1/auth/config", {
    method: "GET",
    headers: { Accept: "application/json" },
    signal: options?.signal,
  });
  return (await response.json()) as AuthConfigResponse;
}

export async function fetchActiveContext(
  token: string,
  options?: { signal?: AbortSignal },
): Promise<ContextResponse> {
  const response = await performRequest("/api/v1/context", {
    method: "GET",
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${token}`,
    },
    signal: options?.signal,
  });
  return (await response.json()) as ContextResponse;
}

export async function fetchTenantSummary(
  token: string,
  options?: { signal?: AbortSignal },
): Promise<TenantSummary> {
  const response = await performRequest("/api/v1/tenant", {
    method: "GET",
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${token}`,
    },
    signal: options?.signal,
  });
  return (await response.json()) as TenantSummary;
}

export async function fetchTenantMembers(
  token: string,
  options?: { signal?: AbortSignal },
): Promise<TenantMemberRead[]> {
  const response = await performRequest("/api/v1/tenant/members?limit=200", {
    method: "GET",
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${token}`,
    },
    signal: options?.signal,
  });
  return (await response.json()) as TenantMemberRead[];
}

export async function createTenantMember(
  token: string,
  payload: TenantMemberCreateRequest,
  options?: { signal?: AbortSignal },
): Promise<TenantMemberRead> {
  const strictBody: {
    user_id: string;
    display_name: string;
    email?: string | null;
    roles: string[];
    status: "invited" | "active";
  } = {
    user_id: payload.user_id.trim(),
    display_name: payload.display_name.trim(),
    roles: [...payload.roles],
    status: payload.status ?? "active",
  };
  if (payload.email !== undefined) {
    strictBody.email = payload.email ? payload.email.trim() : null;
  }
  const response = await performRequest("/api/v1/tenant/members", {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(strictBody),
    signal: options?.signal,
  });
  return (await response.json()) as TenantMemberRead;
}

export async function updateTenantMember(
  token: string,
  memberId: string,
  payload: TenantMemberUpdateRequest,
  options?: { signal?: AbortSignal },
): Promise<TenantMemberRead> {
  if (!UUID_PATTERN.test(memberId) || memberId.toLowerCase() === NIL_UUID) {
    throw new ApiClientError({
      status: 422,
      code: "validation",
      message: "Invalid member identifier.",
    });
  }
  const strictBody: Record<string, unknown> = {};
  if (payload.display_name !== undefined) {
    strictBody.display_name = payload.display_name.trim();
  }
  if (payload.roles !== undefined) {
    strictBody.roles = [...payload.roles];
  }
  if (payload.status !== undefined) {
    strictBody.status = payload.status;
  }
  const response = await performRequest(
    `/api/v1/tenant/members/${encodeURIComponent(memberId)}`,
    {
      method: "PATCH",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(strictBody),
      signal: options?.signal,
    },
  );
  return (await response.json()) as TenantMemberRead;
}

export async function deleteTenantMember(
  token: string,
  memberId: string,
  options?: { signal?: AbortSignal },
): Promise<TenantMemberDeleteResponse> {
  if (!UUID_PATTERN.test(memberId) || memberId.toLowerCase() === NIL_UUID) {
    throw new ApiClientError({
      status: 422,
      code: "validation",
      message: "Invalid member identifier.",
    });
  }
  const response = await performRequest(
    `/api/v1/tenant/members/${encodeURIComponent(memberId)}`,
    {
      method: "DELETE",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token}`,
      },
      signal: options?.signal,
    },
  );
  return (await response.json()) as TenantMemberDeleteResponse;
}

export async function fetchTenantGroups(
  token: string,
  options?: { signal?: AbortSignal },
): Promise<TenantGroupRead[]> {
  const response = await performRequest("/api/v1/tenant/groups", {
    method: "GET",
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${token}`,
    },
    signal: options?.signal,
  });
  return (await response.json()) as TenantGroupRead[];
}

export async function createTenantGroup(
  token: string,
  payload: TenantGroupCreateRequest,
  options?: { signal?: AbortSignal },
): Promise<TenantGroupRead> {
  const strictBody = {
    group_id: payload.group_id.trim(),
    name: payload.name.trim(),
  };
  const response = await performRequest("/api/v1/tenant/groups", {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(strictBody),
    signal: options?.signal,
  });
  return (await response.json()) as TenantGroupRead;
}

export async function deleteTenantGroup(
  token: string,
  groupRowId: string,
  options?: { signal?: AbortSignal },
): Promise<TenantGroupDeleteResponse> {
  if (
    !UUID_PATTERN.test(groupRowId) ||
    groupRowId.toLowerCase() === NIL_UUID
  ) {
    throw new ApiClientError({
      status: 422,
      code: "validation",
      message: "Invalid group identifier.",
    });
  }
  const response = await performRequest(
    `/api/v1/tenant/groups/${encodeURIComponent(groupRowId)}`,
    {
      method: "DELETE",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token}`,
      },
      signal: options?.signal,
    },
  );
  return (await response.json()) as TenantGroupDeleteResponse;
}

export async function addTenantGroupMember(
  token: string,
  groupRowId: string,
  memberId: string,
  options?: { signal?: AbortSignal },
): Promise<TenantGroupMemberMutationResponse> {
  const response = await performRequest(
    `/api/v1/tenant/groups/${encodeURIComponent(groupRowId)}/members/${encodeURIComponent(memberId)}`,
    {
      method: "POST",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token}`,
      },
      signal: options?.signal,
    },
  );
  return (await response.json()) as TenantGroupMemberMutationResponse;
}

export async function removeTenantGroupMember(
  token: string,
  groupRowId: string,
  memberId: string,
  options?: { signal?: AbortSignal },
): Promise<TenantGroupMemberMutationResponse> {
  const response = await performRequest(
    `/api/v1/tenant/groups/${encodeURIComponent(groupRowId)}/members/${encodeURIComponent(memberId)}`,
    {
      method: "DELETE",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token}`,
      },
      signal: options?.signal,
    },
  );
  return (await response.json()) as TenantGroupMemberMutationResponse;
}

export async function fetchDemoBootstrap(options?: {
  signal?: AbortSignal;
}): Promise<DemoBootstrapResponse> {
  const response = await performRequest("/api/v1/demo/bootstrap", {
    method: "GET",
    headers: {
      Accept: "application/json",
      "X-Sentinel-Demo": "1",
    },
    signal: options?.signal,
  });
  return (await response.json()) as DemoBootstrapResponse;
}

export async function toggleDemoAcl(
  adminToken: string,
  payload: DemoAclToggleRequest,
  options?: { signal?: AbortSignal },
): Promise<DemoAclToggleResponse> {
  const strictBody: DemoAclToggleRequest = {
    document_id: payload.document_id,
    target_user_id: payload.target_user_id,
    grant: payload.grant,
  };
  const response = await performRequest("/api/v1/demo/acl/toggle", {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
      Authorization: `Bearer ${adminToken}`,
    },
    body: JSON.stringify(strictBody),
    signal: options?.signal,
  });
  return (await response.json()) as DemoAclToggleResponse;
}

export async function fetchAuthorizedDocuments(
  token: string,
  options?: { includeInProgress?: boolean; signal?: AbortSignal },
): Promise<DocumentRead[]> {
  const params = new URLSearchParams({
    authorized_only: "true",
    limit: "50",
  });
  if (options?.includeInProgress === true) {
    params.set("include_in_progress", "true");
  }
  const response = await performRequest(
    `/api/v1/documents?${params.toString()}`,
    {
      method: "GET",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token}`,
      },
      signal: options?.signal,
    },
  );
  return (await response.json()) as DocumentRead[];
}

export async function uploadDocument(
  token: string,
  file: File,
  options?: { title?: string; doOcr?: boolean; signal?: AbortSignal },
): Promise<DocumentUploadResponse> {
  const formData = new FormData();
  formData.append("file", file, file.name);
  const trimmedTitle = options?.title?.trim();
  if (trimmedTitle) {
    formData.append("title", trimmedTitle);
  }
  if (options?.doOcr === true) {
    formData.append("do_ocr", "true");
  }
  // Never manually set Content-Type for FormData so the browser emits the multipart boundary.
  const response = await performRequest("/api/v1/documents", {
    method: "POST",
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: formData,
    signal: options?.signal,
  });
  return (await response.json()) as DocumentUploadResponse;
}

export async function fetchDocumentDetail(
  token: string,
  documentId: string,
  options?: { signal?: AbortSignal },
): Promise<DocumentDetail> {
  if (
    !UUID_PATTERN.test(documentId) ||
    documentId.toLowerCase() === NIL_UUID
  ) {
    throw new ApiClientError({
      status: 422,
      code: "validation",
      message: "Invalid document identifier.",
    });
  }
  const response = await performRequest(
    `/api/v1/documents/${encodeURIComponent(documentId)}`,
    {
      method: "GET",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token}`,
      },
      signal: options?.signal,
    },
  );
  return (await response.json()) as DocumentDetail;
}

export async function deleteDocument(
  token: string,
  documentId: string,
  options?: { signal?: AbortSignal },
): Promise<DocumentDeleteResponse> {
  if (
    !UUID_PATTERN.test(documentId) ||
    documentId.toLowerCase() === NIL_UUID
  ) {
    throw new ApiClientError({
      status: 422,
      code: "validation",
      message: "Invalid document identifier.",
    });
  }
  const response = await performRequest(
    `/api/v1/documents/${encodeURIComponent(documentId)}`,
    {
      method: "DELETE",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token}`,
      },
      signal: options?.signal,
    },
  );
  return (await response.json()) as DocumentDeleteResponse;
}

export async function fetchDocumentShares(
  token: string,
  documentId: string,
  options?: { signal?: AbortSignal },
): Promise<DocumentShareListResponse> {
  if (
    !UUID_PATTERN.test(documentId) ||
    documentId.toLowerCase() === NIL_UUID
  ) {
    throw new ApiClientError({
      status: 422,
      code: "validation",
      message: "Invalid document identifier.",
    });
  }
  const response = await performRequest(
    `/api/v1/documents/${encodeURIComponent(documentId)}/shares`,
    {
      method: "GET",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token}`,
      },
      signal: options?.signal,
    },
  );
  return (await response.json()) as DocumentShareListResponse;
}

export async function grantDocumentShare(
  token: string,
  documentId: string,
  payload: DocumentShareGrantRequest,
  options?: { signal?: AbortSignal },
): Promise<DocumentShareMutationResponse> {
  if (
    !UUID_PATTERN.test(documentId) ||
    documentId.toLowerCase() === NIL_UUID
  ) {
    throw new ApiClientError({
      status: 422,
      code: "validation",
      message: "Invalid document identifier.",
    });
  }
  const strictBody: DocumentShareGrantRequest = {
    principal_type: payload.principal_type,
    principal_id: payload.principal_id.trim(),
    relation: payload.relation,
  };
  const response = await performRequest(
    `/api/v1/documents/${encodeURIComponent(documentId)}/shares`,
    {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(strictBody),
      signal: options?.signal,
    },
  );
  return (await response.json()) as DocumentShareMutationResponse;
}

export async function revokeDocumentShare(
  token: string,
  documentId: string,
  params: {
    principal_type: SharePrincipalType;
    principal_id: string;
    relation: ShareRelation;
    signal?: AbortSignal;
  },
): Promise<DocumentShareMutationResponse> {
  if (
    !UUID_PATTERN.test(documentId) ||
    documentId.toLowerCase() === NIL_UUID
  ) {
    throw new ApiClientError({
      status: 422,
      code: "validation",
      message: "Invalid document identifier.",
    });
  }
  const query = new URLSearchParams({
    principal_type: params.principal_type,
    principal_id: params.principal_id,
    relation: params.relation,
  });
  const response = await performRequest(
    `/api/v1/documents/${encodeURIComponent(documentId)}/shares?${query.toString()}`,
    {
      method: "DELETE",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token}`,
      },
      signal: params.signal,
    },
  );
  return (await response.json()) as DocumentShareMutationResponse;
}

export async function submitAnswer(
  token: string,
  payload: AnswerRequest,
  options?: { signal?: AbortSignal },
): Promise<AnswerResponse> {
  const trimmedQuery = payload.query.normalize("NFC").trim();
  if (!trimmedQuery) {
    throw new ApiClientError({
      status: 422,
      code: "validation",
      message: "Query must be non-empty.",
    });
  }

  // Construct strictly schema-allowed fields (backend enforces ConfigDict(extra="forbid")).
  const strictBody: {
    query: string;
    top_k: number;
    rerank_top_n: number;
    use_cache: boolean;
    session_id?: string | null;
  } = {
    query: trimmedQuery,
    top_k: payload.top_k ?? 20,
    rerank_top_n: payload.rerank_top_n ?? 5,
    use_cache: payload.use_cache ?? true,
  };

  if (payload.session_id !== undefined && payload.session_id !== null) {
    if (
      !UUID_PATTERN.test(payload.session_id) ||
      payload.session_id.toLowerCase() === NIL_UUID
    ) {
      throw new ApiClientError({
        status: 422,
        code: "validation",
        message: "session_id must be a valid non-nil UUID.",
      });
    }
    strictBody.session_id = payload.session_id;
  }

  const response = await performRequest("/api/v1/answer", {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(strictBody),
    signal: options?.signal,
  });
  return (await response.json()) as AnswerResponse;
}

export interface StreamAnswerCallbacks {
  readonly onMeta?: (event: AnswerStreamMetaEvent) => void;
  readonly onDelta?: (event: AnswerStreamDeltaEvent) => void;
  readonly onDone?: (event: AnswerResponse) => void;
  readonly onError?: (event: AnswerStreamErrorEvent) => void;
}

/**
 * Zero-trust SSE streaming client using fetch() + ReadableStream (never EventSource,
 * keeping bearer JWTs strictly in Authorization headers and React memory).
 */
export async function streamAnswer(
  token: string,
  payload: AnswerRequest,
  callbacks: StreamAnswerCallbacks,
  options?: { signal?: AbortSignal },
): Promise<AnswerResponse | null> {
  const trimmedQuery = payload.query.normalize("NFC").trim();
  if (!trimmedQuery) {
    throw new ApiClientError({
      status: 422,
      code: "validation",
      message: "Query must be non-empty.",
    });
  }

  const strictBody: {
    query: string;
    top_k: number;
    rerank_top_n: number;
    use_cache: boolean;
    session_id?: string | null;
  } = {
    query: trimmedQuery,
    top_k: payload.top_k ?? 20,
    rerank_top_n: payload.rerank_top_n ?? 5,
    use_cache: payload.use_cache ?? true,
  };
  if (payload.session_id !== undefined && payload.session_id !== null) {
    if (
      !UUID_PATTERN.test(payload.session_id) ||
      payload.session_id.toLowerCase() === NIL_UUID
    ) {
      throw new ApiClientError({
        status: 422,
        code: "validation",
        message: "session_id must be a valid non-nil UUID.",
      });
    }
    strictBody.session_id = payload.session_id;
  }

  const response = await performRequest("/api/v1/answer/stream", {
    method: "POST",
    headers: {
      Accept: "text/event-stream",
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(strictBody),
    signal: options?.signal,
  });

  if (!response.body) {
    throw new ApiClientError({
      status: 503,
      code: "unavailable",
      message: "Streaming response body is unavailable.",
    });
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let buffer = "";
  let finalAnswer: AnswerResponse | null = null;

  const dispatchFrame = (rawFrame: string) => {
    const lines = rawFrame.split("\n");
    let eventName = "message";
    const dataLines: string[] = [];
    for (const rawLine of lines) {
      const line = rawLine.replace(/\r$/, "");
      if (!line || line.startsWith(":")) {
        continue;
      }
      if (line.startsWith("event:")) {
        eventName = line.slice(6).trim();
      } else if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).trimStart());
      }
    }
    if (dataLines.length === 0) {
      return;
    }
    const rawData = dataLines.join("\n");
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawData);
    } catch {
      return;
    }

    if (eventName === "meta" && callbacks.onMeta) {
      callbacks.onMeta(parsed as AnswerStreamMetaEvent);
    } else if (eventName === "delta" && callbacks.onDelta) {
      callbacks.onDelta(parsed as AnswerStreamDeltaEvent);
    } else if (eventName === "done") {
      const doneEvent = parsed as AnswerResponse;
      finalAnswer = doneEvent;
      callbacks.onDone?.(doneEvent);
    } else if (eventName === "error") {
      const errEvent = parsed as AnswerStreamErrorEvent;
      const safeDetail =
        sanitizeServerDetail(errEvent?.detail) ??
        "Grounded answer synthesis service is temporarily unavailable.";
      callbacks.onError?.({ detail: safeDetail });
    }
  };

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        buffer += decoder.decode();
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      const frames = buffer.split("\n\n");
      buffer = frames.pop() ?? "";
      for (const frame of frames) {
        if (frame.trim()) {
          dispatchFrame(frame);
        }
      }
    }
    if (buffer.trim()) {
      dispatchFrame(buffer);
    }
  } finally {
    reader.releaseLock();
  }

  return finalAnswer;
}

export async function fetchConversations(
  token: string,
  options?: { limit?: number; offset?: number; signal?: AbortSignal },
): Promise<ConversationSummary[]> {
  const params = new URLSearchParams({
    limit: String(options?.limit ?? 50),
    offset: String(options?.offset ?? 0),
  });
  const response = await performRequest(
    `/api/v1/conversations?${params.toString()}`,
    {
      method: "GET",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token}`,
      },
      signal: options?.signal,
    },
  );
  return (await response.json()) as ConversationSummary[];
}

export async function fetchConversationDetail(
  token: string,
  conversationId: string,
  options?: { signal?: AbortSignal },
): Promise<ConversationDetailResponse> {
  if (
    !UUID_PATTERN.test(conversationId) ||
    conversationId.toLowerCase() === NIL_UUID
  ) {
    throw new ApiClientError({
      status: 422,
      code: "validation",
      message: "Invalid conversation identifier.",
    });
  }
  const response = await performRequest(
    `/api/v1/conversations/${encodeURIComponent(conversationId)}`,
    {
      method: "GET",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token}`,
      },
      signal: options?.signal,
    },
  );
  return (await response.json()) as ConversationDetailResponse;
}

export async function deleteConversation(
  token: string,
  conversationId: string,
  options?: { signal?: AbortSignal },
): Promise<ConversationDeleteResponse> {
  if (
    !UUID_PATTERN.test(conversationId) ||
    conversationId.toLowerCase() === NIL_UUID
  ) {
    throw new ApiClientError({
      status: 422,
      code: "validation",
      message: "Invalid conversation identifier.",
    });
  }
  const response = await performRequest(
    `/api/v1/conversations/${encodeURIComponent(conversationId)}`,
    {
      method: "DELETE",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token}`,
      },
      signal: options?.signal,
    },
  );
  return (await response.json()) as ConversationDeleteResponse;
}

export async function submitTurnFeedback(
  token: string,
  conversationId: string,
  turnId: string,
  payload: { rating: TurnFeedbackRating; comment?: string | null },
  options?: { signal?: AbortSignal },
): Promise<TurnFeedbackRead> {
  if (
    !UUID_PATTERN.test(conversationId) ||
    conversationId.toLowerCase() === NIL_UUID ||
    !UUID_PATTERN.test(turnId) ||
    turnId.toLowerCase() === NIL_UUID
  ) {
    throw new ApiClientError({
      status: 422,
      code: "validation",
      message: "Invalid conversation or turn identifier.",
    });
  }
  const body: { rating: TurnFeedbackRating; comment?: string | null } = {
    rating: payload.rating,
  };
  if (payload.comment !== undefined) {
    body.comment = payload.comment?.trim() || null;
  }
  const response = await performRequest(
    `/api/v1/conversations/${encodeURIComponent(conversationId)}/turns/${encodeURIComponent(turnId)}/feedback`,
    {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(body),
      signal: options?.signal,
    },
  );
  return (await response.json()) as TurnFeedbackRead;
}

export async function deleteTurnFeedback(
  token: string,
  conversationId: string,
  turnId: string,
  options?: { signal?: AbortSignal },
): Promise<TurnFeedbackDeleteResponse> {
  if (
    !UUID_PATTERN.test(conversationId) ||
    conversationId.toLowerCase() === NIL_UUID ||
    !UUID_PATTERN.test(turnId) ||
    turnId.toLowerCase() === NIL_UUID
  ) {
    throw new ApiClientError({
      status: 422,
      code: "validation",
      message: "Invalid conversation or turn identifier.",
    });
  }
  const response = await performRequest(
    `/api/v1/conversations/${encodeURIComponent(conversationId)}/turns/${encodeURIComponent(turnId)}/feedback`,
    {
      method: "DELETE",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token}`,
      },
      signal: options?.signal,
    },
  );
  return (await response.json()) as TurnFeedbackDeleteResponse;
}

export async function fetchDocumentPageBlobUrl(
  token: string,
  documentId: string,
  pageNo: number,
  options?: {
    dpi?: number;
    unredacted?: boolean;
    signal?: AbortSignal;
  },
): Promise<string> {
  if (
    !UUID_PATTERN.test(documentId) ||
    documentId.toLowerCase() === NIL_UUID
  ) {
    throw new ApiClientError({
      status: 422,
      code: "validation",
      message: "Invalid document identifier.",
    });
  }
  if (!Number.isInteger(pageNo) || pageNo < 1 || pageNo > 500) {
    throw new ApiClientError({
      status: 422,
      code: "validation",
      message: "Page number must be an integer between 1 and 500.",
    });
  }

  const params = new URLSearchParams();
  if (options?.dpi !== undefined) {
    params.set("dpi", String(options.dpi));
  }
  if (options?.unredacted === true) {
    params.set("unredacted", "true");
  }
  const querySuffix = params.toString() ? `?${params.toString()}` : "";
  const path = `/api/v1/documents/${encodeURIComponent(documentId)}/pages/${pageNo}${querySuffix}`;

  const response = await performRequest(path, {
    method: "GET",
    headers: {
      Accept: "image/png",
      Authorization: `Bearer ${token}`,
    },
    signal: options?.signal,
  });

  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.startsWith("image/png")) {
    throw new ApiClientError({
      status: 503,
      code: "unavailable",
      message: "Unexpected content type returned for rendered PDF page.",
    });
  }

  const blob = await response.blob();
  const objectUrl = URL.createObjectURL(blob);
  if (options?.signal?.aborted) {
    URL.revokeObjectURL(objectUrl);
    throw new DOMException("Aborted", "AbortError");
  }
  return objectUrl;
}

export type AnswerSegment =
  | { readonly kind: "text"; readonly text: string }
  | {
      readonly kind: "citation";
      readonly indexKey: string;
      readonly label: string;
    };

export interface FormattedAnswerLine {
  readonly isTableRow: boolean;
  readonly segments: readonly AnswerSegment[];
}

/**
 * Normalizes synthesized grounded answer text before segment parsing:
 * 1. Tightens spacing around [k] tags so punctuation sits flush ([1]. instead of [1] .).
 * 2. Splits inline pipe-delimited (|) Markdown table spans onto clean lines and drops
 *    pure separator rows (| --- | --- |) so extractive table answers read cleanly.
 */
export function normalizeGroundedAnswerText(answer: string): string {
  // Collapse horizontal spaces immediately before [k] into no space (badge ml-1 provides uniform 4px gap)
  // and remove any horizontal space between [k] and closing punctuation ([1] . -> [1].).
  let text = answer
    .replace(/[ \t]+(\[\d+\])/g, "$1")
    .replace(/(\[\d+\])[ \t]+([.,;:!?)])/g, "$1$2");

  // Break space-joined pipe-delimited table rows onto distinct lines:
  // e.g. "| Col A | Col B |[1]. | Val A | Val B |[2]." or "| A | B | | C | D |"
  text = text
    .replace(/(\[\d+\][.,;:]?)[ \t]+(?=\|)/g, "$1\n")
    .replace(/\|[ \t]+\|(?=[ \t]*[^|\n]+\|)/g, "|\n|");

  const rawLines = text.split("\n");
  const cleanedLines: string[] = [];
  for (const rawLine of rawLines) {
    const trimmed = rawLine.trim();
    if (!trimmed) {
      if (
        cleanedLines.length > 0 &&
        cleanedLines[cleanedLines.length - 1] !== ""
      ) {
        cleanedLines.push("");
      }
      continue;
    }
    // Skip pure Markdown table divider rows like | --- | :---: | --- |
    if (/^\|?[\s\-:|]+\|[\s\-:|]*$/.test(trimmed) && trimmed.includes("-")) {
      continue;
    }
    cleanedLines.push(trimmed);
  }
  return cleanedLines.join("\n").trim();
}

/**
 * Splits synthesized answer text into plain text nodes and [k] citation tokens
 * so everything renders safely as React elements without dangerouslySetInnerHTML.
 */
export function parseAnswerSegments(answer: string): AnswerSegment[] {
  const normalized = normalizeGroundedAnswerText(answer);
  const parts = normalized.split(/(\[\d+\])/g);
  const segments: AnswerSegment[] = [];
  for (const part of parts) {
    if (!part) {
      continue;
    }
    const match = /^\[(\d+)\]$/.exec(part);
    const indexKey = match?.[1];
    if (indexKey !== undefined) {
      segments.push({
        kind: "citation",
        indexKey,
        label: part,
      });
    } else {
      segments.push({
        kind: "text",
        text: part,
      });
    }
  }
  return segments;
}

/**
 * Parses an answer into structured lines (distinguishing pipe-delimited table rows
 * from prose paragraphs) with safe React segments per line.
 */
export function parseFormattedAnswerLines(
  answer: string,
): FormattedAnswerLine[] {
  const normalized = normalizeGroundedAnswerText(answer);
  if (!normalized) {
    return [];
  }
  return normalized.split("\n").map((line) => {
    const pipeCount = (line.match(/\|/g) ?? []).length;
    const isTableRow = pipeCount >= 2;
    const displayLine = isTableRow
      ? line
          .replace(/^\|\s*/, "")
          .replace(/\s*\|(\[\d+\][.,;:]?)?$/, "$1")
          .replace(/\s*\|\s*/g, "  │  ")
      : line;

    const parts = displayLine.split(/(\[\d+\])/g);
    const segments: AnswerSegment[] = [];
    for (const part of parts) {
      if (!part) {
        continue;
      }
      const match = /^\[(\d+)\]$/.exec(part);
      const indexKey = match?.[1];
      if (indexKey !== undefined) {
        segments.push({
          kind: "citation",
          indexKey,
          label: part,
        });
      } else {
        segments.push({
          kind: "text",
          text: part,
        });
      }
    }
    return { isTableRow, segments };
  });
}

export async function fetchAuditLogs(
  token: string,
  params?: AuditLogQueryParams,
  options?: { signal?: AbortSignal },
): Promise<AuditLogListResponse> {
  const query = new URLSearchParams();
  if (params?.category) {
    query.set("category", params.category);
  }
  const action = params?.action?.trim();
  if (action) {
    query.set("action", action);
  }
  const actionPrefix = params?.action_prefix?.trim();
  if (actionPrefix) {
    query.set("action_prefix", actionPrefix);
  }
  const actorId = params?.actor_id?.trim();
  if (actorId) {
    query.set("actor_id", actorId);
  }
  const documentId = params?.document_id?.trim();
  if (documentId) {
    if (!UUID_PATTERN.test(documentId) || documentId.toLowerCase() === NIL_UUID) {
      throw new ApiClientError({
        status: 422,
        code: "validation",
        message: "Document ID filter must be a valid non-nil UUID.",
      });
    }
    query.set("document_id", documentId);
  }
  if (params?.since) {
    query.set("since", params.since);
  }
  if (params?.until) {
    query.set("until", params.until);
  }
  if (params?.limit !== undefined) {
    query.set("limit", String(params.limit));
  }
  if (params?.offset !== undefined) {
    query.set("offset", String(params.offset));
  }
  const qs = query.toString();
  const path = qs ? `/api/v1/audit-logs?${qs}` : "/api/v1/audit-logs";
  const response = await performRequest(path, {
    method: "GET",
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${token}`,
    },
    signal: options?.signal,
  });
  return (await response.json()) as AuditLogListResponse;
}

export function createSessionUuid(): string {
  if (
    typeof globalThis.crypto !== "undefined" &&
    typeof globalThis.crypto.randomUUID === "function"
  ) {
    return globalThis.crypto.randomUUID();
  }
  // Standards-compliant RFC 4122 v4 fallback using CSPRNG bytes.
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(
    "",
  );
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}
