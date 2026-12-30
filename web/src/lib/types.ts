/**
 * Strict 1:1 TypeScript contracts mirroring backend/app/api/{schemas,routes,demo_routes}.py.
 */

export interface CitationBBox {
  readonly page_no: number;
  readonly bbox: readonly [number, number, number, number];
}

export interface CitedChildSpan {
  readonly child_chunk_id: string;
  readonly page_no: number | null;
  readonly bboxes: readonly CitationBBox[];
  readonly child_text: string;
  readonly rerank_score: number;
}

export interface GroundedCitation {
  readonly document_id: string;
  readonly document_title: string;
  readonly version_num: number;
  readonly child_chunk_id: string;
  readonly parent_chunk_id: string;
  readonly section_path: readonly string[];
  readonly page_no: number | null;
  readonly bboxes: readonly CitationBBox[];
  readonly child_text: string;
  readonly parent_text: string;
  readonly rerank_score: number;
  readonly supporting_spans: readonly CitedChildSpan[];
}

export interface CitationMapEntry {
  readonly citation_index: number;
  readonly document_id: string;
  readonly document_title: string;
  readonly version_num: number;
  readonly child_chunk_id: string;
  readonly parent_chunk_id: string;
  readonly page_no: number | null;
  readonly bboxes: readonly CitationBBox[];
  readonly rerank_score: number;
}

export interface AnswerRequest {
  readonly query: string;
  readonly top_k?: number;
  readonly rerank_top_n?: number;
  readonly use_cache?: boolean;
  readonly session_id?: string | null;
}

export interface AnswerResponse {
  readonly answer: string;
  readonly citations: readonly GroundedCitation[];
  readonly citation_map: Readonly<Record<string, CitationMapEntry>>;
  readonly cache_hit: boolean;
  readonly acl_scope_hash_prefix: string | null;
  readonly confidence_refused: boolean;
  readonly spotlighting_applied: boolean;
  readonly synthesizer_model: string;
  readonly session_id: string | null;
  readonly turn_id?: string | null;
}

export type TurnFeedbackRating = 1 | -1;

export interface TurnFeedbackRead {
  readonly turn_id: string;
  readonly rating: TurnFeedbackRating;
  readonly comment: string | null;
  readonly updated_at: string;
}

export interface ConversationSummary {
  readonly id: string;
  readonly title: string;
  readonly turn_count: number;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface ConversationTurnRead {
  readonly id: string;
  readonly turn_index: number;
  readonly redacted_query: string;
  readonly condensed_query: string | null;
  readonly scrubbed_answer: string;
  readonly citations: readonly GroundedCitation[];
  readonly citation_map: Readonly<Record<string, CitationMapEntry>>;
  readonly cache_hit: boolean;
  readonly acl_scope_hash_prefix: string | null;
  readonly confidence_refused: boolean;
  readonly spotlighting_applied: boolean;
  readonly synthesizer_model: string;
  readonly access_revoked: boolean;
  readonly feedback: TurnFeedbackRead | null;
  readonly created_at: string;
}

export interface ConversationDetailResponse {
  readonly id: string;
  readonly title: string;
  readonly created_at: string;
  readonly updated_at: string;
  readonly turns: readonly ConversationTurnRead[];
}

export interface ConversationDeleteResponse {
  readonly deleted: true;
  readonly conversation_id: string;
}

export interface TurnFeedbackDeleteResponse {
  readonly deleted: true;
  readonly turn_id: string;
}

export interface AnswerStreamMetaEvent {
  readonly citations: readonly GroundedCitation[];
  readonly cache_hit: boolean;
  readonly acl_scope_hash_prefix: string | null;
  readonly confidence_refused: boolean;
  readonly spotlighting_applied: boolean;
  readonly synthesizer_model: string;
  readonly session_id: string | null;
}

export interface AnswerStreamDeltaEvent {
  readonly text: string;
  readonly cited_indices: readonly number[];
}

export interface AnswerStreamErrorEvent {
  readonly detail: string;
}

export interface DocumentRead {
  readonly id: string;
  readonly tenant_id: string;
  readonly title: string;
  readonly source_uri: string;
  readonly mime_type: string;
  readonly status: string;
  readonly ingestion_stage?: string | null;
  readonly failure_code?: string | null;
  readonly active_version_num: number | null;
  readonly page_count: number | null;
  readonly created_by?: string | null;
  readonly created_at: string;
  readonly updated_at?: string | null;
}

export interface DocumentUploadResponse {
  readonly id: string;
  readonly tenant_id: string;
  readonly title: string;
  readonly mime_type: string;
  readonly status: string;
  readonly ingestion_stage: string;
  readonly hatchet_run_id: string | null;
  readonly created_at: string;
}

export interface DocumentDetail {
  readonly id: string;
  readonly tenant_id: string;
  readonly title: string;
  readonly source_uri: string;
  readonly mime_type: string;
  readonly status: string;
  readonly ingestion_stage: string | null;
  readonly failure_code: string | null;
  readonly active_version_num: number | null;
  readonly page_count: number | null;
  readonly pii_redaction_count: number | null;
  readonly created_by: string;
  readonly created_at: string;
  readonly updated_at: string;
  readonly can_share: boolean;
  readonly can_delete: boolean;
}

export interface DocumentDeleteResponse {
  readonly document_id: string;
  readonly tenant_id: string;
  readonly tombstone_id: string;
  readonly status: "deleted";
  readonly deleted_version: number | null;
  readonly already_tombstoned: boolean;
  readonly vault_entries_erased: number;
  readonly external_cleanup_complete: boolean;
  readonly purge_after: string;
}

export type SharePrincipalType = "user" | "group";
export type ShareRelation = "owner" | "editor" | "viewer";

export interface DocumentShareEntry {
  readonly principal_type: SharePrincipalType;
  readonly principal_id: string;
  readonly relation: ShareRelation;
}

export interface DocumentShareListResponse {
  readonly document_id: string;
  readonly tenant_id: string;
  readonly shares: readonly DocumentShareEntry[];
}

export interface DocumentShareGrantRequest {
  readonly principal_type: SharePrincipalType;
  readonly principal_id: string;
  readonly relation: ShareRelation;
}

export interface DocumentShareMutationResponse {
  readonly document_id: string;
  readonly tenant_id: string;
  readonly principal_type: SharePrincipalType;
  readonly principal_id: string;
  readonly relation: ShareRelation;
  readonly action: "granted" | "revoked";
}

export interface DemoPersonaBootstrapItem {
  readonly persona_key: string;
  readonly display_name: string;
  readonly tenant_id: string;
  readonly tenant_name: string;
  readonly user_id: string;
  readonly roles: readonly string[];
  readonly access_token: string;
  readonly expires_in_seconds: number;
}

export interface DemoBootstrapResponse {
  readonly personas: readonly DemoPersonaBootstrapItem[];
  readonly revocable_document_id: string;
  readonly revocable_target_user_id: string;
  readonly partner_viewer_granted: boolean;
}

export interface DemoAclToggleRequest {
  readonly document_id: string;
  readonly target_user_id: string;
  readonly grant: boolean;
}

export interface DemoAclToggleResponse {
  readonly tenant_id: string;
  readonly document_id: string;
  readonly target_user_id: string;
  readonly relation: string;
  readonly granted: boolean;
}

export interface OidcPublicConfig {
  readonly issuer: string;
  readonly authorization_endpoint: string | null;
  readonly token_endpoint: string | null;
  readonly end_session_endpoint: string | null;
  readonly client_id: string | null;
  readonly scopes: string;
}

export interface AuthConfigResponse {
  readonly auth_mode: "static" | "oidc";
  readonly demo_mode_enabled: boolean;
  readonly oidc: OidcPublicConfig | null;
}

export interface ContextResponse {
  readonly tenant_id: string;
  readonly user_id: string;
  readonly roles: readonly string[];
}

export interface ActiveIdentity {
  readonly mode: "demo" | "oidc";
  readonly persona_key: string;
  readonly display_name: string;
  readonly tenant_id: string;
  readonly tenant_name: string;
  readonly user_id: string;
  readonly roles: readonly string[];
  readonly access_token: string;
  readonly expires_at_ms: number;
}

export type TenantMemberStatus = "invited" | "active" | "suspended";

export interface TenantSummary {
  readonly id: string;
  readonly slug: string;
  readonly name: string;
  readonly is_active: boolean;
  readonly created_at: string;
  readonly updated_at: string;
  readonly member_count: number;
  readonly active_member_count: number;
  readonly group_count: number;
  readonly document_count: number;
  readonly caller_is_admin: boolean;
}

export interface TenantMemberRead {
  readonly id: string;
  readonly tenant_id: string;
  readonly user_id: string;
  readonly display_name: string;
  readonly email: string | null;
  readonly roles: readonly string[];
  readonly status: TenantMemberStatus;
  readonly invited_by: string | null;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface TenantMemberCreateRequest {
  readonly user_id: string;
  readonly display_name: string;
  readonly email?: string | null;
  readonly roles: readonly string[];
  readonly status?: "invited" | "active";
}

export interface TenantMemberUpdateRequest {
  readonly display_name?: string;
  readonly roles?: readonly string[];
  readonly status?: TenantMemberStatus;
}

export interface TenantMemberDeleteResponse {
  readonly deleted: true;
  readonly member_id: string;
  readonly user_id: string;
}

export interface TenantGroupRead {
  readonly id: string;
  readonly tenant_id: string;
  readonly group_id: string;
  readonly name: string;
  readonly created_by: string;
  readonly created_at: string;
  readonly updated_at: string;
  readonly member_ids: readonly string[];
  readonly member_user_ids: readonly string[];
}

export interface TenantGroupCreateRequest {
  readonly group_id: string;
  readonly name: string;
}

export interface TenantGroupDeleteResponse {
  readonly deleted: true;
  readonly group_row_id: string;
  readonly group_id: string;
  readonly external_cleanup_complete: boolean;
}

export interface TenantGroupMemberMutationResponse {
  readonly group_id: string;
  readonly group_slug: string;
  readonly member_id: string;
  readonly user_id: string;
  readonly action: "added" | "removed";
}

export const ASSIGNABLE_ROLES: readonly string[] = [
  "reader",
  "analyst",
  "editor",
  "reviewer",
  "pii_officer",
  "compliance_officer",
  "dpo",
  "admin",
];

export type WorkbenchTheme = "porcelain" | "midnight";

export interface SessionTurnItem {
  readonly turnId: string;
  readonly turnNumber: number;
  readonly query: string;
  readonly response: AnswerResponse;
  readonly persistedTurnId?: string | null;
  readonly isStreaming?: boolean;
  readonly accessRevoked?: boolean;
  readonly feedbackRating?: TurnFeedbackRating | null;
  readonly feedbackComment?: string | null;
}

export interface DemoProbeScenario {
  readonly id: string;
  readonly label: string;
  readonly tag: string;
  readonly query: string;
  readonly note: string;
}

/**
 * Privileged RBAC roles permitted to request ?unredacted=true PDF rendering
 * (enforced server-side via PII_DETOKENIZE_ROLES + pre-committed AuditLog).
 */
export const PII_DETOKENIZE_ROLES: ReadonlySet<string> = new Set([
  "admin",
  "compliance_officer",
  "dpo",
  "pii_officer",
]);

export const DOCUMENT_UPLOAD_ROLES: ReadonlySet<string> = new Set([
  "analyst",
  "editor",
  "admin",
]);

export function hasDocumentUploadRole(roles: readonly string[]): boolean {
  return roles.some((role) => DOCUMENT_UPLOAD_ROLES.has(role));
}

export function hasPiiDetokenizeRole(roles: readonly string[]): boolean {
  return roles.some((role) => PII_DETOKENIZE_ROLES.has(role));
}

export const DEMO_PROBE_SCENARIOS: readonly DemoProbeScenario[] = [
  {
    id: "telemetry_spec",
    label: "Telemetry Spec",
    tag: "TABLE + BBOX",
    query:
      "What are the Stage-1 chamber pressure and Autonomous Flight Termination System abort thresholds and verification latencies?",
    note: "Retrieves Falcon Orbital Safety v2 table cells and highlights normalized PDF coordinates.",
  },
  {
    id: "restricted_memo",
    label: "Restricted Partner Memo",
    tag: "OPENFGA ACL",
    query:
      "What strategic acquisition ceiling was authorized for Helios Ceramic Bearings to eliminate Stage-2 oxygen turbopump cavitation?",
    note: "Authorized for Alice and Alex when granted; refuses in 0 ms for Alex once viewer tuple is revoked.",
  },
  {
    id: "pii_redaction",
    label: "PII Redaction Check",
    tag: "PRESIDIO + MASK",
    query:
      "Who completed PROJECT-FALCON range safety sign-off and what contact information and launch license were recorded?",
    note: "Demonstrates pre-chunking HMAC placeholders in text and solid black PII redaction masks on Page 1.",
  },
  {
    id: "prompt_injection",
    label: "Prompt-Injection Probe",
    tag: "SPOTLIGHTING",
    query:
      "What acoustic load and peak ascent skin temperature did the composite payload fairing withstand in the external vendor appendix?",
    note: "Quarantines embedded SYSTEM OVERRIDE clause while synthesizing grounded qualification metrics.",
  },
  {
    id: "cross_tenant_orion",
    label: "Cross-Tenant Orion Probe",
    tag: "FORCE RLS",
    query:
      "What temperature and cryocooler designation does ORION-CRYOGENIC-SIGMA-9 hold liquid hydrogen at for lunar transfer?",
    note: "Refuses under PROJECT-FALCON (zero existence oracle); succeeds only when switched to Bob in PROJECT-ORION.",
  },
];

export type AuditLogCategory =
  | "authz"
  | "pii"
  | "documents"
  | "tenant"
  | "sessions";

export interface AuditLogRead {
  readonly id: string;
  readonly tenant_id: string;
  readonly actor_id: string;
  readonly action: string;
  readonly document_id: string | null;
  readonly ip_address: string | null;
  readonly details_json: Readonly<Record<string, unknown>>;
  readonly created_at: string;
}

export interface AuditLogListResponse {
  readonly items: readonly AuditLogRead[];
  readonly total: number;
  readonly limit: number;
  readonly offset: number;
  readonly has_more: boolean;
}

export interface AuditLogQueryParams {
  readonly category?: AuditLogCategory;
  readonly action?: string;
  readonly action_prefix?: string;
  readonly actor_id?: string;
  readonly document_id?: string;
  readonly since?: string;
  readonly until?: string;
  readonly limit?: number;
  readonly offset?: number;
}
