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

export type WorkbenchTheme = "porcelain" | "midnight";

export interface SessionTurnItem {
  readonly turnId: string;
  readonly turnNumber: number;
  readonly query: string;
  readonly response: AnswerResponse;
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
