# ADR-011: LLM-First Streaming, Private-LLM Allowlist, Query Condensation, and RLS Conversation Persistence

- **Status**: Accepted
- **Date**: 2026-12-29
- **Last verified**: 2026-12-29
- **Drift triggers**:
  - Adding answer-side PII detokenization before or during streaming (requires buffering tokens spanning `[ENTITY_...]` placeholders and pre-committed `AuditLog` gating)
  - Moving conversation history to an external store or disabling live OpenFGA `BatchCheck` on historical turn reloads
  - Changing SSRF rules for `LLM_API_BASE_URL` or adding HTTP redirect following on external LLM clients
  - Changing `public.conversation_turns` immutability grants (`SELECT`, `INSERT`, `DELETE` only)

## Y-Statement

In the context of turning Sentinel RAG's zero-trust answer endpoint into a responsive, multi-turn LLM experience for both cloud and self-hosted VPC deployments, facing extractive-only defaults, blocked in-VPC vLLM/Ollama URLs, naive query concatenation, non-streaming replies, and ephemeral React-only thread state, we decided for **`SYNTHESIZER_BACKEND=auto`, an explicit `LLM_ALLOWED_PRIVATE_HOSTS` allowlist (preserving unconditional metadata/link-local SSRF blocks), sentence-buffered Spotlighting SSE streaming (`POST /api/v1/answer/stream`), Spotlighting-guarded LLM query condensation with concat fallback, and 3-table `FORCE RLS` PostgreSQL conversation + feedback persistence with live OpenFGA re-verification**, to achieve **LLM-first streaming UX without weakening prompt-injection leak guards, zero ungrounded token emission, in-VPC self-hosting support, and revocation-safe reloadable chat history**, accepting **one-sentence first-token latency while the Spotlighting verifier checks leaks and grounding, plus a fast Turn-2+ LLM condensation call when `openai_compatible` is active**.

## Context

Prior to Item #4, `SYNTHESIZER_BACKEND` defaulted to `"extractive"`, `LLM_API_BASE_URL` rejected all private IPs outside `local`/`test`, multi-turn follow-ups merely prepended the previous question, `POST /api/v1/answer` returned only after full completion, and refreshing the browser dropped all thread state because history lived in React state and TTL-bound Redis keys.

## Decision

1. **LLM-first `auto` backend & explicit private-host allowlist**:
   - `SYNTHESIZER_BACKEND=auto` (default) resolves to `"openai_compatible"` when `LLM_API_BASE_URL` is configured, and falls back to `"extractive"` when unset.
   - `LLM_ALLOWED_PRIVATE_HOSTS` accepts exact hostnames and RFC1918/ULA IPs/CIDRs (no wildcards `*`), allowing in-VPC vLLM/Ollama in `staging`/`production` (and allowing keyless requests for allowlisted hosts). Plain `http://` requires explicit `LLM_ALLOW_INSECURE_PRIVATE_HTTP=true`.
   - Cloud metadata and link-local/unspecified/multicast addresses (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, `metadata.google.internal`, `0.0.0.0`, `::`) remain unconditionally blocked even if listed.
2. **Sentence-buffered Spotlighting SSE (`POST /api/v1/answer/stream`)**:
   - Pre-stream ownership, OpenFGA authz, retrieval, and concurrency backpressure run before returning `StreamingResponse`, preserving standard HTTP `403`/`429`/`503` + CORS responses.
   - `SentenceStreamVerifier` performs rolling leak checks across token boundaries, holds uncited leading prose until at least one valid `[1..N]` citation arrives, strips datamarks and exfiltration markup (`![]()`, `<img>`, raw URLs), and aborts with `CANONICAL_REFUSAL_TEXT` on any canary, nonce, or prompt-injection detection.
   - The frontend streams over `fetch()` + `ReadableStream` (never `EventSource`), keeping JWTs strictly in memory and rendering text as React text nodes.
3. **Spotlighting-guarded LLM query condensation**:
   - Follow-up turns (`prior_turns` non-empty) invoke `OpenAICompatibleQueryCondenser` with `<untrusted_history_{nonce}>` datamarking (`temperature=0.0`, `<= 5s` timeout) and validate outputs against Spotlighting/injection checks, falling back to `compose_contextual_retrieval_query` on any failure. Multi-turn follow-ups continue bypassing the shared `@acl_scope_hash` semantic cache.
4. **13-table `FORCE RLS` conversation & feedback persistence (`0005`)**:
   - `conversations` (CRUD), `conversation_turns` (`SELECT, INSERT, DELETE` — immutable), and `turn_feedback` (CRUD, `rating IN (-1, 1)`) enforce composite `(tenant_id, id)` keys, `ON DELETE RESTRICT` composite FKs, and canonical fail-closed policies.
   - Every query, condensed query, answer, title, and feedback comment passes through `redact_query_pii` before persistence.
   - On every history load, `ConversationStore` re-verifies `cited_document_ids` via live OpenFGA `BatchCheck` + `FORCE RLS`; turns citing revoked or deleted documents return `access_revoked=true` with empty citations and a safe placeholder.

## Consequences

- **Positive**: Seamless LLM-first streaming UX, compatible with both hosted APIs and in-VPC vLLM/Ollama, reloadable history that honors 0-ms OpenFGA revocation, and user feedback ready for future quality evaluation pipelines.
- **Negative / Trade-offs**: First visible delta waits for the first complete grounded sentence rather than raw token-by-token emission (intentional security tradeoff to prevent partial-token leak/exfil bypasses).
