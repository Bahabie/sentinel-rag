# ADR-006: Local Microsoft Presidio PII Scrubbing and Per-Tenant HKDF/AES-256-GCM Pseudonymization Vault

- **Status**: Accepted
- **Date**: 2026-12-13
- **Last verified**: 2026-12-13
- **Decision-makers**: Sentinel RAG Security, Privacy & AI Pipeline Engineering
- **Drift triggers**:
  - Enterprise corpora require statistical person-name NER in Turkish (`tr_core_news_md`/`tr_core_news_trf`) or multilingual scripts beyond English (`en_core_web_sm`) + language-agnostic checksum recognizers (TCKN, IBAN, E.164 phone, credit card).
  - PII recall on the compliance evaluation benchmark falls below `0.95` for structured identifiers or `0.85` for unstructured person names, justifying a local ONNX/GLiNER token-classification model.
  - Key-rotation policy or enterprise customer BYOK mandates online multi-version keyring decryption (`key_version` `1..N`) backed by AWS KMS / GCP Cloud KMS / HashiCorp Vault envelope keys.
  - Regulatory posture shifts from reversible GDPR Art. 4(5) pseudonymization to strict Recital 26 anonymization (requiring per-erasure HMAC salt rotation and chunk re-ingestion).

## Y-Statement Summary

In the context of an enterprise multi-tenant RAG ingestion pipeline processing documents governed by GDPR and KVKK, facing third-party LLM/embedding PII exposure risks, cross-tenant rainbow-table correlation attacks, and the tension between coreference-preserving retrieval and GDPR Art. 17 / KVKK Art. 7 erasure duties, we decided for **100% offline pre-chunking Microsoft Presidio scrubbing (`en_core_web_sm` + deterministic checksum recognizers + two-pass intra-document entity consistency), tenant-keyed HMAC-SHA256 placeholders (`[ENTITY_<16-hex>]`), and an append-only `FORCE RLS` AES-256-GCM pseudonymization vault keyed via per-tenant HKDF-SHA256 subkeys with `SECURITY DEFINER` audited erasure**, to achieve **zero raw PII in chunks, prompts, logs, or future vector indexes alongside audited authorized re-identification and cryptographic vault erasure**, accepting **residual GDPR Art. 4(5) personal-data scope on pseudonymized chunks and English-only statistical person-name NER in Phase 2B**.

## Context and Problem Statement

Enterprise documents ingested into RAG pipelines routinely embed employee, customer, and counterparty PII (person names, email addresses, E.164/regional phone numbers, IBANs, US SSNs, payment cards, and Turkish 11-digit TCKN national IDs). Left unscrubbed before chunking:
1. **External model leakage**: Downstream Contextual Retrieval enrichers, embedding APIs, rerankers, and chat LLMs receive raw PII in prompts and persist irreversible high-dimensional embeddings of sensitive identifiers.
2. **Chunk-boundary splitting & metadata leaks**: Scrubbing *after* chunking fails when an entity (`"Jane Doe"` or `"+90 532 123 45 67"`) is split across sentence/overlap boundaries, or when headings containing PII propagate verbatim into `document_chunks.section_path` and `documents.title`.
3. **Cross-tenant hash oracles**: Using unsalted SHA-256 to generate deterministic placeholders (`SHA256("453-29-8174")`) allows offline rainbow-table reversal over small keyspaces ($10^9$ SSNs, $10^{11}$ TCKNs) and leaks cross-tenant subject overlap.
4. **Uncontrolled runtime deletion**: Granting runtime `app_user` unrestricted `DELETE` on vault tables allows compromised application code to destroy compliance mappings silently without an immutable audit record.

## Legal & Cryptographic Framing: Pseudonymization vs. Anonymization

- **GDPR Article 4(5) Pseudonymization *(Implemented)***: Processing personal data such that it can no longer be attributed to a specific data subject without the use of *"additional information"* (`pii_vault_entries` + `PII_VAULT_ENCRYPTION_KEY`), provided such additional information is kept separately and subject to technical and organizational measures (`FORCE RLS`, append-only grants, role-gated detokenization, mandatory `audit_logs`). Under GDPR Recital 26 and KVKK guidance, **pseudonymized chunks remain personal data** within regulatory governance.
- **GDPR Recital 26 / KVKK Article 7 Anonymization *(Boundary & Residual Risk)***: Deleting a subject's rows from `pii_vault_entries` via `public.erase_pii_vault_entries` permanently destroys the ciphertext mapping, preventing re-identification through the platform. However, because `document_chunks.text_content` retains deterministic tenant-HMAC tokens (`[EMAIL_ADDRESS_<16-hex>]`), an adversary who **simultaneously** exfiltrates both `document_chunks` *and* the root `PII_VAULT_ENCRYPTION_KEY` secret could mount a targeted dictionary confirmation attack against candidate PII values. True irreversible anonymization against a key-holding adversary requires rotating the tenant HMAC key version and re-ingesting affected documents (recorded as an explicit Drift trigger).

## Considered Options

### Option 1: Local Presidio Pre-Chunking Scrubber + Per-Tenant HKDF AES-256-GCM Vault *(Chosen)*
- **Pros**:
  - **Zero PII egress**: Runs 100% in-process on Apple Silicon ARM64 / Linux CPU (`presidio-analyzer==2.2.366` + `en-core-web-sm==3.8.0` ~12.2 MiB wheel + bundled `tldextract` snapshot; `spacy.util.is_package` fails closed rather than downloading models at runtime).
  - **Pre-chunking + two-pass consistency**: Scrubs `title`, `section_path` headings, paragraphs, and Markdown tables *before* `HierarchicalChunker` and `ContextEnricher`, then sweeps residual whole-word occurrences of confirmed document entities so names detected in prose never leak in terse titles or headers. Rasterized `page_images` are stripped so raw pixels cannot bypass text redaction.
  - **Coreference & Tier-2 dedup preservation**: Tenant-wide HMAC placeholders keep entity identity stable across sections and document versions (`chunk_fingerprint` diffing continues to skip unchanged PII-bearing chunks) while remaining completely unlinkable across tenants.
  - **Row-bound AEAD**: Every `pii_vault_entries` ciphertext is encrypted under `AESGCM(K_enc)` with a 12-byte CSPRNG nonce and AAD binding `(tenant_id, document_id, entity_type, placeholder_token, key_version)`, defeating cross-row, cross-document, and cross-tenant ciphertext transplant attacks.
- **Cons**:
  - `en_core_web_sm` statistical `PERSON` NER targets English syntax (mitigated for Turkish structured identifiers via `TrNationalIdRecognizer` TCKN parity validation, `IbanRecognizer` ISO 13616 mod-97 validation, and `SentinelPhoneRecognizer` region `TR`).

### Option 2: Managed Cloud DLP APIs (Google Cloud DLP / AWS Comprehend / Azure AI Language)
- **Pros**: High multilingual NER recall without local NLP dependencies.
- **Cons**: Rejected because transmitting raw unscrubbed multi-tenant documents over the network to an external cloud API violates Sentinel's zero-trust local redaction boundary (`AGENTS.md`) and adds per-megabyte egress latency and cost.

### Option 3: Irreversible Static Redaction (`[REDACTED]`)
- **Pros**: Eliminates vault storage and key management.
- **Cons**: Rejected because collapsing multiple distinct people/accounts into identical `[REDACTED]` strings destroys multi-hop reasoning across tables and paragraphs ("Which IBAN belongs to `[PERSON_a1...]` vs `[PERSON_b2...]`?") and prevents authorized legal/compliance officers from auditing source entities.

### Option 4: Format-Preserving Encryption (FF1 / FF3-1)
- **Pros**: Preserves original character formats (e.g., valid-looking SSNs/emails).
- **Cons**: Rejected due to published cryptanalytic attacks on FF3, leakage of exact length/structure side channels into LLM prompts, and susceptibility to LLM hallucination over synthetic-looking real numbers.

## Decision Outcome

1. **Key Hierarchy (`worker/app/pii/crypto.py`)**:
   - Validate `PII_VAULT_ENCRYPTION_KEY` at startup (exact 32 decoded bytes, non-trivial entropy, committed `.env.example` template key rejected when `ENVIRONMENT not in {"local", "test"}`).
   - Derive three domain-separated 256-bit subkeys via RFC 5869 `HKDF-SHA256` (`salt = b"sentinel-rag/pii-vault/v1"`, `info = b"sentinel-rag:pii-subkey|" || purpose || b"|" || tenant_id.bytes || key_version_be16`) for `purpose in {"enc", "hmac", "staging"}`.
2. **Append-Only Vault & Audited Operations (`pii_vault_entries`, `worker/app/pii/vault.py`)**:
   - `app_user` holds strictly `SELECT, INSERT` on `pii_vault_entries` under `ENABLE` + `FORCE ROW LEVEL SECURITY` (verified by `check_rls.py`).
   - `detokenize_for_authorized_actor` derives `tenant_id` exclusively from verified `TenantContext`, enforces `PII_DETOKENIZE_ROLES`, and commits an immutable `audit_logs` record (`action="pii.vault.detokenize"`, `decision="allow"` or `"deny"`, zero plaintext logged) **before** releasing decrypted text to the caller.
   - GDPR Art. 17 / KVKK Art. 7 erasure executes exclusively through `public.erase_pii_vault_entries(...)` (`SECURITY DEFINER`, owned by `migration_owner`, locked `SET search_path = pg_catalog, public`, `PUBLIC` `EXECUTE` revoked, audited by `check_rls.py`), which enforces active `app.tenant_id`, deletes matching vault rows, and inserts an `audit_logs` row (`action="pii.vault.erase"`) in the same database statement.

## Consequences

- **Security & Compliance**: Raw PII never touches `document_chunks`, `ContextEnricher`, `audit_logs`, Python debug logs, Hatchet's database, or Phase 3 Qdrant/RedisVL/LLM stores. Every re-identification or erasure event leaves an immutable tenant-scoped audit trail.
- **Cost**: Zero per-token or per-character third-party DLP API spend; local CPU scrubbing adds ~2–8 ms per document section on Apple Silicon ARM64.
- **Operations**: Operators must provision and back up `PII_VAULT_ENCRYPTION_KEY` in secret managers; losing `PII_VAULT_ENCRYPTION_KEY` permanently crypto-shreds all vaulted mappings while leaving scrubbed chunks queryable.
