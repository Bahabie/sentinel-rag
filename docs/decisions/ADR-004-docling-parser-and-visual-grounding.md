# ADR-004: IBM Docling Layout Parser, Top-Left Normalized Visual Grounding, and Two-Tier Intra-Tenant Deduplication

- **Status**: Accepted
- **Date**: 2026-12-13
- **Last verified**: 2026-12-13
- **Decision-makers**: Sentinel RAG Distributed Systems & AI Pipeline Engineering
- **Drift triggers**:
  - IBM Docling or any default layout/TableFormer model weight (`docling-ibm-models`) changes from permissive licensing (MIT / Apache-2.0 / CDLA-Permissive-2.0) to a copyleft or revenue-capped license.
  - Complex CJK, multi-column financial filings, or handwritten STEM formulas fall below `context_recall >= 0.75` on the Phase 3 golden evaluation dataset with CPU/ONNX pipelines.
  - Average PDF parsing latency on CPU exceeds 2.5 seconds per page at p95 under concurrent Hatchet worker execution, requiring dedicated GPU/ANE inference pools.

## Y-Statement Summary

In the context of an enterprise zero-trust multi-tenant RAG ingestion pipeline requiring layout-aware PDF/table extraction, visual citation highlighting, and deterministic retry idempotency, facing split code-versus-model-weights licensing traps and PgBouncer transaction-timeout constraints, we decided for **IBM Docling (`docling >= 2.15`) executed outside database transactions with `[0.0, 1.0]` top-left normalized bounding boxes (`prov.bbox.to_top_left_origin`), section-bounded Parent-Child chunking, and strict intra-tenant two-tier SHA-256 deduplication**, to achieve **unrestricted commercial compliance, resolution-independent PDF citation overlays, and minimal re-embedding cost without cross-tenant existence leakage**, accepting **local layout/table model weight footprint (~150–250 MB) and higher per-tenant storage when multiple tenants upload identical public documents**.

## Context and Problem Statement

Enterprise RAG ingestion pipelines routinely fail across four axes:
1. **Naive text extraction**: Flat character/token splitters shred multi-column PDFs and strip Markdown/PDF table headers from data rows, causing severe hallucination on tabular queries.
2. **Model-weights licensing traps**: Several popular open-source PDF parsers publish permissive repository wrapper code (Apache-2.0) while silently downloading model weights governed by non-compete or revenue-capped licenses that invalidate commercial SaaS deployment.
3. **Coordinate-system drift**: PDF backends mix bottom-left PostScript point coordinates with top-left raster pixel coordinates; persisting raw unnormalized points breaks frontend highlight overlays across DPI zoom levels and multi-page chunks.
4. **Cross-tenant deduplication side channels**: Deduplicating document or chunk SHA-256 hashes globally across tenants creates a cryptographic existence oracle and entangles lifecycle deletion across security boundaries.

## Decision Drivers

- **Permissive end-to-end licensing**: Both Python code and downloaded layout/table neural weights must permit commercial multi-tenant SaaS use without MAU or revenue caps.
- **Apple Silicon & Linux CPU portability**: Developers on macOS ARM64 and Linux CPU workers must run deterministic tests without mandatory NVIDIA CUDA dependencies or external OCR API calls.
- **Resolution-independent visual grounding**: Every persisted chunk bounding box must render directly on HTML5 Canvas / PDF.js viewports at arbitrary zoom scales without server-side page dimension lookups.
- **PgBouncer `15s` timeout safety**: CPU-bound PDF parsing must never hold an open PgBouncer transaction (`idle_in_transaction_session_timeout = 15s` on `app_user`).
- **Zero-trust tenant isolation**: Every chunk ID, version row, and SHA-256 diff check must remain strictly partitioned by `tenant_id` under PostgreSQL 17 `FORCE ROW LEVEL SECURITY`.

## Considered Options

### Code vs. Model-Weights License Comparison Matrix

| Dimension | **IBM Docling** *(Chosen)* | **Marker (Datalab)** | **MinerU (OpenDataLab)** |
| :--- | :--- | :--- | :--- |
| **Governance** | LF AI & Data Foundation | Datalab (Commercial) | OpenDataLab / Shanghai AI Lab |
| **Repository Code License** | **MIT** | **Apache-2.0** *(migrated from GPL-3.0)* | **MinerU Open Source License** *(Apache-2.0 derivative with commercial caps)* |
| **Default Model-Weights License** | **Apache-2.0 / MIT / CDLA-Permissive-2.0** (RT-DETR/Heron layout, TableFormer) | **Modified OpenRAIL-M** (Surya layout/OCR weights) | Mixed Apache-2.0 + custom threshold terms *(historical AGPL lineage)* |
| **Commercial / SaaS Restrictions** | **None** | **Restricted** above \$5M annual revenue, \$5M total funding, or competitive document-API offerings | **Automatic termination** above 100M MAU or \$20M monthly revenue; mandatory attribution for hosted APIs |
| **Bounding-Box Provenance** | Native `item.prov` with `BoundingBox.to_top_left_origin(page_height)` | Block-level polygons via Surya | Span/block coordinates via custom JSON schema |
| **macOS ARM64 / CPU Execution** | First-class CPU/MPS & ONNX Runtime (`do_ocr=False` fast path) | PyTorch CPU/MPS supported | Heavy dependency graph; tuned primarily for CUDA |

### Option 1: IBM Docling + Top-Left `[0.0, 1.0]` BBoxes + Intra-Tenant Parent-Child Diffing *(Chosen)*
- **Pros**:
  - Clean MIT code + permissive LF AI & Data model weights eliminate enterprise legal and M&A diligence blockers.
  - `doc.iterate_items()` preserves reading order, `SectionHeaderItem` hierarchy (`section_path`), `TableItem.export_to_markdown()`, and per-element `prov.bbox` provenance.
  - Gating `do_ocr=False` and `generate_page_images=False` by default keeps unit/integration tests fast on CPU while allowing opt-in rasterization for scanned corpora.
- **Cons**:
  - First PDF parse requires layout/TableFormer model artifacts (~150–250 MB) cached locally (pre-baked into worker container images in production).
  - Plain text (`.txt`) is not a native Docling `InputFormat` enum member and is handled via a dedicated strict UTF-8 paragraph path behind `DoclingParser` while restricting `DocumentConverter` to `allowed_formats=[InputFormat.PDF, InputFormat.MD]`.

### Option 2: Marker (Datalab / Surya)
- **Pros**: High batch throughput and strong OCR accuracy on degraded scans.
- **Cons**: Rejected due to **Modified OpenRAIL-M** restrictions on Surya model weights (\$5M revenue/funding ceiling and non-compete clause incompatible with a commercial B2B RAG platform).

### Option 3: MinerU (OpenDataLab)
- **Pros**: Strong CJK and LaTeX formula extraction.
- **Cons**: Rejected due to custom commercial threshold termination clauses (>100M MAU / >\$20M monthly revenue), hosted-service attribution requirements, and heavier dependency footprint.

## Decision Outcome

1. **Visual Grounding Contract (`document_chunks.bboxes`)**:
   - Convert every PDF provenance box via `prov.bbox.to_top_left_origin(page_height=page.size.height)` and normalize by `(page.size.width, page.size.height)` into `[0.0, 1.0]` (`0.0 <= l <= r <= 1.0`, `0.0 <= t <= b <= 1.0`, rounded to 6 decimals).
   - Store JSONB arrays of `{"page_no": <int>, "bbox": [l, t, r, b]}` alongside indexed starting `page_no` so multi-page parent/child chunks highlight accurately without cross-page drift.
2. **Hierarchical Parent-Child Chunking & Pluggable Contextual Hook**:
   - Group elements strictly by `section_path` (`TEXT[]`), producing ~512–1024 token `parent` chunks and ~128–256 token `child` chunks (`32`-token bounded overlap within the same parent; split Markdown tables repeat their header + separator lines).
   - Enforce `(chunk_level = 'parent' AND parent_chunk_id IS NULL) OR (chunk_level = 'child' AND parent_chunk_id IS NOT NULL)` and composite `(tenant_id, parent_chunk_id) -> (tenant_id, id)` FKs in PostgreSQL DDL.
   - Expose `ContextEnricher` (`NoOpContextEnricher` default) so Phase 3 Contextual Retrieval prefixes fold deterministically into `chunk_fingerprint`.
3. **Deterministic IDs, Two-Tier Intra-Tenant Deduplication & PgBouncer Safety**:
   - Derive chunk primary keys via UUIDv5 over canonical JSON `(tenant_id, document_id, version, section_path, chunk_level, chunk_index)`.
   - Run Tier-1 (raw byte & canonical NFC document SHA-256) and Tier-2 (`compute_chunk_diff` per `(chunk_level, chunk_fingerprint)`) strictly within `tenant_id`; cross-tenant inputs raise `CrossTenantDeduplicationError`.
   - Execute Docling parsing, chunking, and enrichment **outside** `tenant_scoped_session` so PgBouncer transactions hold locks only for millisecond metadata reads and chunk inserts.

## Consequences

- **Security**: Zero cross-tenant hash existence oracles or chunk ID collisions; `check_rls.py` verifies `ENABLE` + `FORCE ROW LEVEL SECURITY` and composite tenant-leading keys/indexes across `document_versions` and `document_chunks`.
- **Cost**: Single-paragraph edits in large documents re-embed only the affected section's parent and overlapping child chunk(s), cutting incremental embedding token spend by 80–95% on iterative document revisions.
- **Operations**: Production worker Dockerfiles must pre-populate Docling layout/table artifacts during image build so runtime containers operate with egress locked down.
