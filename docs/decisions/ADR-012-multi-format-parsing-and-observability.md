# ADR-012: Multi-Format Safe-OOXML Parsing, PII-Safe Observability, and Public-Standards RAG Quality Eval

- **Status:** Accepted
- **Date:** 2026-12-29
- **Last verified:** 2026-12-29

## Y-Statement
In the context of turning Sentinel RAG into an operable multi-format production platform without compromising zero-trust tenant isolation, PII redaction, or `sentinel-backend`'s zero-bloat footprint, we decided to centralize safe-OOXML validation in `backend/app/documents/formats.py`, enable Docling DOCX/PPTX/XLSX/HTML plus a per-upload PDF OCR toggle, emit PII-safe structured JSON logs, Prometheus `/metrics`, and sanitized OpenTelemetry traces, and add a real public-standards RAG quality evaluation harness (`evals/rag_quality/`), accepting bounded CPU/memory overhead from OOXML inspection and optional OTel export in exchange for hardened enterprise format coverage, operator visibility, and empirical quality gates.

## Context & Forces
1. Enterprise corpora consist heavily of DOCX, PPTX, XLSX, HTML, and scanned PDFs rather than solely digital PDFs, Markdown, and plain text.
2. OOXML containers are ZIP archives that introduce ZIP-bomb, path-traversal, encrypted-member, macro (`vbaProject.bin`), and XML External Entity (XXE) risks unless validated before parser dispatch.
3. Operators require structured JSON logs, Prometheus metrics (gate saturation, cache hit rate, stage latencies, per-tenant LLM tokens), and distributed tracing without leaking raw queries, PII, JWTs, SQL bind parameters, or Redis session payloads.
4. Existing `evals/ablation/` benchmarks a small synthetic corpus; a real public-standards evaluation corpus is required to verify context recall, claim faithfulness, answer relevance, and refusal accuracy.
5. `sentinel-backend` must stay free of heavy ML wheels (`torch`, `nvidia-*`, `triton`, `scipy`, `nltk`).

## Decision
1. **Shared zero-bloat format & safe-OOXML validator (`backend/app/documents/formats.py`)**:
   - Support `.pdf`, `.md`/`.markdown`, `.txt`, `.docx`, `.pptx`, `.xlsx`, and `.html`/`.htm`.
   - Maintain strict archive rejection (ZIP/GZIP/TAR/polyglot) for non-OOXML formats.
   - Validate OOXML ZIP containers before Docling dispatch: magic header, member/size/expanded caps (`2,000` members, `50 MiB`/member, `150 MiB` expanded), no encrypted entries, no path traversal, no macro payloads (`vbaProject.bin`/`.vba`/`macros/`), required `[Content_Types].xml` + root XML member, and `<!DOCTYPE`/`<!ENTITY` XXE blocking across XML/rels entries.
2. **Docling multi-format backends & OCR toggle**:
   - Enable `InputFormat.{DOCX,PPTX,XLSX,HTML}` in `DoclingParser` with all remote/local fetch, image fetch, page render, chart render, and redirect options pinned to `False`/`0`.
   - Cache separate lazy `DocumentConverter` instances keyed by effective `do_ocr: bool` under `_converter_lock`. Thread optional `do_ocr` through `POST /api/v1/documents` -> staging envelope -> worker (honored strictly for PDFs). Add `WORKER_OCR_FORCE_FULL_PAGE`.
3. **Structured JSON logging (`backend/app/observability/logging.py`)**:
   - Stdlib-only single-line JSON formatter adding `trace_id`, `span_id`, and `tenant_id` UUID (never `user_id`, prompts, or PII), redacting accidental `Bearer`/API-key secrets, and omitting tracebacks in `staging`/`production` (emitting `exception_type` only).
4. **Prometheus `/metrics` (`backend/app/observability/metrics.py`)**:
   - Bounded-cardinality HTTP metrics via matched FastAPI route templates (unmatched paths collapse to `/unmatched`).
   - Track concurrency gate saturation/in-flight gauges (`query_embed`, `query_rerank`, `pdf_render`), semantic cache outcomes (`hit`, `miss`, `bypass`, `error`), per-stage RAG latency histograms, answer outcomes, and per-tenant LLM prompt/completion tokens.
   - Access control on `GET /metrics`: open only in `local`/`test` when `METRICS_AUTH_TOKEN` is unset; fail-closed in `staging`/`production` requiring constant-time `METRICS_AUTH_TOKEN` match OR an authenticated `admin` JWT.
5. **PII-safe OpenTelemetry tracing (`backend/app/observability/tracing.py`)**:
   - Opt-in (`OTEL_ENABLED=false` default); HTTPS enforced on `OTEL_EXPORTER_OTLP_ENDPOINT` in `staging`/`production`.
   - `AsyncPGInstrumentor(capture_parameters=False)`, `RedisInstrumentor(request_hook=...)` reducing `db.statement` strictly to uppercase command name, `FastAPIInstrumentor` excluding `/healthz`, `/readyz`, `/metrics`, and a defense-in-depth `_SanitizingSpanExporter` stripping forbidden attributes before export.
6. **Public-standards RAG quality evaluation (`evals/rag_quality/`)**:
   - 64 curated excerpts across NIST SP 800-207, RFC 7519, RFC 7636, and RFC 9110 with 24 answerable queries and 6 out-of-corpus refusal probes.
   - Enforces `faithfulness >= 0.80`, `context_recall@5 >= 0.75`, and `refusal_accuracy >= 0.80` with strict numeric entailment and optional external `LlmJudgeScorer`.

## Consequences
- **Positive:** Real enterprise Office/HTML formats and scanned PDFs ingest safely through existing Hatchet/Presidio/Qdrant pipelines; operators gain immediate visibility into backpressure, cache efficiency, latency bottlenecks, and LLM token usage with zero PII leakage; quality regressions are caught by an enforceable benchmark on real public standards.
- **Negative:** OOXML archives are parsed in-memory twice (validator + Docling), adding modest CPU overhead on upload/ingestion. Enabling `OTEL_ENABLED=true` adds minor span-creation overhead and requires an OTLP collector endpoint.

## Drift triggers
- Upgrading `docling` beyond `2.x` or changing OOXML backend option defaults (verify remote/local fetch pins remain `False`).
- Upgrading `opentelemetry-instrumentation-{redis,asyncpg,fastapi}` (verify `_SanitizingSpanExporter` and `capture_parameters=False` continue stripping all raw keys, vectors, and bind parameters).
- Adding new Prometheus metric labels (must remain strictly bounded — never attach `user_id`, `document_id`, or raw request paths).
