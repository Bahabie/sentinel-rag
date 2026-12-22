# Sentinel RAG — Lightweight Latency & Backpressure Benchmarks

Dependency-free (`httpx.AsyncClient` + `evals.ablation.metrics.percentile_ms`) async benchmark runner measuring live end-to-end retrieval latency, `@acl_scope_hash` RediSearch semantic-cache speedup, and bounded concurrency-gate backpressure behavior.

## Scenarios Measured

1. **Cold Grounded Retrieval (`POST /api/v1/query`, `use_cache=False`)**: Exercises the full uncached zero-trust pipeline (ONNX dense+BM25 query embedding -> Qdrant hybrid RRF -> OpenFGA `BatchCheck` -> PostgreSQL `FORCE RLS` child hydration -> ONNX Cross-Encoder reranking -> parent context expansion) and reports `p50`/`p95` latency and HTTP status distribution.
2. **Warm Semantic Cache (`POST /api/v1/query`, `use_cache=True`)**: Primes and queries the 4-TAG pure-hex RediSearch `@acl_scope_hash` semantic cache, reporting `p50`/`p95` latency, `cache_hit` ratio, and cold-vs-warm `p50` speedup factor.
3. **Bounded Concurrency & Backpressure Burst (`N` concurrent `use_cache=False` requests)**: Fires `N` simultaneous requests within a single tenant (`PROJECT-FALCON`) against the per-tenant and global semaphore gates (`QUERY_TENANT_MAX_CONCURRENCY` / `QUERY_MAX_CONCURRENCY`), verifying clean `200`/`429`/`503` responses with `Retry-After` headers on every `429`/`503` and zero HTTP `500` errors.

## Running Locally

Ensure the local container stack and demo corpus are seeded and the API is running with local demo bootstrap enabled:

```bash
# 1. Bring up local infrastructure and seed PROJECT-FALCON / PROJECT-ORION demo corpus
docker compose up -d --wait
uv run alembic -c backend/alembic.ini upgrade head
uv run python scripts/seed_demo.py

# 2. Start FastAPI on loopback with local demo routes enabled
ENABLE_LOCAL_DEMO_ROUTES=true uv run uvicorn backend.app.main:app --host 127.0.0.1 --port 8000

# 3. Run the benchmark suite (gracefully prints setup instructions if the server is offline)
uv run python loadtests/bench_query_and_answer.py

# Optional: include Spotlighting /api/v1/answer synthesis, increase burst size, and export Markdown or JSON
uv run python loadtests/bench_query_and_answer.py --include-answer --burst-concurrency 24 --output loadtests/latest_run.md
uv run python loadtests/bench_query_and_answer.py --output loadtests/latest_run.json
```
