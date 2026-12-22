"""Async latency, semantic-cache speedup, and backpressure burst benchmark for Sentinel RAG.

Usage:
    uv run python loadtests/bench_query_and_answer.py
    uv run python loadtests/bench_query_and_answer.py --burst-concurrency 20 --output report.md
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from evals.ablation.metrics import percentile_ms  # noqa: E402

DEFAULT_BASE_URL = "http://127.0.0.1:8000"
DEMO_BOOTSTRAP_HEADER = "X-Sentinel-Demo"

BENCHMARK_QUERIES: tuple[str, ...] = (
    (
        "What are the Stage-1 chamber pressure and Autonomous Flight Termination System "
        "abort thresholds and verification latencies?"
    ),
    (
        "What strategic acquisition ceiling was authorized for Helios Ceramic Bearings "
        "to eliminate Stage-2 oxygen turbopump cavitation?"
    ),
    ("Who completed PROJECT-FALCON range safety sign-off and what launch license was recorded?"),
    (
        "What acoustic load and peak ascent skin temperature did the composite payload "
        "fairing withstand during qualification?"
    ),
)


@dataclass(frozen=True, slots=True)
class SampleOutcome:
    """Single HTTP request measurement."""

    status_code: int
    latency_ms: float
    cache_hit: bool
    citation_count: int
    has_retry_after: bool


@dataclass(frozen=True, slots=True)
class ScenarioSummary:
    """Aggregated percentile latency, status distribution, and backpressure invariants."""

    name: str
    endpoint: str
    total_requests: int
    p50_ms: float
    p95_ms: float
    mean_ms: float
    wall_time_ms: float
    status_counts: dict[int, int]
    cache_hit_count: int
    cache_hit_ratio: float | None
    speedup_vs_cold_p50: float | None
    backpressure_count: int
    all_backpressure_had_retry_after: bool
    http_500_count: int

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "endpoint": self.endpoint,
            "total_requests": self.total_requests,
            "p50_ms": round(self.p50_ms, 2),
            "p95_ms": round(self.p95_ms, 2),
            "mean_ms": round(self.mean_ms, 2),
            "wall_time_ms": round(self.wall_time_ms, 2),
            "status_counts": {
                str(code): count for code, count in sorted(self.status_counts.items())
            },
            "cache_hit_count": self.cache_hit_count,
            "cache_hit_ratio": (
                round(self.cache_hit_ratio, 4) if self.cache_hit_ratio is not None else None
            ),
            "speedup_vs_cold_p50": (
                round(self.speedup_vs_cold_p50, 2) if self.speedup_vs_cold_p50 is not None else None
            ),
            "backpressure_count": self.backpressure_count,
            "all_backpressure_had_retry_after": self.all_backpressure_had_retry_after,
            "http_500_count": self.http_500_count,
        }


@dataclass(frozen=True, slots=True)
class BenchmarkReport:
    """Complete multi-scenario benchmark report."""

    generated_at_utc: str
    base_url: str
    persona_key: str
    tenant_name: str
    warmup_init_ms: float
    corpus_seeded: bool
    scenarios: tuple[ScenarioSummary, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "generated_at_utc": self.generated_at_utc,
            "base_url": self.base_url,
            "persona_key": self.persona_key,
            "tenant_name": self.tenant_name,
            "warmup_init_ms": round(self.warmup_init_ms, 2),
            "corpus_seeded": self.corpus_seeded,
            "scenarios": [scenario.to_dict() for scenario in self.scenarios],
        }


class DemoServerUnavailableError(RuntimeError):
    """Raised when the local FastAPI demo server is offline or demo routes are disabled."""


def _validate_base_url(raw_url: str) -> str:
    cleaned = raw_url.strip().rstrip("/")
    if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
        msg = f"--base-url must start with http:// or https://, got {raw_url!r}."
        raise ValueError(msg)
    return cleaned


async def _bootstrap_falcon_persona(
    client: httpx.AsyncClient,
) -> tuple[str, str, str]:
    """Fetch in-memory JWT for PROJECT-FALCON admin/analyst via local demo bootstrap."""
    try:
        response = await client.get(
            "/api/v1/demo/bootstrap",
            headers={
                "Accept": "application/json",
                DEMO_BOOTSTRAP_HEADER: "1",
            },
        )
    except httpx.HTTPError as exc:
        msg = f"Could not connect to {client.base_url} ({type(exc).__name__})."
        raise DemoServerUnavailableError(msg) from None

    if response.status_code == 404:
        raise DemoServerUnavailableError(
            "GET /api/v1/demo/bootstrap returned 404 (ENABLE_LOCAL_DEMO_ROUTES=true is required)."
        )
    if response.status_code != 200:
        raise DemoServerUnavailableError(
            f"GET /api/v1/demo/bootstrap returned HTTP {response.status_code}."
        )

    payload: object = response.json()
    if not isinstance(payload, dict):
        raise DemoServerUnavailableError("Malformed bootstrap payload.")
    personas = payload.get("personas")
    if not isinstance(personas, list) or not personas:
        raise DemoServerUnavailableError("Bootstrap payload contained zero demo personas.")

    selected: dict[str, object] | None = None
    for item in personas:
        if isinstance(item, dict) and item.get("persona_key") == "falcon_admin_alice":
            selected = item
            break
    if selected is None and isinstance(personas[0], dict):
        selected = personas[0]
    if selected is None:
        raise DemoServerUnavailableError("Unable to select demo persona from bootstrap response.")

    persona_key = str(selected.get("persona_key", "unknown"))
    tenant_name = str(selected.get("tenant_name", "UNKNOWN"))
    bearer_jwt = selected.get("access_token")
    if not isinstance(bearer_jwt, str) or not bearer_jwt:
        raise DemoServerUnavailableError("Selected demo persona lacked an access_token.")

    return persona_key, tenant_name, bearer_jwt


async def _send_single_probe(
    client: httpx.AsyncClient,
    *,
    endpoint: str,
    bearer_jwt: str,
    query: str,
    use_cache: bool,
) -> SampleOutcome:
    """Execute one authenticated POST /api/v1/query or /api/v1/answer measurement."""
    body: dict[str, object] = {
        "query": query,
        "top_k": 20,
        "rerank_top_n": 5,
        "use_cache": use_cache,
    }
    started = time.perf_counter()
    response = await client.post(
        endpoint,
        headers={
            "Accept": "application/json",
            "Authorization": f"Bearer {bearer_jwt}",
        },
        json=body,
    )
    elapsed_ms = (time.perf_counter() - started) * 1000.0

    retry_after = (response.headers.get("Retry-After") or "").strip()
    has_retry_after = bool(retry_after)
    cache_hit = False
    citation_count = 0

    if response.status_code == 200:
        data: object = response.json()
        if isinstance(data, dict):
            cache_hit = bool(data.get("cache_hit", False))
            citations = data.get("citations")
            if isinstance(citations, list):
                citation_count = len(citations)

    return SampleOutcome(
        status_code=response.status_code,
        latency_ms=elapsed_ms,
        cache_hit=cache_hit,
        citation_count=citation_count,
        has_retry_after=has_retry_after,
    )


def _summarize_samples(
    *,
    name: str,
    endpoint: str,
    samples: Sequence[SampleOutcome],
    wall_time_ms: float,
    track_cache_ratio: bool,
    cold_reference_p50_ms: float | None = None,
) -> ScenarioSummary:
    if not samples:
        raise ValueError("samples must be non-empty.")

    latencies = [s.latency_ms for s in samples]
    p50 = percentile_ms(latencies, 50.0)
    p95 = percentile_ms(latencies, 95.0)
    mean = sum(latencies) / float(len(latencies))

    status_counts: dict[int, int] = {}
    for sample in samples:
        status_counts[sample.status_code] = status_counts.get(sample.status_code, 0) + 1

    ok_samples = [s for s in samples if s.status_code == 200]
    cache_hits = sum(1 for s in ok_samples if s.cache_hit)
    cache_ratio: float | None = None
    if track_cache_ratio:
        cache_ratio = (float(cache_hits) / float(len(ok_samples))) if ok_samples else 0.0

    speedup: float | None = None
    if cold_reference_p50_ms is not None and p50 > 0.0:
        speedup = cold_reference_p50_ms / p50

    backpressure_samples = [s for s in samples if s.status_code in {429, 503}]
    all_bp_retry_after = all(s.has_retry_after for s in backpressure_samples)
    http_500_count = sum(1 for s in samples if s.status_code == 500)

    return ScenarioSummary(
        name=name,
        endpoint=endpoint,
        total_requests=len(samples),
        p50_ms=p50,
        p95_ms=p95,
        mean_ms=mean,
        wall_time_ms=wall_time_ms,
        status_counts=status_counts,
        cache_hit_count=cache_hits,
        cache_hit_ratio=cache_ratio,
        speedup_vs_cold_p50=speedup,
        backpressure_count=len(backpressure_samples),
        all_backpressure_had_retry_after=all_bp_retry_after,
        http_500_count=http_500_count,
    )


async def run_benchmarks(
    *,
    base_url: str,
    cold_iterations: int,
    warm_iterations: int,
    burst_concurrency: int,
    include_answer: bool,
    timeout_seconds: float,
) -> BenchmarkReport:
    """Execute cold query, warm semantic cache, and concurrency burst benchmarks."""
    limits = httpx.Limits(
        max_connections=max(32, burst_concurrency + 8),
        max_keepalive_connections=max(16, burst_concurrency),
    )
    async with httpx.AsyncClient(
        base_url=base_url,
        timeout=httpx.Timeout(timeout_seconds),
        limits=limits,
        follow_redirects=False,
        trust_env=False,
    ) as client:
        persona_key, tenant_name, bearer_jwt = await _bootstrap_falcon_persona(client)

        # One-time lazy runtime initialization warm-up (ONNX session + Qdrant/OpenFGA/Redis pools)
        warmup_sample = await _send_single_probe(
            client,
            endpoint="/api/v1/query",
            bearer_jwt=bearer_jwt,
            query=BENCHMARK_QUERIES[0],
            use_cache=False,
        )
        corpus_seeded = warmup_sample.status_code == 200 and warmup_sample.citation_count > 0

        scenarios: list[ScenarioSummary] = []

        # Scenario A: Cold POST /api/v1/query (use_cache=False)
        cold_samples: list[SampleOutcome] = []
        cold_started = time.perf_counter()
        for idx in range(cold_iterations):
            query = BENCHMARK_QUERIES[idx % len(BENCHMARK_QUERIES)]
            sample = await _send_single_probe(
                client,
                endpoint="/api/v1/query",
                bearer_jwt=bearer_jwt,
                query=query,
                use_cache=False,
            )
            cold_samples.append(sample)
        cold_wall_ms = (time.perf_counter() - cold_started) * 1000.0
        cold_summary = _summarize_samples(
            name="1. Cold Grounded Retrieval (use_cache=False)",
            endpoint="POST /api/v1/query",
            samples=cold_samples,
            wall_time_ms=cold_wall_ms,
            track_cache_ratio=False,
        )
        scenarios.append(cold_summary)

        # Scenario B: Warm Semantic Cache POST /api/v1/query (use_cache=True)
        # Prime each benchmark query once so RediSearch @acl_scope_hash entries exist.
        for prime_query in BENCHMARK_QUERIES:
            await _send_single_probe(
                client,
                endpoint="/api/v1/query",
                bearer_jwt=bearer_jwt,
                query=prime_query,
                use_cache=True,
            )

        warm_samples: list[SampleOutcome] = []
        warm_started = time.perf_counter()
        for idx in range(warm_iterations):
            query = BENCHMARK_QUERIES[idx % len(BENCHMARK_QUERIES)]
            sample = await _send_single_probe(
                client,
                endpoint="/api/v1/query",
                bearer_jwt=bearer_jwt,
                query=query,
                use_cache=True,
            )
            warm_samples.append(sample)
        warm_wall_ms = (time.perf_counter() - warm_started) * 1000.0
        warm_summary = _summarize_samples(
            name="2. Warm Semantic Cache (use_cache=True)",
            endpoint="POST /api/v1/query",
            samples=warm_samples,
            wall_time_ms=warm_wall_ms,
            track_cache_ratio=True,
            cold_reference_p50_ms=cold_summary.p50_ms,
        )
        scenarios.append(warm_summary)

        # Optional Spotlighting synthesis pass (POST /api/v1/answer)
        if include_answer:
            answer_samples: list[SampleOutcome] = []
            answer_started = time.perf_counter()
            for idx in range(cold_iterations):
                query = BENCHMARK_QUERIES[idx % len(BENCHMARK_QUERIES)]
                sample = await _send_single_probe(
                    client,
                    endpoint="/api/v1/answer",
                    bearer_jwt=bearer_jwt,
                    query=query,
                    use_cache=False,
                )
                answer_samples.append(sample)
            answer_wall_ms = (time.perf_counter() - answer_started) * 1000.0
            scenarios.append(
                _summarize_samples(
                    name="2b. Spotlighting Answer Synthesis (use_cache=False)",
                    endpoint="POST /api/v1/answer",
                    samples=answer_samples,
                    wall_time_ms=answer_wall_ms,
                    track_cache_ratio=False,
                )
            )

        # Scenario C: Bounded Concurrency & Backpressure Burst (N concurrent uncached requests)
        burst_started = time.perf_counter()
        burst_tasks = [
            _send_single_probe(
                client,
                endpoint="/api/v1/query",
                bearer_jwt=bearer_jwt,
                query=BENCHMARK_QUERIES[idx % len(BENCHMARK_QUERIES)],
                use_cache=False,
            )
            for idx in range(burst_concurrency)
        ]
        burst_samples = list(await asyncio.gather(*burst_tasks))
        burst_wall_ms = (time.perf_counter() - burst_started) * 1000.0
        burst_summary = _summarize_samples(
            name=f"3. Concurrency & Backpressure Burst (N={burst_concurrency})",
            endpoint="POST /api/v1/query",
            samples=burst_samples,
            wall_time_ms=burst_wall_ms,
            track_cache_ratio=False,
        )
        scenarios.append(burst_summary)

    return BenchmarkReport(
        generated_at_utc=datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        base_url=base_url,
        persona_key=persona_key,
        tenant_name=tenant_name,
        warmup_init_ms=warmup_sample.latency_ms,
        corpus_seeded=corpus_seeded,
        scenarios=tuple(scenarios),
    )


def _format_statuses(status_counts: dict[int, int]) -> str:
    return ", ".join(f"{code}:{count}" for code, count in sorted(status_counts.items()))


def _format_notes(scenario: ScenarioSummary) -> str:
    parts: list[str] = []
    if scenario.cache_hit_ratio is not None:
        parts.append(f"cache_hit={scenario.cache_hit_ratio * 100.0:.1f}%")
    if scenario.speedup_vs_cold_p50 is not None:
        parts.append(f"speedup={scenario.speedup_vs_cold_p50:.2f}x")
    if scenario.backpressure_count > 0:
        retry_tag = "ok" if scenario.all_backpressure_had_retry_after else "MISSING"
        parts.append(f"backpressure={scenario.backpressure_count} (Retry-After:{retry_tag})")
    parts.append(f"500s={scenario.http_500_count}")
    return "; ".join(parts)


def format_console_table(report: BenchmarkReport) -> str:
    """Format an aligned fixed-width ASCII summary table for terminal output."""
    lines: list[str] = [
        f"Sentinel RAG Live Latency & Backpressure Benchmark ({report.generated_at_utc})",
        (
            f"Target: {report.base_url} | Tenant: {report.tenant_name} "
            f"({report.persona_key}) | Warmup: {report.warmup_init_ms:.1f} ms"
        ),
    ]
    if not report.corpus_seeded:
        lines.append(
            "WARNING: Warm-up returned 0 citations. Run `uv run python scripts/seed_demo.py` "
            "so warm semantic cache hits can populate (refusals are never cached)."
        )

    header = (
        f"{'Scenario':<46} | {'Reqs':>4} | {'p50 ms':>8} | {'p95 ms':>8} | {'Statuses':<14} | Notes"
    )
    sep = "-" * max(100, len(header) + 18)
    lines.extend(["", sep, header, sep])
    for scenario in report.scenarios:
        lines.append(
            f"{scenario.name:<46} | "
            f"{scenario.total_requests:>4} | "
            f"{scenario.p50_ms:>8.2f} | "
            f"{scenario.p95_ms:>8.2f} | "
            f"{_format_statuses(scenario.status_counts):<14} | "
            f"{_format_notes(scenario)}"
        )
    lines.append(sep)
    return "\n".join(lines)


def format_markdown_report(report: BenchmarkReport) -> str:
    """Format a Markdown benchmark summary suitable for `--output <file>.md`."""
    rows: list[str] = [
        "# Sentinel RAG — Live Latency & Backpressure Summary",
        "",
        f"- **Generated (UTC)**: `{report.generated_at_utc}`",
        f"- **Target Base URL**: `{report.base_url}`",
        f"- **Tenant / Persona**: `{report.tenant_name}` (`{report.persona_key}`)",
        f"- **One-Time Runtime Warm-Up**: `{report.warmup_init_ms:.2f} ms`",
        f"- **Seeded Corpus Detected**: `{report.corpus_seeded}`",
        "",
        (
            "| Scenario | Endpoint | Requests | p50 (ms) | p95 (ms) "
            "| Mean (ms) | Status Codes | Notes |"
        ),
        "| :--- | :--- | ---: | ---: | ---: | ---: | :--- | :--- |",
    ]
    for sc in report.scenarios:
        rows.append(
            f"| {sc.name} | `{sc.endpoint}` | {sc.total_requests} | "
            f"{sc.p50_ms:.2f} | {sc.p95_ms:.2f} | {sc.mean_ms:.2f} | "
            f"`{_format_statuses(sc.status_counts)}` | {_format_notes(sc)} |"
        )
    rows.append("")
    return "\n".join(rows)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run lightweight async p50/p95 latency, RediSearch semantic cache speedup, "
            "and bounded backpressure burst benchmarks against a local Sentinel RAG server."
        )
    )
    parser.add_argument(
        "--base-url",
        default=DEFAULT_BASE_URL,
        help=f"Target FastAPI base URL (default: {DEFAULT_BASE_URL}).",
    )
    parser.add_argument(
        "--cold-iterations",
        type=int,
        default=12,
        help="Sequential cold use_cache=False query count (default: 12).",
    )
    parser.add_argument(
        "--warm-iterations",
        type=int,
        default=16,
        help="Sequential warm use_cache=True query count (default: 16).",
    )
    parser.add_argument(
        "--burst-concurrency",
        type=int,
        default=16,
        help="Concurrent uncached requests in the backpressure burst (default: 16).",
    )
    parser.add_argument(
        "--include-answer",
        action="store_true",
        help="Also benchmark uncached Spotlighting POST /api/v1/answer synthesis.",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=30.0,
        help="Per-request HTTP timeout in seconds (default: 30.0).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output path (.json writes JSON; .md or other writes Markdown).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.cold_iterations < 1 or args.warm_iterations < 1 or args.burst_concurrency < 1:
        print("Error: iteration and concurrency counts must be >= 1.", file=sys.stderr)
        return 2

    base_url = _validate_base_url(args.base_url)

    try:
        report = asyncio.run(
            run_benchmarks(
                base_url=base_url,
                cold_iterations=args.cold_iterations,
                warm_iterations=args.warm_iterations,
                burst_concurrency=args.burst_concurrency,
                include_answer=args.include_answer,
                timeout_seconds=args.timeout_seconds,
            )
        )
    except DemoServerUnavailableError as exc:
        print(
            "\n".join(
                [
                    f"[bench] Local Sentinel RAG demo server is unavailable: {exc}",
                    "[bench] Start the seeded local demo stack first, then re-run:",
                    "  1. docker compose up -d --wait",
                    "  2. uv run python scripts/seed_demo.py",
                    (
                        "  3. ENABLE_LOCAL_DEMO_ROUTES=true uv run uvicorn "
                        "backend.app.main:app --host 127.0.0.1 --port 8000"
                    ),
                    "  4. uv run python loadtests/bench_query_and_answer.py",
                ]
            )
        )
        return 0

    print(format_console_table(report))

    if args.output is not None:
        out_path: Path = args.output
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if out_path.suffix.lower() == ".json":
            out_path.write_text(
                json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        else:
            out_path.write_text(format_markdown_report(report), encoding="utf-8")
        print(f"\n[bench] Wrote summary report to {out_path}")

    any_500 = any(sc.http_500_count > 0 for sc in report.scenarios)
    missing_retry_after = any(
        sc.backpressure_count > 0 and not sc.all_backpressure_had_retry_after
        for sc in report.scenarios
    )
    if any_500 or missing_retry_after:
        print(
            "[bench] FAIL: Detected unexpected HTTP 500 or missing Retry-After on 429/503.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
