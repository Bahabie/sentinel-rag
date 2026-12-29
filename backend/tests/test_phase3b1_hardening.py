"""Phase 3B.1 post-audit hardening regressions (Redis TLS, gates, ULIDs, finite floats, drift)."""

from __future__ import annotations

import asyncio
import logging
import threading
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import httpx
import jwt
import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from redis.asyncio import Redis

import backend.app.cache.semantic_cache as semantic_cache_module
from backend.app.api.query_routes import QueryServiceRuntime, _close_all
from backend.app.authz.bootstrap import OpenFgaStoreBinding
from backend.app.authz.openfga import OpenFgaClient, OpenFgaError
from backend.app.authz.service import OpenFgaAuthorizer
from backend.app.cache.acl_scope import AclScopeSnapshot
from backend.app.cache.semantic_cache import (
    SemanticCacheSchemaError,
    SemanticCacheService,
    _pack_float32_vector,
)
from backend.app.core.config import (
    RedisSettings,
    Settings,
    _validate_and_enforce_redis_url,
    get_settings,
)
from backend.app.db.session import InactiveTenantError
from backend.app.main import create_app
from backend.app.retrieval import (
    DeterministicHashHybridEmbedder,
    DeterministicLexicalReranker,
    GroundedQueryService,
)
from backend.app.retrieval.query_service import QuerySaturatedError
from backend.app.retrieval.reranker import _rank_and_filter_scored_chunks
from backend.app.retrieval.service import RetrievedChildChunk
from backend.app.security.context import TenantContext


def _mint_jwt(
    settings: Settings,
    *,
    tenant_id: UUID,
    user_id: str,
    roles: tuple[str, ...] = ("analyst",),
) -> str:
    now = datetime.now(tz=UTC)
    payload: dict[str, Any] = {
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=15)).timestamp()),
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "tenant_id": str(tenant_id),
        "user_id": user_id,
        "roles": list(roles),
    }
    return jwt.encode(payload, settings.require_jwt_secret_key(), algorithm=settings.jwt_algorithm)


STRONG_PW = "Zx9-strong-redis-password-0123456789-ABCDEF"
STORE_ULID = "01JFA000000000000000000001"
MODEL_ULID = "01JFA000000000000000000002"
SECRET_ULID = "01JFASECRETSTOREIDSHOULDNOTLEAK"[:26]


# --------------------------------------------------------------------------------------
# 1. Redis TLS query-param validation and explicit redis-py verification wiring
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize("environment", ["staging", "production"])
@pytest.mark.parametrize(
    "query",
    [
        "ssl_cert_reqs=none",
        "ssl_cert_reqs=optional",
        "ssl_cert_reqs=",
        "ssl_check_hostname=false",
        "ssl_check_hostname=0",
        "ssl_check_hostname=no",
        "ssl_cert_reqs=required&ssl_check_hostname=False",
    ],
)
def test_deployed_rediss_rejects_weakened_tls_query_params(environment: str, query: str) -> None:
    with pytest.raises(ValueError, match="ssl_"):
        _validate_and_enforce_redis_url(
            raw_url=f"rediss://:{STRONG_PW}@redis.internal:6380/0?{query}",
            environment=environment,
        )


def test_deployed_rediss_accepts_strict_tls_query_params() -> None:
    _validate_and_enforce_redis_url(
        raw_url=f"rediss://:{STRONG_PW}@redis.internal:6380/0"
        "?ssl_cert_reqs=required&ssl_check_hostname=true",
        environment="production",
    )


def test_semantic_cache_from_settings_pins_tls_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def fake_from_url(url: str, **kwargs: Any) -> Redis:
        captured["url"] = url
        captured["kwargs"] = kwargs
        return Redis()

    monkeypatch.setattr(semantic_cache_module.Redis, "from_url", staticmethod(fake_from_url))

    tls = RedisSettings(
        environment="local",
        redis_url=SecretStr(f"rediss://:{STRONG_PW}@localhost:6380/0"),
    )
    SemanticCacheService.from_settings(tls)
    assert captured["kwargs"]["ssl_cert_reqs"] == "required"
    assert captured["kwargs"]["ssl_check_hostname"] is True

    captured.clear()
    plain = RedisSettings(
        environment="local",
        redis_url=SecretStr(f"redis://:{STRONG_PW}@localhost:6379/0"),
    )
    SemanticCacheService.from_settings(plain)
    assert "ssl_cert_reqs" not in captured["kwargs"]
    assert "ssl_check_hostname" not in captured["kwargs"]


# --------------------------------------------------------------------------------------
# 2. Bounded ONNX executors + concurrency gates, 3. sanitized init boundary
# --------------------------------------------------------------------------------------
class _BlockingEmbedder:
    model_id = "blocking-embedder"
    dense_dim = 384

    def __init__(self) -> None:
        self.entered = threading.Event()
        self.release = threading.Event()
        self._inner = DeterministicHashHybridEmbedder(dense_dim=384)

    def embed_query(self, text: str) -> Any:
        self.entered.set()
        assert self.release.wait(timeout=5.0)
        return self._inner.embed_query(text)


class _EmptyRetrieval:
    async def retrieve_authorized_children(self, **_: Any) -> Any:
        return SimpleNamespace(
            chunks=(),
            denied_document_ids=(),
            stale_hydrated_dropped_count=0,
        )


def _gated_service(
    embedder: Any,
    *,
    max_concurrency: int,
    tenant_max_concurrency: int,
) -> GroundedQueryService:
    return GroundedQueryService(
        vector_store=SimpleNamespace(embedder=embedder),
        authorizer=object(),
        reranker=DeterministicLexicalReranker(),
        retrieval_service=_EmptyRetrieval(),
        max_concurrency=max_concurrency,
        tenant_max_concurrency=tenant_max_concurrency,
        acquire_timeout_seconds=0.1,
    )


def _actor(tenant_id: UUID | None = None) -> TenantContext:
    return TenantContext(tenant_id=tenant_id or uuid4(), user_id="gate_user", roles=("analyst",))


@pytest.mark.parametrize(
    ("max_concurrency", "tenant_max", "same_tenant", "expect_tenant_scoped"),
    [(4, 1, True, True), (1, 4, False, False)],
)
async def test_concurrency_gates_raise_typed_saturation_error(
    max_concurrency: int,
    tenant_max: int,
    same_tenant: bool,
    expect_tenant_scoped: bool,
) -> None:
    embedder = _BlockingEmbedder()
    service = _gated_service(
        embedder, max_concurrency=max_concurrency, tenant_max_concurrency=tenant_max
    )
    first_actor = _actor()
    second_actor = first_actor if same_tenant else _actor()
    first = asyncio.create_task(service.execute_query(actor=first_actor, query="alpha beta"))
    try:
        await asyncio.to_thread(embedder.entered.wait, 5.0)
        with pytest.raises(QuerySaturatedError) as excinfo:
            await service.execute_query(actor=second_actor, query="gamma delta")
        assert excinfo.value.tenant_scoped is expect_tenant_scoped
    finally:
        embedder.release.set()
        outcome = await first
        await service.aclose()
    assert outcome.confidence_refused is True


async def test_saturation_maps_to_sanitized_429_and_503() -> None:
    settings = get_settings()
    tenant_id = uuid4()
    token = _mint_jwt(settings, tenant_id=tenant_id, user_id="gate_user")

    class _Saturated:
        def __init__(self, tenant_scoped: bool) -> None:
            self.tenant_scoped = tenant_scoped

        async def execute_query(self, **_: Any) -> Any:
            raise QuerySaturatedError(tenant_scoped=self.tenant_scoped)

    for tenant_scoped, expected in ((True, 429), (False, 503)):
        app = create_app(settings, query_service=_Saturated(tenant_scoped))
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as client:
            resp = await client.post(
                "/api/v1/query",
                headers={"Authorization": f"Bearer {token}"},
                json={"query": "anything", "top_k": 5, "rerank_top_n": 2},
            )
        assert resp.status_code == expected
        assert resp.headers["retry-after"] == "1"
        assert "QuerySaturatedError" not in resp.text


async def test_get_query_service_init_failure_is_sanitized_503(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings = get_settings()
    token = _mint_jwt(settings, tenant_id=uuid4(), user_id="init_user")

    async def boom(_self: QueryServiceRuntime) -> Any:
        raise OpenFgaError(f"store {SECRET_ULID} at https://user:pw@fga.internal failed")

    monkeypatch.setattr(QueryServiceRuntime, "get_or_init_service", boom)
    app = create_app(settings)
    caplog.set_level(logging.DEBUG)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as client:
        resp = await client.post(
            "/api/v1/query",
            headers={"Authorization": f"Bearer {token}"},
            json={"query": "anything", "top_k": 5, "rerank_top_n": 2},
        )
    assert resp.status_code == 503
    assert SECRET_ULID not in resp.text
    assert "fga.internal" not in resp.text
    assert SECRET_ULID not in caplog.text
    assert "fga.internal" not in caplog.text
    assert "OpenFgaError" in caplog.text


async def test_get_query_service_lets_inactive_tenant_propagate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = get_settings()
    token = _mint_jwt(settings, tenant_id=uuid4(), user_id="init_user")

    async def inactive(_self: QueryServiceRuntime) -> Any:
        raise InactiveTenantError("tenant inactive")

    monkeypatch.setattr(QueryServiceRuntime, "get_or_init_service", inactive)
    app = create_app(settings)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as client:
        resp = await client.post(
            "/api/v1/query",
            headers={"Authorization": f"Bearer {token}"},
            json={"query": "anything", "top_k": 5, "rerank_top_n": 2},
        )
    assert resp.status_code == 403


async def test_close_all_isolates_failures() -> None:
    closed: list[str] = []

    class _Res:
        def __init__(self, name: str, fail: bool) -> None:
            self.name, self.fail = name, fail

        async def aclose(self) -> None:
            closed.append(self.name)
            if self.fail:
                raise RuntimeError("close failed")

    await _close_all(_Res("a", True), None, _Res("b", False), _Res("c", True))
    assert closed == ["a", "b", "c"]


def test_settings_derive_runtime_configs_without_global_getters() -> None:
    base = get_settings()
    explicit = Settings.model_validate(
        {
            **base.model_dump(),
            "qdrant_api_key": base.qdrant_api_key,
            "openfga_api_token": base.openfga_api_token,
            "redis_url": base.redis_url,
            "qdrant_collection_name": "explicit_collection_name_x",
            "openfga_store_name": "explicit-store-x",
            "redis_cache_index_name": "explicit_redis_index_x",
            "onnx_intra_op_threads": 3,
        }
    )
    assert explicit.to_qdrant_settings().qdrant_collection_name == "explicit_collection_name_x"
    assert explicit.to_qdrant_settings().onnx_intra_op_threads == 3
    assert explicit.to_openfga_settings().openfga_store_name == "explicit-store-x"
    if explicit.redis_url is not None:
        assert explicit.to_redis_settings().redis_cache_index_name == "explicit_redis_index_x"


# --------------------------------------------------------------------------------------
# 4. OpenFgaClient ULID path validation and delete_store environment guard
# --------------------------------------------------------------------------------------
def _recording_client(seen: list[str], *, environment: str | None = None) -> OpenFgaClient:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        return httpx.Response(200, json={"id": STORE_ULID, "allowed": True, "result": {}})

    kwargs: dict[str, Any] = {"environment": environment} if environment else {}
    return OpenFgaClient(
        api_url="http://fga.test",
        api_token="t" * 40,
        transport=httpx.MockTransport(handler),
        **kwargs,
    )


@pytest.mark.parametrize(
    "bad_store_id",
    ["../admin", "01jfa000000000000000000001", "short", f"{STORE_ULID}/../x", ""],
)
async def test_openfga_client_rejects_non_ulid_store_ids_before_any_request(
    bad_store_id: str,
) -> None:
    seen: list[str] = []
    async with _recording_client(seen) as client:
        with pytest.raises(OpenFgaError):
            await client.get_store(bad_store_id)
        with pytest.raises(OpenFgaError):
            await client.list_objects(
                store_id=bad_store_id,
                authorization_model_id=MODEL_ULID,
                user="user:x",
                relation="viewer",
            )
        with pytest.raises(OpenFgaError):
            await client.get_authorization_model(STORE_ULID, f"{MODEL_ULID}/../x")
        with pytest.raises(OpenFgaError):
            await client.check(
                store_id=STORE_ULID,
                authorization_model_id="not-a-ulid",
                tuple_key=SimpleNamespace(to_dict=lambda: {}),
            )
    assert seen == []


async def test_openfga_client_accepts_valid_ulid_path() -> None:
    seen: list[str] = []
    async with _recording_client(seen) as client:
        await client.get_store(STORE_ULID)
    assert seen == [f"/stores/{STORE_ULID}"]


@pytest.mark.parametrize("environment", ["staging", "production", None])
async def test_delete_store_forbidden_outside_local_and_test(environment: str | None) -> None:
    seen: list[str] = []
    async with _recording_client(seen, environment=environment) as client:
        with pytest.raises(OpenFgaError, match="forbidden"):
            await client.delete_store(STORE_ULID)
    assert seen == []


@pytest.mark.parametrize("environment", ["local", "test"])
async def test_delete_store_allowed_in_local_and_test(environment: str) -> None:
    seen: list[str] = []
    async with _recording_client(seen, environment=environment) as client:
        await client.delete_store(STORE_ULID)
    assert seen == [f"/stores/{STORE_ULID}"]


async def test_list_accessible_documents_logs_sanitized_warning_on_cross_tenant_object(
    caplog: pytest.LogCaptureFixture,
) -> None:
    tenant_id = uuid4()
    other_tenant = uuid4()
    leaked_doc = uuid4()

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"objects": [f"document:{other_tenant}/{leaked_doc}"]})

    async with OpenFgaClient(
        api_url="http://fga.test",
        api_token="t" * 40,
        transport=httpx.MockTransport(handler),
    ) as client:
        authorizer = OpenFgaAuthorizer(
            client=client,
            binding=OpenFgaStoreBinding(store_id=STORE_ULID, authorization_model_id=MODEL_ULID),
        )
        caplog.set_level(logging.WARNING)
        outcome = await authorizer.list_accessible_documents(tenant_id=tenant_id, user_id="alice")
    assert outcome.ok is False
    assert outcome.document_ids == ()
    assert "malformed or cross-tenant object identifier" in caplog.text
    for raw in (str(other_tenant), str(leaked_doc), str(tenant_id), "alice"):
        assert raw not in caplog.text


# --------------------------------------------------------------------------------------
# 5. Finite floats, zero-norm vectors, RediSearch schema drift, mid-flight drift
# --------------------------------------------------------------------------------------
def _chunk(index: int = 0, *, text: str = "gyroscope drift calibration") -> RetrievedChildChunk:
    return RetrievedChildChunk(
        tenant_id=uuid4(),
        document_id=uuid4(),
        version_id=uuid4(),
        version_num=1,
        chunk_id=uuid4(),
        parent_chunk_id=uuid4(),
        chunk_index=index,
        rrf_score=0.5,
        text_content=text,
        contextual_prefix=None,
        section_path=(),
        page_no=1,
        bboxes=(),
        content_sha256="a" * 64,
        chunk_fingerprint="b" * 64,
    )


def test_rank_and_filter_skips_non_finite_raw_logit_even_with_zero_min_score() -> None:
    chunks = [_chunk(0), _chunk(1), _chunk(2)]
    ranked = _rank_and_filter_scored_chunks(
        chunks=chunks,
        calibrated_scores=[0.0, 0.0, 0.7],
        raw_scores=[float("inf"), float("nan"), 1.5],
        top_n=5,
        min_score=0.0,
    )
    assert [r.chunk.chunk_index for r in ranked] == [2]
    assert ranked[0].raw_score == 1.5


@pytest.mark.parametrize(
    "vector",
    [
        [1e39] + [0.0] * 383,  # float32 OverflowError
        [0.0] * 384,  # zero norm
        [1e-30] * 384,  # subnormal/underflow norm
        [float("nan")] + [0.0] * 383,
    ],
)
def test_pack_float32_vector_rejects_overflow_zero_and_underflow_norm(
    vector: Sequence[float],
) -> None:
    with pytest.raises(ValueError):
        _pack_float32_vector(vector, expected_dim=384)


def test_pack_float32_vector_accepts_unit_vector() -> None:
    packed = _pack_float32_vector([1.0] + [0.0] * 383, expected_dim=384)
    assert len(packed) == 384 * 4


def _fake_ft_info(
    *,
    dim: int = 384,
    prefix: str = "sentinel:test:",
    algorithm: str = "FLAT",
    metric: str = "COSINE",
    drop_casesensitive: str | None = None,
    drop_tag: str | None = None,
) -> list[Any]:
    attrs: list[Any] = []
    for name in ("tenant_id", "acl_scope_hash", "model_version", "prompt_version"):
        if name == drop_tag:
            continue
        tokens: list[Any] = [
            b"identifier", name.encode(), b"attribute", name.encode(),
            b"type", b"TAG", b"SEPARATOR", b",",
        ]  # fmt: skip
        if name != drop_casesensitive:
            tokens.append(b"CASESENSITIVE")
        attrs.append(tokens)
    attrs.append(
        [
            b"identifier",
            b"query_embedding",
            b"attribute",
            b"query_embedding",
            b"type",
            b"VECTOR",
            b"algorithm",
            algorithm.encode(),
            b"data_type",
            b"FLOAT32",
            b"dim",
            dim,
            b"distance_metric",
            metric.encode(),
        ]  # fmt: skip
    )
    return [
        b"index_name", b"idx",
        b"index_definition", [b"key_type", b"HASH", b"prefixes", [prefix.encode()]],
        b"attributes", attrs,
    ]  # fmt: skip


def _schema_service() -> SemanticCacheService:
    return SemanticCacheService(
        client=Redis(),
        index_name="schema_test_idx",
        key_prefix="sentinel:test:",
        dense_dim=384,
    )


def test_index_schema_verification_accepts_expected_contract() -> None:
    _schema_service()._verify_index_schema(_fake_ft_info())


@pytest.mark.parametrize(
    "drifted",
    [
        _fake_ft_info(dim=768),
        _fake_ft_info(prefix="other:prefix:"),
        _fake_ft_info(algorithm="HNSW"),
        _fake_ft_info(metric="L2"),
        _fake_ft_info(drop_casesensitive="acl_scope_hash"),
        _fake_ft_info(drop_tag="prompt_version"),
        [],
        "garbage",
    ],
)
def test_index_schema_verification_fails_closed_on_drift(drifted: Any) -> None:
    with pytest.raises(SemanticCacheSchemaError):
        _schema_service()._verify_index_schema(drifted)


async def test_ensure_index_drift_bypasses_lookup_and_store(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = _schema_service()

    async def fake_exec(*args: Any) -> Any:
        assert args[0] == "FT.INFO"
        return _fake_ft_info(dim=128)

    monkeypatch.setattr(service, "_exec_redis", fake_exec)
    with pytest.raises(SemanticCacheSchemaError):
        await service.ensure_index()

    scope = AclScopeSnapshot(
        tenant_id=uuid4(),
        cache_eligible=True,
        acl_scope_hash="c" * 64,
        effective_document_versions=(),
    )
    partition = semantic_cache_module.build_cache_partition_key(
        tenant_id=scope.tenant_id,
        acl_scope_hash="c" * 64,
        embedder_model_id="e",
        reranker_model_id="r",
        dense_dim=384,
        cache_prompt_version="p",
        top_k=5,
        rerank_top_n=2,
        rerank_min_score=0.05,
    )
    assert (
        await service.lookup(
            scope=scope, partition=partition, query_dense_vector=[1.0] + [0.0] * 383
        )
        is None
    )


class _RecordingCache:
    def __init__(self) -> None:
        self.stored = 0

    async def lookup(self, **_: Any) -> None:
        return None

    async def store(self, **_: Any) -> bool:
        self.stored += 1
        return True


@pytest.mark.parametrize(
    ("stale_hydrated", "stale_expanded", "denied_in_scope", "expect_store"),
    [
        (0, 0, False, True),  # positive control
        (1, 0, False, False),
        (0, 1, False, False),
        (0, 0, True, False),
    ],
)
async def test_mid_flight_drift_skips_semantic_cache_store(
    stale_hydrated: int,
    stale_expanded: int,
    denied_in_scope: bool,
    expect_store: bool,
) -> None:
    actor = _actor()
    live_doc, live_ver = uuid4(), uuid4()
    scope = AclScopeSnapshot(
        tenant_id=actor.tenant_id,
        cache_eligible=True,
        acl_scope_hash="d" * 64,
        effective_document_versions=((live_doc, live_ver),),
    )

    class _Resolver:
        async def resolve_scope(self, **_: Any) -> AclScopeSnapshot:
            return scope

    chunk = _chunk(text="quantum gyroscope drift stability calibration")

    class _Retrieval:
        async def retrieve_authorized_children(self, **_: Any) -> Any:
            return SimpleNamespace(
                chunks=(chunk,),
                denied_document_ids=(live_doc,) if denied_in_scope else (uuid4(),),
                stale_hydrated_dropped_count=stale_hydrated,
            )

    class _Expander:
        async def expand_reranked_children(self, **_: Any) -> Any:
            return SimpleNamespace(
                citations=(object(),),
                stale_or_invalid_dropped_count=stale_expanded,
            )

    cache = _RecordingCache()
    service = GroundedQueryService(
        vector_store=SimpleNamespace(embedder=DeterministicHashHybridEmbedder(dense_dim=384)),
        authorizer=object(),
        reranker=DeterministicLexicalReranker(),
        semantic_cache=cache,
        acl_scope_resolver=_Resolver(),
        retrieval_service=_Retrieval(),
        expander=_Expander(),
    )
    try:
        outcome = await service.execute_query(
            actor=actor, query="quantum gyroscope drift stability calibration"
        )
    finally:
        await service.aclose()
    assert outcome.confidence_refused is False
    assert cache.stored == (1 if expect_store else 0)
