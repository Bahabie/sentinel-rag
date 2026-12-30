"""RediSearch 4-TAG FLAT vector semantic cache on Redis Stack 7.4 with zero escaping ambiguity.

Every cache lookup and write enforces four pure-hex RediSearch TAG fields:
  - @tenant_id        : 32-char lowercase UUID hex
  - @acl_scope_hash   : 64-char SHA-256 hex of live OpenFGA ListObjects ∩ Postgres FORCE RLS
  - @model_version    : 64-char SHA-256 hex of "{embedder}::{reranker}::dim={dense_dim}"
  - @prompt_version   : 64-char SHA-256 hex of "{prompt_ver}:k={top_k}:n={top_n}:min={min:.6f}"

Post-read defense-in-depth verifies exact byte-for-byte equality on all 4 raw canonical strings
AND confirms every cached citation's (document_id, version_id) remains live in AclScopeSnapshot.
Redis outages fail open to live retrieval and never fail open to unauthorized data.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import re
import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import TracebackType
from typing import Any, Protocol, cast
from uuid import UUID, uuid4

from redis.asyncio import Redis
from redis.exceptions import RedisError, ResponseError

from backend.app.cache.acl_scope import AclScopeSnapshot
from backend.app.core.config import (
    COLLECTION_NAME_PATTERN,
    REDIS_KEY_PREFIX_PATTERN,
    RedisSettings,
    get_redis_settings,
)
from backend.app.observability.metrics import record_cache_outcome
from backend.app.retrieval.embeddings import DEFAULT_DENSE_DIM
from backend.app.retrieval.expansion import (
    BBoxValidationError,
    ExpandedChildSpan,
    ExpandedCitation,
    ValidatedBBox,
    parse_and_validate_chunk_bboxes,
)
from backend.app.security.context import NIL_UUID

logger = logging.getLogger(__name__)

_HEX_32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_CACHE_ENTRY_SCHEMA = "sentinel_semcache_entry_v1"
_KNN_CANDIDATES = 3
_MIN_VECTOR_NORM_SQ = 1e-12


class SemanticCacheSchemaError(ValueError):
    """Raised when a live RediSearch index drifted from the expected 4-TAG FLAT contract."""


_EXPECTED_TAG_FIELDS: tuple[str, ...] = (
    "tenant_id",
    "acl_scope_hash",
    "model_version",
    "prompt_version",
)


class _RedisRawCommandClient(Protocol):
    """Typed protocol adapter for redis.asyncio raw RediSearch module commands."""

    async def execute_command(self, *args: str | bytes) -> Any: ...


@dataclass(frozen=True, slots=True)
class SemanticCachePartitionKey:
    """Canonical raw strings and pure-hex RediSearch TAG digests for a cache lookup/write."""

    tenant_id: UUID
    tenant_tag_hex: str
    acl_scope_hash: str
    model_version_raw: str
    model_version_tag_hex: str
    prompt_version_raw: str
    prompt_version_tag_hex: str


@dataclass(frozen=True, slots=True)
class SemanticCacheHit:
    """Validated semantic cache hit carrying grounded citations and cosine distance."""

    citations: tuple[ExpandedCitation, ...]
    cosine_distance: float


def build_cache_partition_key(
    *,
    tenant_id: UUID,
    acl_scope_hash: str,
    embedder_model_id: str,
    reranker_model_id: str,
    dense_dim: int,
    cache_prompt_version: str,
    top_k: int,
    rerank_top_n: int,
    rerank_min_score: float,
) -> SemanticCachePartitionKey:
    """Derive injection-free pure-hex RediSearch TAG values and canonical raw partition strings."""
    if not isinstance(tenant_id, UUID) or tenant_id == NIL_UUID:
        raise ValueError("tenant_id must be a non-nil UUID.")
    if not isinstance(acl_scope_hash, str) or _HEX_64_RE.fullmatch(acl_scope_hash) is None:
        raise ValueError("acl_scope_hash must be a 64-character lowercase SHA-256 hex digest.")
    if isinstance(dense_dim, bool) or dense_dim < 16 or dense_dim > 4096:
        raise ValueError("dense_dim must be an integer between 16 and 4096.")
    if isinstance(top_k, bool) or top_k < 1:
        raise ValueError("top_k must be an integer >= 1.")
    if isinstance(rerank_top_n, bool) or rerank_top_n < 1:
        raise ValueError("rerank_top_n must be an integer >= 1.")
    if not math.isfinite(rerank_min_score) or not (0.0 <= rerank_min_score <= 1.0):
        raise ValueError("rerank_min_score must be a finite float in [0.0, 1.0].")

    cleaned_embed = embedder_model_id.strip()
    cleaned_rerank = reranker_model_id.strip()
    cleaned_prompt = cache_prompt_version.strip()
    if not cleaned_embed or not cleaned_rerank or not cleaned_prompt:
        raise ValueError("Model and prompt version identifiers must be non-empty.")

    tenant_hex = tenant_id.hex
    if _HEX_32_RE.fullmatch(tenant_hex) is None:
        raise ValueError("Invalid tenant_id hex representation.")

    model_raw = f"{cleaned_embed}::{cleaned_rerank}::dim={dense_dim}"
    model_hex = hashlib.sha256(model_raw.encode("utf-8")).hexdigest()

    prompt_raw = f"{cleaned_prompt}:k={top_k}:n={rerank_top_n}:min={float(rerank_min_score):.6f}"
    prompt_hex = hashlib.sha256(prompt_raw.encode("utf-8")).hexdigest()

    return SemanticCachePartitionKey(
        tenant_id=tenant_id,
        tenant_tag_hex=tenant_hex,
        acl_scope_hash=acl_scope_hash,
        model_version_raw=model_raw,
        model_version_tag_hex=model_hex,
        prompt_version_raw=prompt_raw,
        prompt_version_tag_hex=prompt_hex,
    )


def _text(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value) if value is not None else ""


def _pairs_to_map(raw: object) -> dict[str, Any]:
    if not isinstance(raw, list) or len(raw) % 2 != 0:
        return {}
    return {_text(raw[i]).lower(): raw[i + 1] for i in range(0, len(raw), 2)}


def _token_after(upper_tokens: Sequence[str], key: str) -> str | None:
    if key in upper_tokens:
        idx = upper_tokens.index(key)
        if idx + 1 < len(upper_tokens):
            return upper_tokens[idx + 1]
    return None


def _pack_float32_vector(vector: Sequence[float], *, expected_dim: int) -> bytes:
    if len(vector) != expected_dim:
        msg = f"Expected {expected_dim}-d query vector, got {len(vector)}."
        raise ValueError(msg)
    floats: list[float] = []
    for val in vector:
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
            raise ValueError("Query vector contains non-finite coordinate.")
        floats.append(float(val))
    try:
        packed = struct.pack(f"<{expected_dim}f", *floats)
    except OverflowError:
        raise ValueError("Query vector coordinate overflows float32.") from None
    # Verify the norm of the float32 values actually stored (catches subnormal underflow to zero)
    stored = struct.unpack(f"<{expected_dim}f", packed)
    norm_sq = math.fsum(x * x for x in stored)
    if not math.isfinite(norm_sq) or norm_sq <= _MIN_VECTOR_NORM_SQ:
        raise ValueError("Query vector has zero or non-finite float32 L2 norm.")
    return packed


def _serialize_bboxes(bboxes: Sequence[ValidatedBBox]) -> list[dict[str, Any]]:
    return [
        {
            "page_no": box.page_no,
            "bbox": [box.bbox[0], box.bbox[1], box.bbox[2], box.bbox[3]],
        }
        for box in bboxes
    ]


def _serialize_citations(citations: Sequence[ExpandedCitation]) -> list[dict[str, Any]]:
    serialized: list[dict[str, Any]] = []
    for item in citations:
        serialized.append(
            {
                "tenant_id": str(item.tenant_id),
                "document_id": str(item.document_id),
                "document_title": item.document_title,
                "version_id": str(item.version_id),
                "version_num": item.version_num,
                "child_chunk_id": str(item.child_chunk_id),
                "parent_chunk_id": str(item.parent_chunk_id),
                "section_path": list(item.section_path),
                "page_no": item.page_no,
                "bboxes": _serialize_bboxes(item.bboxes),
                "child_text": item.child_text,
                "parent_text": item.parent_text,
                "rerank_score": item.rerank_score,
                "supporting_spans": [
                    {
                        "child_chunk_id": str(span.child_chunk_id),
                        "page_no": span.page_no,
                        "bboxes": _serialize_bboxes(span.bboxes),
                        "child_text": span.child_text,
                        "rerank_score": span.rerank_score,
                    }
                    for span in item.supporting_spans
                ],
            }
        )
    return serialized


def _deserialize_and_verify_citations(
    raw_items: object,
    *,
    scope: AclScopeSnapshot,
) -> tuple[ExpandedCitation, ...] | None:
    if not isinstance(raw_items, list) or not raw_items:
        return None

    live_versions = scope.effective_version_map
    restored: list[ExpandedCitation] = []

    for raw in raw_items:
        if not isinstance(raw, Mapping):
            return None
        try:
            tid = UUID(str(raw["tenant_id"]))
            did = UUID(str(raw["document_id"]))
            vid = UUID(str(raw["version_id"]))
            cid = UUID(str(raw["child_chunk_id"]))
            pid = UUID(str(raw["parent_chunk_id"]))
        except (KeyError, TypeError, ValueError):
            return None

        if NIL_UUID in {tid, did, vid, cid, pid} or tid != scope.tenant_id:
            return None
        # Mandatory Step 2 FORCE RLS active_version verification on every cached citation
        if live_versions.get(did) != vid:
            return None

        doc_title = raw.get("document_title")
        ver_num = raw.get("version_num")
        sec_path = raw.get("section_path")
        page_no = raw.get("page_no")
        child_text = raw.get("child_text")
        parent_text = raw.get("parent_text")
        rerank_score = raw.get("rerank_score")
        raw_spans = raw.get("supporting_spans")

        if (
            not isinstance(doc_title, str)
            or isinstance(ver_num, bool)
            or not isinstance(ver_num, int)
            or ver_num < 1
            or not isinstance(sec_path, list)
            or not all(isinstance(s, str) for s in sec_path)
            or (
                page_no is not None
                and (isinstance(page_no, bool) or not isinstance(page_no, int) or page_no < 1)
            )
            or not isinstance(child_text, str)
            or not isinstance(parent_text, str)
            or isinstance(rerank_score, bool)
            or not isinstance(rerank_score, (int, float))
            or not math.isfinite(float(rerank_score))
            or not (0.0 <= float(rerank_score) <= 1.0)
            or not isinstance(raw_spans, list)
            or not raw_spans
        ):
            return None

        try:
            bboxes = parse_and_validate_chunk_bboxes(raw.get("bboxes"))
        except BBoxValidationError:
            return None

        spans: list[ExpandedChildSpan] = []
        for raw_span in raw_spans:
            if not isinstance(raw_span, Mapping):
                return None
            try:
                scid = UUID(str(raw_span["child_chunk_id"]))
                sboxes = parse_and_validate_chunk_bboxes(raw_span.get("bboxes"))
            except (KeyError, TypeError, ValueError, BBoxValidationError):
                return None
            if scid == NIL_UUID:
                return None
            spage = raw_span.get("page_no")
            stext = raw_span.get("child_text")
            sscore = raw_span.get("rerank_score")
            if (
                (
                    spage is not None
                    and (isinstance(spage, bool) or not isinstance(spage, int) or spage < 1)
                )
                or not isinstance(stext, str)
                or isinstance(sscore, bool)
                or not isinstance(sscore, (int, float))
                or not math.isfinite(float(sscore))
                or not (0.0 <= float(sscore) <= 1.0)
            ):
                return None
            spans.append(
                ExpandedChildSpan(
                    child_chunk_id=scid,
                    page_no=spage,
                    bboxes=sboxes,
                    child_text=stext,
                    rerank_score=float(sscore),
                )
            )

        restored.append(
            ExpandedCitation(
                tenant_id=tid,
                document_id=did,
                document_title=doc_title,
                version_id=vid,
                version_num=ver_num,
                child_chunk_id=cid,
                parent_chunk_id=pid,
                section_path=tuple(sec_path),
                page_no=page_no,
                bboxes=bboxes,
                child_text=child_text,
                parent_text=parent_text,
                rerank_score=float(rerank_score),
                supporting_spans=tuple(spans),
            )
        )

    return tuple(restored)


class SemanticCacheService:
    """Async RediSearch 4-TAG FLAT vector semantic cache failing open to live retrieval."""

    def __init__(
        self,
        *,
        client: Redis,
        index_name: str = "sentinel_semantic_cache_v1",
        key_prefix: str = "sentinel:semcache:v1:",
        dense_dim: int = DEFAULT_DENSE_DIM,
        ttl_seconds: int = 900,
        distance_threshold: float = 0.08,
        owns_client: bool = True,
    ) -> None:
        cleaned_index = index_name.strip()
        cleaned_prefix = key_prefix.strip()
        if COLLECTION_NAME_PATTERN.fullmatch(cleaned_index) is None:
            msg = f"Invalid RediSearch index_name: {index_name!r}."
            raise ValueError(msg)
        if REDIS_KEY_PREFIX_PATTERN.fullmatch(cleaned_prefix) is None:
            msg = f"Invalid Redis key_prefix: {key_prefix!r}."
            raise ValueError(msg)
        if isinstance(dense_dim, bool) or dense_dim < 16 or dense_dim > 4096:
            raise ValueError("dense_dim must be an integer between 16 and 4096.")
        if isinstance(ttl_seconds, bool) or not (10 <= ttl_seconds <= 86400):
            raise ValueError("ttl_seconds must be an integer between 10 and 86400.")
        if (
            isinstance(distance_threshold, bool)
            or not math.isfinite(distance_threshold)
            or not (0.0 < distance_threshold <= 0.30)
        ):
            raise ValueError("distance_threshold must be in (0.0, 0.30].")

        self._client = client
        self._index_name = cleaned_index
        self._key_prefix = cleaned_prefix if cleaned_prefix.endswith(":") else f"{cleaned_prefix}:"
        self._dense_dim = dense_dim
        self._ttl_seconds = ttl_seconds
        self._distance_threshold = float(distance_threshold)
        self._owns_client = owns_client
        self._index_ready = False
        self._init_lock = asyncio.Lock()

    @classmethod
    def from_settings(
        cls,
        settings: RedisSettings | None = None,
        *,
        dense_dim: int = DEFAULT_DENSE_DIM,
        index_name_override: str | None = None,
        key_prefix_override: str | None = None,
        distance_threshold_override: float | None = None,
    ) -> SemanticCacheService:
        """Construct an async SemanticCacheService from validated RedisSettings."""
        active = settings or get_redis_settings()
        timeout = active.redis_cache_timeout_seconds
        raw_url = active.redis_url.get_secret_value()
        tls_kwargs: dict[str, Any] = {}
        if raw_url.startswith("rediss://"):
            # redis-py 5.x may default ssl_check_hostname=False; always pin verification on.
            tls_kwargs = {"ssl_cert_reqs": "required", "ssl_check_hostname": True}
        client = Redis.from_url(
            raw_url,
            decode_responses=False,
            socket_timeout=timeout,
            socket_connect_timeout=timeout,
            health_check_interval=30,
            **tls_kwargs,
        )
        return cls(
            client=client,
            index_name=index_name_override or active.redis_cache_index_name,
            key_prefix=key_prefix_override or active.redis_cache_key_prefix,
            dense_dim=dense_dim,
            ttl_seconds=active.redis_cache_ttl_seconds,
            distance_threshold=(
                distance_threshold_override
                if distance_threshold_override is not None
                else active.redis_cache_distance_threshold
            ),
            owns_client=True,
        )

    @property
    def index_name(self) -> str:
        """Active RediSearch index name."""
        return self._index_name

    @property
    def key_prefix(self) -> str:
        """Active Redis HASH key prefix."""
        return self._key_prefix

    @property
    def client(self) -> Redis:
        """Underlying async Redis client."""
        return self._client

    async def aclose(self) -> None:
        """Close owned async Redis connection pool cleanly."""
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> SemanticCacheService:
        return self

    async def __aexit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc: BaseException | None,
        _tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def _exec_redis(self, *args: str | bytes) -> Any:
        raw_client = cast(_RedisRawCommandClient, self._client)
        return await raw_client.execute_command(*args)

    async def ensure_index(self) -> None:
        """Idempotently provision the 4-TAG FLAT vector RediSearch index."""
        if self._index_ready:
            return
        async with self._init_lock:
            if self._index_ready:
                return
            try:
                info = await self._exec_redis("FT.INFO", self._index_name)
                self._verify_index_schema(info)
                self._index_ready = True
                return
            except ResponseError as exc:
                if "unknown index name" not in str(exc).lower():
                    raise

            try:
                await self._exec_redis(
                    "FT.CREATE",
                    self._index_name,
                    "ON",
                    "HASH",
                    "PREFIX",
                    "1",
                    self._key_prefix,
                    "SCHEMA",
                    "tenant_id",
                    "TAG",
                    "SEPARATOR",
                    ",",
                    "CASESENSITIVE",
                    "acl_scope_hash",
                    "TAG",
                    "SEPARATOR",
                    ",",
                    "CASESENSITIVE",
                    "model_version",
                    "TAG",
                    "SEPARATOR",
                    ",",
                    "CASESENSITIVE",
                    "prompt_version",
                    "TAG",
                    "SEPARATOR",
                    ",",
                    "CASESENSITIVE",
                    "query_embedding",
                    "VECTOR",
                    "FLAT",
                    "6",
                    "TYPE",
                    "FLOAT32",
                    "DIM",
                    str(self._dense_dim),
                    "DISTANCE_METRIC",
                    "COSINE",
                )
            except ResponseError as exc:
                if "index already exists" not in str(exc).lower():
                    raise
            self._index_ready = True

    def _verify_index_schema(self, raw_info: object) -> None:
        """Fail closed when an existing index drifted from PREFIX/FLAT/FLOAT32/COSINE/DIM/4-TAG."""
        info = _pairs_to_map(raw_info)
        definition = _pairs_to_map(info.get("index_definition"))
        prefixes = definition.get("prefixes")
        if (
            _text(definition.get("key_type")).upper() != "HASH"
            or not isinstance(prefixes, list)
            or [_text(p) for p in prefixes] != [self._key_prefix]
        ):
            raise SemanticCacheSchemaError("Semantic cache index PREFIX/key_type drifted.")

        raw_attrs = info.get("attributes")
        if not isinstance(raw_attrs, list):
            raise SemanticCacheSchemaError("Semantic cache index attributes missing.")
        attrs: dict[str, list[str]] = {}
        for raw_attr in raw_attrs:
            if isinstance(raw_attr, list):
                tokens = [_text(t) for t in raw_attr]
                upper = [t.upper() for t in tokens]
                if "IDENTIFIER" in upper and upper.index("IDENTIFIER") + 1 < len(tokens):
                    attrs[tokens[upper.index("IDENTIFIER") + 1]] = tokens

        for name in _EXPECTED_TAG_FIELDS:
            tag_tokens = attrs.get(name)
            if tag_tokens is None:
                raise SemanticCacheSchemaError("Semantic cache TAG field missing.")
            upper = [t.upper() for t in tag_tokens]
            if _token_after(upper, "TYPE") != "TAG" or "CASESENSITIVE" not in upper:
                raise SemanticCacheSchemaError("Semantic cache TAG field drifted.")

        vec_tokens = attrs.get("query_embedding")
        if vec_tokens is None:
            raise SemanticCacheSchemaError("Semantic cache vector field missing.")
        vec_upper = [t.upper() for t in vec_tokens]
        if (
            _token_after(vec_upper, "TYPE") != "VECTOR"
            or _token_after(vec_upper, "ALGORITHM") != "FLAT"
            or _token_after(vec_upper, "DATA_TYPE") != "FLOAT32"
            or _token_after(vec_upper, "DISTANCE_METRIC") != "COSINE"
            or _token_after(vec_upper, "DIM") != str(self._dense_dim)
        ):
            raise SemanticCacheSchemaError("Semantic cache vector field drifted.")

    async def drop_index_and_keys(self) -> None:
        """Drop this RediSearch index and all underlying prefixed HASH keys idempotently."""
        try:
            await self._exec_redis("FT.DROPINDEX", self._index_name, "DD")
        except ResponseError as exc:
            if "unknown index name" not in str(exc).lower():
                raise
        finally:
            self._index_ready = False

    @staticmethod
    def _build_pure_hex_filter_query(partition: SemanticCachePartitionKey) -> str:
        if _HEX_32_RE.fullmatch(partition.tenant_tag_hex) is None:
            raise ValueError("tenant_tag_hex failed pure-hex guard.")
        for field_val in (
            partition.acl_scope_hash,
            partition.model_version_tag_hex,
            partition.prompt_version_tag_hex,
        ):
            if _HEX_64_RE.fullmatch(field_val) is None:
                raise ValueError("64-char tag hex failed pure-hex guard.")

        return (
            f"(@tenant_id:{{{partition.tenant_tag_hex}}} "
            f"@acl_scope_hash:{{{partition.acl_scope_hash}}} "
            f"@model_version:{{{partition.model_version_tag_hex}}} "
            f"@prompt_version:{{{partition.prompt_version_tag_hex}}})"
            f"=>[KNN {_KNN_CANDIDATES} @query_embedding $vec AS vector_distance]"
        )

    async def lookup(
        self,
        *,
        scope: AclScopeSnapshot,
        partition: SemanticCachePartitionKey,
        query_dense_vector: Sequence[float],
    ) -> SemanticCacheHit | None:
        """Query 4-TAG RediSearch cache; fail open (return None) on any Redis or schema error."""
        if (
            not scope.cache_eligible
            or scope.acl_scope_hash is None
            or scope.tenant_id != partition.tenant_id
            or scope.acl_scope_hash != partition.acl_scope_hash
        ):
            return None

        try:
            vec_bytes = _pack_float32_vector(query_dense_vector, expected_dim=self._dense_dim)
            query_str = self._build_pure_hex_filter_query(partition)
            await self.ensure_index()
            raw_res: Any = await self._exec_redis(
                "FT.SEARCH",
                self._index_name,
                query_str,
                "PARAMS",
                "2",
                "vec",
                vec_bytes,
                "SORTBY",
                "vector_distance",
                "ASC",
                "RETURN",
                "6",
                "payload_json",
                "tenant_id",
                "acl_scope_hash",
                "model_version",
                "prompt_version",
                "vector_distance",
                "DIALECT",
                "2",
            )
        except (RedisError, OSError, TimeoutError, ValueError) as exc:
            record_cache_outcome("error")
            logger.warning(
                "Semantic cache lookup bypassed due to cache error (%s).",
                type(exc).__name__,
            )
            return None

        if not isinstance(raw_res, list) or len(raw_res) < 3:
            return None

        for idx in range(2, len(raw_res), 2):
            raw_fields = raw_res[idx]
            if not isinstance(raw_fields, list) or len(raw_fields) % 2 != 0:
                continue

            field_map: dict[str, bytes] = {}
            for f_idx in range(0, len(raw_fields), 2):
                k_raw = raw_fields[f_idx]
                v_raw = raw_fields[f_idx + 1]
                if isinstance(k_raw, bytes) and isinstance(v_raw, bytes):
                    field_map[k_raw.decode("ascii", errors="replace")] = v_raw

            hit = self._verify_candidate_fields(
                field_map=field_map,
                scope=scope,
                partition=partition,
            )
            if hit is not None:
                return hit

        return None

    def _verify_candidate_fields(
        self,
        *,
        field_map: Mapping[str, bytes],
        scope: AclScopeSnapshot,
        partition: SemanticCachePartitionKey,
    ) -> SemanticCacheHit | None:
        # 1. Verify indexed pure-hex TAG values byte-for-byte
        if (
            field_map.get("tenant_id") != partition.tenant_tag_hex.encode("ascii")
            or field_map.get("acl_scope_hash") != partition.acl_scope_hash.encode("ascii")
            or field_map.get("model_version") != partition.model_version_tag_hex.encode("ascii")
            or field_map.get("prompt_version") != partition.prompt_version_tag_hex.encode("ascii")
        ):
            return None

        # 2. Verify cosine distance against strict threshold
        raw_dist_bytes = field_map.get("vector_distance")
        if raw_dist_bytes is None:
            return None
        try:
            distance = float(raw_dist_bytes.decode("ascii"))
        except ValueError:
            return None
        if not math.isfinite(distance):
            return None
        if -1e-5 <= distance < 0.0:
            distance = 0.0
        if distance < 0.0 or distance > self._distance_threshold:
            return None

        # 3. Parse JSON payload and assert exact byte-for-byte equality on raw canonical strings
        raw_payload_bytes = field_map.get("payload_json")
        if raw_payload_bytes is None:
            return None
        try:
            payload = json.loads(raw_payload_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None
        if not isinstance(payload, Mapping):
            return None

        if (
            payload.get("schema") != _CACHE_ENTRY_SCHEMA
            or payload.get("tenant_id") != str(partition.tenant_id)
            or payload.get("acl_scope_hash") != partition.acl_scope_hash
            or payload.get("model_version_raw") != partition.model_version_raw
            or payload.get("prompt_version_raw") != partition.prompt_version_raw
        ):
            return None

        # 4. Reconstruct citations and verify every (document_id, version_id) in live FORCE RLS map
        citations = _deserialize_and_verify_citations(
            payload.get("citations"),
            scope=scope,
        )
        if not citations:
            return None

        return SemanticCacheHit(
            citations=citations,
            cosine_distance=distance,
        )

    async def store(
        self,
        *,
        scope: AclScopeSnapshot,
        partition: SemanticCachePartitionKey,
        query_dense_vector: Sequence[float],
        citations: Sequence[ExpandedCitation],
    ) -> bool:
        """Write non-empty authorized grounded citations with TTL; never cache empty/refused."""
        if (
            not citations
            or not scope.cache_eligible
            or scope.acl_scope_hash is None
            or scope.tenant_id != partition.tenant_id
            or scope.acl_scope_hash != partition.acl_scope_hash
        ):
            return False

        live_versions = scope.effective_version_map
        for item in citations:
            if item.tenant_id != partition.tenant_id:
                return False
            if live_versions.get(item.document_id) != item.version_id:
                return False

        try:
            vec_bytes = _pack_float32_vector(query_dense_vector, expected_dim=self._dense_dim)
            _ = self._build_pure_hex_filter_query(partition)
            payload_bytes = json.dumps(
                {
                    "acl_scope_hash": partition.acl_scope_hash,
                    "citations": _serialize_citations(citations),
                    "model_version_raw": partition.model_version_raw,
                    "prompt_version_raw": partition.prompt_version_raw,
                    "schema": _CACHE_ENTRY_SCHEMA,
                    "tenant_id": str(partition.tenant_id),
                },
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")

            await self.ensure_index()
            redis_key = f"{self._key_prefix}{partition.tenant_tag_hex}:{uuid4().hex}"
            async with self._client.pipeline(transaction=True) as pipe:
                pipe.hset(
                    redis_key,
                    mapping={
                        b"tenant_id": partition.tenant_tag_hex.encode("ascii"),
                        b"acl_scope_hash": partition.acl_scope_hash.encode("ascii"),
                        b"model_version": partition.model_version_tag_hex.encode("ascii"),
                        b"prompt_version": partition.prompt_version_tag_hex.encode("ascii"),
                        b"payload_json": payload_bytes,
                        b"query_embedding": vec_bytes,
                    },
                )
                pipe.expire(redis_key, self._ttl_seconds)
                await pipe.execute()
            return True
        except (RedisError, OSError, TimeoutError, ValueError) as exc:
            logger.warning(
                "Semantic cache write skipped due to cache error (%s).",
                type(exc).__name__,
            )
            return False
