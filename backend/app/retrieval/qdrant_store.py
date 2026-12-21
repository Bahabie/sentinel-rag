"""Qdrant (>= 1.20.0) tiered multitenancy metadata-only vector store and version cutover engine."""

from __future__ import annotations

import asyncio
import json
import math
import re
import warnings
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import TracebackType
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlsplit
from uuid import UUID, uuid4, uuid5

from qdrant_client import AsyncQdrantClient, models

from backend.app.core.config import QdrantSettings, get_qdrant_settings
from backend.app.retrieval.embeddings import (
    FastEmbedHybridEmbedder,
    HybridEmbedder,
    HybridVector,
    SparseEmbeddingVector,
)
from backend.app.security.context import NIL_UUID

DENSE_VECTOR_NAME = "dense"
SPARSE_VECTOR_NAME = "sparse"
REQUIRED_HNSW_M = 0
REQUIRED_HNSW_PAYLOAD_M = 16
MIN_QDRANT_SERVER_VERSION: tuple[int, int, int] = (1, 20, 0)
SENTINEL_QDRANT_POINT_NAMESPACE = UUID("d48f2a61-5e19-4c73-9b04-71a83c2e9f50")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SEMVER_PREFIX_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)")

# Strictly non-text structural metadata keys permitted in Qdrant point payloads (Refinement #1).
ALLOWED_QDRANT_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "tenant_id",
        "document_id",
        "version_id",
        "version_num",
        "chunk_id",
        "parent_chunk_id",
        "chunk_type",
        "chunk_index",
        "page_no",
        "content_sha256",
        "chunk_fingerprint",
        "is_active",
    }
)

FORBIDDEN_QDRANT_TEXT_KEYS: frozenset[str] = frozenset(
    {
        "text",
        "text_content",
        "scrubbed_text",
        "contextual_prefix",
        "section_path",
        "title",
        "filename",
        "source_uri",
        "bboxes",
    }
)


class VectorStoreError(RuntimeError):
    """Base error raised on Qdrant contract violations or operational failures."""


class VectorStoreContractError(VectorStoreError):
    """Raised when a Qdrant collection violates ADR-001 tiered multitenancy invariants."""


@dataclass(frozen=True, slots=True)
class ChildChunkForIndexing:
    """PII-scrubbed child chunk input used to compute vectors and metadata-only Qdrant payloads."""

    tenant_id: UUID
    document_id: UUID
    version_id: UUID
    version_num: int
    chunk_id: UUID
    parent_chunk_id: UUID
    chunk_index: int
    page_no: int | None
    content_sha256: str
    chunk_fingerprint: str
    embed_text: str


@dataclass(frozen=True, slots=True)
class ScoredPointMetadata:
    """Validated metadata-only candidate returned from Qdrant Dense + Sparse RRF fusion."""

    point_id: UUID
    rrf_score: float
    tenant_id: UUID
    document_id: UUID
    version_id: UUID
    version_num: int
    chunk_id: UUID
    parent_chunk_id: UUID
    chunk_index: int
    page_no: int | None
    content_sha256: str
    chunk_fingerprint: str


@dataclass(frozen=True, slots=True)
class HybridSearchRawResult:
    """Validated RRF candidates plus count of fail-closed malformed points dropped pre-authz."""

    candidates: tuple[ScoredPointMetadata, ...]
    malformed_dropped_count: int


@runtime_checkable
class VectorIndexer(Protocol):
    """Lifecycle protocol consumed by TenantIngestionPipeline and DocumentLifecycleService."""

    async def stage_inactive_version_children(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        version_id: UUID,
        children: Sequence[ChildChunkForIndexing],
        reusable_fingerprints: frozenset[str] = frozenset(),
        batch_size: int = 64,
        staging_token: str | None = None,
    ) -> tuple[str, ...]:
        """Out-of-tx: embed/reuse intra-tenant vectors & stage run-unique points (inactive)."""
        ...

    async def activate_version_and_prune(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        active_version_id: UUID,
        staged_point_ids: Sequence[str] = (),
        timeout_seconds: float = 3.0,
    ) -> None:
        """Bounded (<= 3.0s) atomic batch cutover activating staged_point_ids & pruning active."""
        ...

    async def delete_staged_points(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        point_ids: Sequence[str],
    ) -> None:
        """Compensating cleanup deleting only this run's own staged_point_ids."""
        ...

    async def delete_version_points(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        version_id: UUID,
    ) -> None:
        """Compensating cleanup deleting dark or rolled-back version points."""
        ...

    async def delete_document_points(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
    ) -> None:
        """Out-of-tx hard delete of all points across all versions for a tombstoned document."""
        ...


def _require_non_nil_uuid(value: object, *, field_name: str) -> UUID:
    if not isinstance(value, UUID):
        msg = f"{field_name} must be a UUID instance, got {type(value).__name__}."
        raise ValueError(msg)
    if value == NIL_UUID:
        msg = f"Nil UUID is forbidden for {field_name}."
        raise ValueError(msg)
    return value


def compute_staged_point_id(
    *,
    tenant_id: UUID,
    document_id: UUID,
    version_id: UUID,
    staging_token: str,
    chunk_id: UUID,
) -> UUID:
    """Derive a run-unique Qdrant point UUIDv5 isolating concurrent writers on predicted V_next."""
    tid = _require_non_nil_uuid(tenant_id, field_name="tenant_id")
    did = _require_non_nil_uuid(document_id, field_name="document_id")
    vid = _require_non_nil_uuid(version_id, field_name="version_id")
    cid = _require_non_nil_uuid(chunk_id, field_name="chunk_id")
    token = staging_token.strip()
    if not token or "\x00" in token:
        raise ValueError("staging_token must be a non-empty string without null bytes.")
    canonical = json.dumps(
        {
            "chunk_id": str(cid),
            "document_id": str(did),
            "staging_token": token,
            "tenant_id": str(tid),
            "version_id": str(vid),
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    return uuid5(SENTINEL_QDRANT_POINT_NAMESPACE, canonical)


def verify_qdrant_server_version(
    version_str: str,
    *,
    minimum: tuple[int, int, int] = MIN_QDRANT_SERVER_VERSION,
) -> tuple[int, int, int]:
    """Assert live Qdrant server version satisfies AGENTS.md pinned security floor (>= 1.20.0)."""
    if not isinstance(version_str, str):
        raise VectorStoreContractError("Qdrant server version must be a string.")
    match = _SEMVER_PREFIX_RE.match(version_str.strip())
    if match is None:
        msg = f"Unable to parse Qdrant server semantic version from {version_str!r}."
        raise VectorStoreContractError(msg)
    parsed = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    if parsed < minimum:
        min_fmt = ".".join(str(p) for p in minimum)
        msg = (
            f"Qdrant server version {version_str!r} is below mandatory security baseline "
            f"{min_fmt!r} (AGENTS.md)."
        )
        raise VectorStoreContractError(msg)
    return parsed


def build_child_point_payload(
    item: ChildChunkForIndexing,
    *,
    is_active: bool = False,
) -> dict[str, Any]:
    """Construct strictly metadata-only Qdrant point payload (zero text, zero section_path)."""
    tid = _require_non_nil_uuid(item.tenant_id, field_name="tenant_id")
    did = _require_non_nil_uuid(item.document_id, field_name="document_id")
    vid = _require_non_nil_uuid(item.version_id, field_name="version_id")
    cid = _require_non_nil_uuid(item.chunk_id, field_name="chunk_id")
    pid = _require_non_nil_uuid(item.parent_chunk_id, field_name="parent_chunk_id")
    if isinstance(item.version_num, bool) or item.version_num < 1:
        raise ValueError("version_num must be an integer >= 1.")
    if isinstance(item.chunk_index, bool) or item.chunk_index < 0:
        raise ValueError("chunk_index must be an integer >= 0.")
    if item.page_no is not None and (isinstance(item.page_no, bool) or item.page_no < 1):
        raise ValueError("page_no must be None or an integer >= 1.")
    if _SHA256_HEX_RE.fullmatch(item.content_sha256) is None:
        raise ValueError("content_sha256 must be a 64-character lowercase hex digest.")
    if _SHA256_HEX_RE.fullmatch(item.chunk_fingerprint) is None:
        raise ValueError("chunk_fingerprint must be a 64-character lowercase hex digest.")

    payload: dict[str, Any] = {
        "tenant_id": str(tid),
        "document_id": str(did),
        "version_id": str(vid),
        "version_num": int(item.version_num),
        "chunk_id": str(cid),
        "parent_chunk_id": str(pid),
        "chunk_type": "child",
        "chunk_index": int(item.chunk_index),
        "page_no": int(item.page_no) if item.page_no is not None else None,
        "content_sha256": item.content_sha256,
        "chunk_fingerprint": item.chunk_fingerprint,
        "is_active": bool(is_active),
    }
    if set(payload.keys()) != ALLOWED_QDRANT_PAYLOAD_KEYS:
        raise VectorStoreContractError("Qdrant payload keys deviated from metadata-only allowlist.")
    return payload


def parse_and_validate_scored_point(
    point: models.ScoredPoint,
    *,
    expected_tenant_id: UUID,
) -> ScoredPointMetadata | None:
    """Fail-closed parser returning None if metadata is missing, cross-tenant, or inactive."""
    payload = point.payload
    if not isinstance(payload, Mapping):
        return None
    if not math.isfinite(point.score):
        return None
    if FORBIDDEN_QDRANT_TEXT_KEYS.intersection(payload.keys()):
        return None
    if payload.get("is_active") is not True:
        return None
    if payload.get("chunk_type") != "child":
        return None

    try:
        raw_point_id = UUID(str(point.id))
        tid = UUID(str(payload["tenant_id"]))
        did = UUID(str(payload["document_id"]))
        vid = UUID(str(payload["version_id"]))
        cid = UUID(str(payload["chunk_id"]))
        pid = UUID(str(payload["parent_chunk_id"]))
    except (KeyError, TypeError, ValueError):
        return None

    if NIL_UUID in {raw_point_id, tid, did, vid, cid, pid} or tid != expected_tenant_id:
        return None

    raw_ver_num = payload.get("version_num")
    raw_chunk_idx = payload.get("chunk_index")
    raw_page_no = payload.get("page_no")
    raw_sha = payload.get("content_sha256")
    raw_fp = payload.get("chunk_fingerprint")

    if (
        isinstance(raw_ver_num, bool)
        or not isinstance(raw_ver_num, int)
        or raw_ver_num < 1
        or isinstance(raw_chunk_idx, bool)
        or not isinstance(raw_chunk_idx, int)
        or raw_chunk_idx < 0
    ):
        return None

    page_no: int | None
    if raw_page_no is None:
        page_no = None
    elif isinstance(raw_page_no, bool) or not isinstance(raw_page_no, int) or raw_page_no < 1:
        return None
    else:
        page_no = raw_page_no

    if (
        not isinstance(raw_sha, str)
        or _SHA256_HEX_RE.fullmatch(raw_sha) is None
        or not isinstance(raw_fp, str)
        or _SHA256_HEX_RE.fullmatch(raw_fp) is None
    ):
        return None

    return ScoredPointMetadata(
        point_id=raw_point_id,
        rrf_score=float(point.score),
        tenant_id=tid,
        document_id=did,
        version_id=vid,
        version_num=raw_ver_num,
        chunk_id=cid,
        parent_chunk_id=pid,
        chunk_index=raw_chunk_idx,
        page_no=page_no,
        content_sha256=raw_sha,
        chunk_fingerprint=raw_fp,
    )


def verify_collection_info_contract(
    info: models.CollectionInfo,
    *,
    collection_name: str,
    expected_dense_dim: int,
) -> None:
    """Assert live Qdrant CollectionInfo satisfies ADR-001 tiered multitenancy invariants."""
    hnsw = info.config.hnsw_config
    if hnsw.m != REQUIRED_HNSW_M or hnsw.payload_m != REQUIRED_HNSW_PAYLOAD_M:
        msg = (
            f"Collection {collection_name!r} HNSW mismatch: expected "
            f"(m={REQUIRED_HNSW_M}, payload_m={REQUIRED_HNSW_PAYLOAD_M}), "
            f"got (m={hnsw.m}, payload_m={hnsw.payload_m})."
        )
        raise VectorStoreContractError(msg)

    vectors_cfg = info.config.params.vectors
    if not isinstance(vectors_cfg, Mapping) or DENSE_VECTOR_NAME not in vectors_cfg:
        msg = f"Collection {collection_name!r} missing named vector {DENSE_VECTOR_NAME!r}."
        raise VectorStoreContractError(msg)
    dense_params = vectors_cfg[DENSE_VECTOR_NAME]
    if dense_params.size != expected_dense_dim or dense_params.distance != models.Distance.COSINE:
        msg = (
            f"Collection {collection_name!r} dense vector mismatch: expected "
            f"(size={expected_dense_dim}, distance=Cosine), "
            f"got (size={dense_params.size}, distance={dense_params.distance})."
        )
        raise VectorStoreContractError(msg)

    sparse_cfg = info.config.params.sparse_vectors
    if not isinstance(sparse_cfg, Mapping) or SPARSE_VECTOR_NAME not in sparse_cfg:
        msg = f"Collection {collection_name!r} missing named sparse vector {SPARSE_VECTOR_NAME!r}."
        raise VectorStoreContractError(msg)
    sparse_params = sparse_cfg[SPARSE_VECTOR_NAME]
    if sparse_params.modifier != models.Modifier.IDF:
        msg = (
            f"Collection {collection_name!r} sparse vector {SPARSE_VECTOR_NAME!r} must use "
            f"Modifier.IDF, got {sparse_params.modifier!r}."
        )
        raise VectorStoreContractError(msg)

    schema = info.payload_schema or {}
    required_types: dict[str, models.PayloadSchemaType] = {
        "tenant_id": models.PayloadSchemaType.KEYWORD,
        "document_id": models.PayloadSchemaType.KEYWORD,
        "version_id": models.PayloadSchemaType.KEYWORD,
        "is_active": models.PayloadSchemaType.BOOL,
        "chunk_type": models.PayloadSchemaType.KEYWORD,
    }
    for field_name, expected_type in required_types.items():
        field_info = schema.get(field_name)
        if field_info is None or field_info.data_type != expected_type:
            msg = (
                f"Collection {collection_name!r} missing required payload index "
                f"{field_name!r} ({expected_type})."
            )
            raise VectorStoreContractError(msg)

    tenant_params = schema["tenant_id"].params
    is_tenant_flag = getattr(tenant_params, "is_tenant", None)
    if is_tenant_flag is not True:
        msg = (
            f"Collection {collection_name!r} payload index 'tenant_id' must enforce "
            f"is_tenant=True (got {is_tenant_flag!r})."
        )
        raise VectorStoreContractError(msg)


class QdrantHybridStore:
    """Async Qdrant tiered multitenancy store enforcing pre-upsert indexes and metadata payloads."""

    def __init__(
        self,
        *,
        client: AsyncQdrantClient,
        embedder: HybridEmbedder | None,
        collection_name: str,
        owns_client: bool = True,
        settings: QdrantSettings | None = None,
    ) -> None:
        cleaned_name = collection_name.strip()
        if not cleaned_name:
            raise ValueError("collection_name must be non-empty.")
        self._client = client
        self._embedder = embedder
        self._settings = settings
        self._collection_name = cleaned_name
        self._owns_client = owns_client
        self._verified = False
        self._init_lock = asyncio.Lock()

    @classmethod
    def from_settings(
        cls,
        settings: QdrantSettings | None = None,
        *,
        embedder: HybridEmbedder | None = None,
        collection_name_override: str | None = None,
    ) -> QdrantHybridStore:
        """Construct an event-loop-bound QdrantHybridStore from validated QdrantSettings."""
        active = settings or get_qdrant_settings()
        parsed = urlsplit(active.qdrant_url)
        is_local_loopback = active.environment in {"local", "test"} and parsed.hostname in {
            "127.0.0.1",
            "localhost",
            "::1",
        }
        with warnings.catch_warnings():
            if is_local_loopback:
                warnings.filterwarnings(
                    "ignore",
                    message="Api key is used with an insecure connection.",
                    category=UserWarning,
                )
            client = AsyncQdrantClient(
                url=active.qdrant_url,
                api_key=active.qdrant_api_key.get_secret_value(),
                timeout=max(1, math.ceil(active.qdrant_timeout_seconds)),
                prefer_grpc=False,
                check_compatibility=False,
            )
        return cls(
            client=client,
            embedder=embedder,
            collection_name=collection_name_override or active.qdrant_collection_name,
            owns_client=True,
            settings=active,
        )

    @property
    def collection_name(self) -> str:
        """Configured Qdrant collection name."""
        return self._collection_name

    @property
    def embedder(self) -> HybridEmbedder:
        """Bound hybrid Dense + Sparse embedder (lazily initialized on first vector op)."""
        if self._embedder is None:
            self._embedder = FastEmbedHybridEmbedder.from_settings(self._settings)
        return self._embedder

    @property
    def client(self) -> AsyncQdrantClient:
        """Underlying AsyncQdrantClient."""
        return self._client

    async def aclose(self) -> None:
        """Close owned AsyncQdrantClient cleanly."""
        if self._owns_client:
            await self._client.close()

    async def __aenter__(self) -> QdrantHybridStore:
        return self

    async def __aexit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc: BaseException | None,
        _tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def _verify_server_version(self) -> None:
        version_info = await self._client.info()
        verify_qdrant_server_version(version_info.version)

    async def ensure_and_verify_collection(self) -> None:
        """Idempotently provision collection + pre-upsert indexes and verify ADR-001 contract."""
        if self._verified:
            return
        async with self._init_lock:
            if self._verified:
                return

            await self._verify_server_version()
            dense_dim = self.embedder.dense_dim

            exists = await self._client.collection_exists(self._collection_name)
            if not exists:
                await self._client.create_collection(
                    collection_name=self._collection_name,
                    vectors_config={
                        DENSE_VECTOR_NAME: models.VectorParams(
                            size=dense_dim,
                            distance=models.Distance.COSINE,
                            on_disk=False,
                        ),
                    },
                    sparse_vectors_config={
                        SPARSE_VECTOR_NAME: models.SparseVectorParams(
                            modifier=models.Modifier.IDF,
                        ),
                    },
                    hnsw_config=models.HnswConfigDiff(
                        m=REQUIRED_HNSW_M,
                        payload_m=REQUIRED_HNSW_PAYLOAD_M,
                        ef_construct=100,
                    ),
                )
                # MUST create tenant_id (is_tenant=True) index strictly before any point upsert
                await self._client.create_payload_index(
                    collection_name=self._collection_name,
                    field_name="tenant_id",
                    field_schema=models.KeywordIndexParams(
                        type=models.KeywordIndexType.KEYWORD,
                        is_tenant=True,
                    ),
                    wait=True,
                )
                for kw_field in ("document_id", "version_id", "chunk_type"):
                    await self._client.create_payload_index(
                        collection_name=self._collection_name,
                        field_name=kw_field,
                        field_schema=models.PayloadSchemaType.KEYWORD,
                        wait=True,
                    )
                await self._client.create_payload_index(
                    collection_name=self._collection_name,
                    field_name="is_active",
                    field_schema=models.PayloadSchemaType.BOOL,
                    wait=True,
                )

            info = await self._client.get_collection(self._collection_name)
            verify_collection_info_contract(
                info,
                collection_name=self._collection_name,
                expected_dense_dim=dense_dim,
            )
            self._verified = True

    async def _fetch_intra_tenant_reusable_vectors(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        fingerprints: frozenset[str],
    ) -> dict[str, HybridVector]:
        """Fetch existing vectors strictly within (tenant_id, document_id) for unchanged chunks."""
        if not fingerprints:
            return {}
        expected_dense_dim = self.embedder.dense_dim

        doc_filter = models.Filter(
            must=[
                models.FieldCondition(
                    key="tenant_id",
                    match=models.MatchValue(value=str(tenant_id)),
                ),
                models.FieldCondition(
                    key="document_id",
                    match=models.MatchValue(value=str(document_id)),
                ),
                models.FieldCondition(
                    key="chunk_type",
                    match=models.MatchValue(value="child"),
                ),
            ]
        )

        reusable: dict[str, HybridVector] = {}
        offset: int | str | UUID | None = None
        while True:
            records, next_offset = await self._client.scroll(
                collection_name=self._collection_name,
                scroll_filter=doc_filter,
                limit=128,
                offset=offset,
                with_payload=True,
                with_vectors=True,
            )
            for rec in records:
                payload = rec.payload
                if not isinstance(payload, Mapping):
                    continue
                # Defense-in-depth intra-tenant verification: never reuse across tenants
                if payload.get("tenant_id") != str(tenant_id) or payload.get("document_id") != str(
                    document_id
                ):
                    continue
                fp = payload.get("chunk_fingerprint")
                if not isinstance(fp, str) or fp not in fingerprints or fp in reusable:
                    continue
                vec_map = rec.vector
                if not isinstance(vec_map, Mapping):
                    continue
                raw_dense = vec_map.get(DENSE_VECTOR_NAME)
                raw_sparse = vec_map.get(SPARSE_VECTOR_NAME)
                if not isinstance(raw_dense, list) or not isinstance(
                    raw_sparse, models.SparseVector
                ):
                    continue
                dense_floats = [float(v) for v in raw_dense if isinstance(v, (int, float))]
                if len(dense_floats) != len(raw_dense) or len(dense_floats) != expected_dense_dim:
                    continue
                dense_tuple = tuple(dense_floats)
                reusable[fp] = HybridVector(
                    dense=dense_tuple,
                    sparse=SparseEmbeddingVector(
                        indices=tuple(int(i) for i in raw_sparse.indices),
                        values=tuple(float(v) for v in raw_sparse.values),
                    ),
                )
            if next_offset is None or len(reusable) >= len(fingerprints):
                break
            offset = next_offset
        return reusable

    async def stage_inactive_version_children(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        version_id: UUID,
        children: Sequence[ChildChunkForIndexing],
        reusable_fingerprints: frozenset[str] = frozenset(),
        batch_size: int = 64,
        staging_token: str | None = None,
    ) -> tuple[str, ...]:
        """Out-of-tx: embed/reuse intra-tenant vectors; stage run-unique inactive points."""
        checked_tid = _require_non_nil_uuid(tenant_id, field_name="tenant_id")
        checked_did = _require_non_nil_uuid(document_id, field_name="document_id")
        checked_vid = _require_non_nil_uuid(version_id, field_name="version_id")
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1.")
        active_token = (staging_token or uuid4().hex).strip()
        if not active_token or "\x00" in active_token:
            raise ValueError("staging_token must be a non-empty string without null bytes.")

        await self.ensure_and_verify_collection()
        if not children:
            return ()

        for item in children:
            if (
                item.tenant_id != checked_tid
                or item.document_id != checked_did
                or item.version_id != checked_vid
            ):
                raise VectorStoreError(
                    "ChildChunkForIndexing coordinates mismatched staging batch arguments."
                )

        reused_by_fp = await self._fetch_intra_tenant_reusable_vectors(
            tenant_id=checked_tid,
            document_id=checked_did,
            fingerprints=reusable_fingerprints,
        )

        vectors_by_pos: dict[int, HybridVector] = {}
        missing_positions: list[int] = []
        texts_to_embed: list[str] = []

        for pos, item in enumerate(children):
            cached_vec = (
                reused_by_fp.get(item.chunk_fingerprint)
                if item.chunk_fingerprint in reusable_fingerprints
                else None
            )
            if cached_vec is not None:
                vectors_by_pos[pos] = cached_vec
            else:
                missing_positions.append(pos)
                texts_to_embed.append(item.embed_text)

        if texts_to_embed:
            computed = await asyncio.to_thread(self.embedder.embed_documents, texts_to_embed)
            for pos, vec in zip(missing_positions, computed, strict=True):
                vectors_by_pos[pos] = vec

        points: list[models.PointStruct] = []
        staged_ids: list[str] = []
        for pos, item in enumerate(children):
            vec = vectors_by_pos[pos]
            payload = build_child_point_payload(item, is_active=False)
            point_id = str(
                compute_staged_point_id(
                    tenant_id=checked_tid,
                    document_id=checked_did,
                    version_id=checked_vid,
                    staging_token=active_token,
                    chunk_id=item.chunk_id,
                )
            )
            staged_ids.append(point_id)
            points.append(
                models.PointStruct(
                    id=point_id,
                    vector={
                        DENSE_VECTOR_NAME: list(vec.dense),
                        SPARSE_VECTOR_NAME: models.SparseVector(
                            indices=list(vec.sparse.indices),
                            values=list(vec.sparse.values),
                        ),
                    },
                    payload=payload,
                )
            )

        for start in range(0, len(points), batch_size):
            await self._client.upsert(
                collection_name=self._collection_name,
                points=points[start : start + batch_size],
                wait=True,
            )
        return tuple(staged_ids)

    async def activate_version_and_prune(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        active_version_id: UUID,
        staged_point_ids: Sequence[str] = (),
        timeout_seconds: float = 3.0,
    ) -> None:
        """Bounded (<= 3.0s) atomic batch cutover activating staged_point_ids & pruning active."""
        checked_tid = _require_non_nil_uuid(tenant_id, field_name="tenant_id")
        checked_did = _require_non_nil_uuid(document_id, field_name="document_id")
        checked_vid = _require_non_nil_uuid(active_version_id, field_name="active_version_id")
        if timeout_seconds <= 0.0 or timeout_seconds > 3.0:
            raise ValueError("timeout_seconds must be in (0.0, 3.0] for locked version cutover.")

        normalized_point_ids: list[int | str | UUID] = []
        for raw_pid in staged_point_ids:
            checked_pid = _require_non_nil_uuid(UUID(str(raw_pid)), field_name="staged_point_ids[]")
            normalized_point_ids.append(str(checked_pid))

        await self.ensure_and_verify_collection()

        ops: list[models.UpdateOperation] = []
        if normalized_point_ids:
            ops.append(
                models.SetPayloadOperation(
                    set_payload=models.SetPayload(
                        payload={"is_active": True},
                        points=normalized_point_ids,
                    )
                )
            )
            # Prune strictly previously-active points (never touch concurrent writers' dark points)
            prune_filter = models.Filter(
                must=[
                    models.FieldCondition(
                        key="tenant_id",
                        match=models.MatchValue(value=str(checked_tid)),
                    ),
                    models.FieldCondition(
                        key="document_id",
                        match=models.MatchValue(value=str(checked_did)),
                    ),
                    models.FieldCondition(
                        key="is_active",
                        match=models.MatchValue(value=True),
                    ),
                ],
                must_not=[
                    models.HasIdCondition(has_id=normalized_point_ids),
                ],
            )
            ops.append(
                models.DeleteOperation(
                    delete=models.FilterSelector(filter=prune_filter),
                )
            )
        else:
            # Zero-child version or legacy fallback: prune previously active non-V_new points only
            prune_filter = models.Filter(
                must=[
                    models.FieldCondition(
                        key="tenant_id",
                        match=models.MatchValue(value=str(checked_tid)),
                    ),
                    models.FieldCondition(
                        key="document_id",
                        match=models.MatchValue(value=str(checked_did)),
                    ),
                    models.FieldCondition(
                        key="is_active",
                        match=models.MatchValue(value=True),
                    ),
                ],
                must_not=[
                    models.FieldCondition(
                        key="version_id",
                        match=models.MatchValue(value=str(checked_vid)),
                    ),
                ],
            )
            ops.append(
                models.DeleteOperation(
                    delete=models.FilterSelector(filter=prune_filter),
                )
            )

        await asyncio.wait_for(
            self._client.batch_update_points(
                collection_name=self._collection_name,
                update_operations=ops,
                wait=True,
                timeout=max(1, math.ceil(timeout_seconds)),
            ),
            timeout=timeout_seconds,
        )

    async def delete_staged_points(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        point_ids: Sequence[str],
    ) -> None:
        """Delete strictly this run's own staged_point_ids within (tenant_id, document_id)."""
        checked_tid = _require_non_nil_uuid(tenant_id, field_name="tenant_id")
        checked_did = _require_non_nil_uuid(document_id, field_name="document_id")
        if not point_ids:
            return
        normalized_ids: list[int | str | UUID] = [
            str(_require_non_nil_uuid(UUID(str(pid)), field_name="point_ids[]"))
            for pid in point_ids
        ]
        await self.ensure_and_verify_collection()
        await self._client.delete(
            collection_name=self._collection_name,
            points_selector=models.FilterSelector(
                filter=models.Filter(
                    must=[
                        models.FieldCondition(
                            key="tenant_id",
                            match=models.MatchValue(value=str(checked_tid)),
                        ),
                        models.FieldCondition(
                            key="document_id",
                            match=models.MatchValue(value=str(checked_did)),
                        ),
                        models.HasIdCondition(has_id=normalized_ids),
                    ]
                )
            ),
            wait=True,
        )

    async def delete_version_points(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        version_id: UUID,
    ) -> None:
        """Delete all points for a specific (tenant_id, document_id, version_id) idempotently."""
        checked_tid = _require_non_nil_uuid(tenant_id, field_name="tenant_id")
        checked_did = _require_non_nil_uuid(document_id, field_name="document_id")
        checked_vid = _require_non_nil_uuid(version_id, field_name="version_id")
        await self.ensure_and_verify_collection()
        await self._client.delete(
            collection_name=self._collection_name,
            points_selector=models.FilterSelector(
                filter=models.Filter(
                    must=[
                        models.FieldCondition(
                            key="tenant_id",
                            match=models.MatchValue(value=str(checked_tid)),
                        ),
                        models.FieldCondition(
                            key="document_id",
                            match=models.MatchValue(value=str(checked_did)),
                        ),
                        models.FieldCondition(
                            key="version_id",
                            match=models.MatchValue(value=str(checked_vid)),
                        ),
                    ]
                )
            ),
            wait=True,
        )

    async def delete_document_points(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
    ) -> None:
        """Hard-delete all Qdrant points across all versions for (tenant_id, document_id)."""
        checked_tid = _require_non_nil_uuid(tenant_id, field_name="tenant_id")
        checked_did = _require_non_nil_uuid(document_id, field_name="document_id")
        if not self._verified:
            await self._verify_server_version()
            if not await self._client.collection_exists(self._collection_name):
                return
        await self._client.delete(
            collection_name=self._collection_name,
            points_selector=models.FilterSelector(
                filter=models.Filter(
                    must=[
                        models.FieldCondition(
                            key="tenant_id",
                            match=models.MatchValue(value=str(checked_tid)),
                        ),
                        models.FieldCondition(
                            key="document_id",
                            match=models.MatchValue(value=str(checked_did)),
                        ),
                    ]
                )
            ),
            wait=True,
        )

    async def search_hybrid_rrf(
        self,
        *,
        tenant_id: UUID,
        query_text: str,
        limit: int = 50,
        query_vector: HybridVector | None = None,
    ) -> HybridSearchRawResult:
        """Execute tenant-filtered Dense + Sparse RRF search returning validated metadata only."""
        checked_tid = _require_non_nil_uuid(tenant_id, field_name="tenant_id")
        if isinstance(limit, bool) or limit < 1 or limit > 100:
            raise ValueError("limit must be an integer between 1 and 100.")

        await self.ensure_and_verify_collection()
        if query_vector is not None:
            if not isinstance(query_vector, HybridVector):
                raise TypeError("query_vector must be a HybridVector instance.")
            expected_dim = self.embedder.dense_dim
            if len(query_vector.dense) != expected_dim:
                msg = (
                    f"Pre-computed query_vector dense dim ({len(query_vector.dense)}) "
                    f"mismatched embedder dense_dim ({expected_dim})."
                )
                raise ValueError(msg)
            q_vec = query_vector
        else:
            q_vec = await asyncio.to_thread(self.embedder.embed_query, query_text)

        tenant_filter = models.Filter(
            must=[
                models.FieldCondition(
                    key="tenant_id",
                    match=models.MatchValue(value=str(checked_tid)),
                ),
                models.FieldCondition(
                    key="is_active",
                    match=models.MatchValue(value=True),
                ),
                models.FieldCondition(
                    key="chunk_type",
                    match=models.MatchValue(value="child"),
                ),
            ]
        )

        prefetches: list[models.Prefetch] = [
            models.Prefetch(
                query=list(q_vec.dense),
                using=DENSE_VECTOR_NAME,
                filter=tenant_filter,
                limit=limit,
            ),
        ]
        if q_vec.sparse.indices:
            prefetches.append(
                models.Prefetch(
                    query=models.SparseVector(
                        indices=list(q_vec.sparse.indices),
                        values=list(q_vec.sparse.values),
                    ),
                    using=SPARSE_VECTOR_NAME,
                    filter=tenant_filter,
                    limit=limit,
                )
            )

        response = await self._client.query_points(
            collection_name=self._collection_name,
            prefetch=prefetches,
            query=models.FusionQuery(fusion=models.Fusion.RRF),
            query_filter=tenant_filter,
            limit=limit,
            with_payload=True,
            with_vectors=False,
        )

        validated: list[ScoredPointMetadata] = []
        malformed_count = 0
        for sp in response.points:
            parsed = parse_and_validate_scored_point(sp, expected_tenant_id=checked_tid)
            if parsed is None:
                malformed_count += 1
            else:
                validated.append(parsed)

        return HybridSearchRawResult(
            candidates=tuple(validated),
            malformed_dropped_count=malformed_count,
        )


class EphemeralQdrantVectorIndexer:
    """Event-loop-safe VectorIndexer opening/closing QdrantHybridStore per worker step."""

    def __init__(
        self,
        *,
        settings: QdrantSettings | None = None,
        embedder: HybridEmbedder | None = None,
        collection_name_override: str | None = None,
    ) -> None:
        self._settings = settings
        self._embedder = embedder
        self._collection_override = collection_name_override

    def _get_or_init_embedder(self) -> HybridEmbedder:
        if self._embedder is None:
            self._embedder = FastEmbedHybridEmbedder.from_settings(self._settings)
        return self._embedder

    def _open_store(self, *, require_embedder: bool = True) -> QdrantHybridStore:
        embedder = self._get_or_init_embedder() if require_embedder else self._embedder
        return QdrantHybridStore.from_settings(
            self._settings,
            embedder=embedder,
            collection_name_override=self._collection_override,
        )

    async def stage_inactive_version_children(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        version_id: UUID,
        children: Sequence[ChildChunkForIndexing],
        reusable_fingerprints: frozenset[str] = frozenset(),
        batch_size: int = 64,
        staging_token: str | None = None,
    ) -> tuple[str, ...]:
        async with self._open_store(require_embedder=True) as store:
            return await store.stage_inactive_version_children(
                tenant_id=tenant_id,
                document_id=document_id,
                version_id=version_id,
                children=children,
                reusable_fingerprints=reusable_fingerprints,
                batch_size=batch_size,
                staging_token=staging_token,
            )

    async def activate_version_and_prune(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        active_version_id: UUID,
        staged_point_ids: Sequence[str] = (),
        timeout_seconds: float = 3.0,
    ) -> None:
        async with self._open_store(require_embedder=True) as store:
            await store.activate_version_and_prune(
                tenant_id=tenant_id,
                document_id=document_id,
                active_version_id=active_version_id,
                staged_point_ids=staged_point_ids,
                timeout_seconds=timeout_seconds,
            )

    async def delete_staged_points(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        point_ids: Sequence[str],
    ) -> None:
        async with self._open_store(require_embedder=False) as store:
            await store.delete_staged_points(
                tenant_id=tenant_id,
                document_id=document_id,
                point_ids=point_ids,
            )

    async def delete_version_points(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        version_id: UUID,
    ) -> None:
        async with self._open_store(require_embedder=False) as store:
            await store.delete_version_points(
                tenant_id=tenant_id,
                document_id=document_id,
                version_id=version_id,
            )

    async def delete_document_points(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
    ) -> None:
        async with self._open_store(require_embedder=False) as store:
            await store.delete_document_points(
                tenant_id=tenant_id,
                document_id=document_id,
            )
