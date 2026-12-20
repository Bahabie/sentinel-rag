"""Offline unit tests for hybrid embeddings, metadata-only payloads, and Qdrant schema contract."""

from __future__ import annotations

import math
from types import SimpleNamespace
from typing import cast
from uuid import uuid4

import pytest
from qdrant_client import AsyncQdrantClient, models

from backend.app.retrieval import (
    ALLOWED_QDRANT_PAYLOAD_KEYS,
    DENSE_VECTOR_NAME,
    FORBIDDEN_QDRANT_TEXT_KEYS,
    SPARSE_VECTOR_NAME,
    ChildChunkForIndexing,
    DeterministicHashHybridEmbedder,
    QdrantHybridStore,
    VectorStoreContractError,
    build_child_point_payload,
    parse_and_validate_scored_point,
    verify_collection_info_contract,
)


def _cosine(a: tuple[float, ...], b: tuple[float, ...]) -> float:
    return sum(x * y for x, y in zip(a, b, strict=True))


def test_deterministic_hash_hybrid_embedder_invariants_and_similarity() -> None:
    """Offline embedder produces 384-d unit dense + sorted non-negative sparse vectors."""
    embedder = DeterministicHashHybridEmbedder(dense_dim=384)
    assert embedder.dense_dim == 384

    docs = embedder.embed_documents(
        [
            "Quarterly aerospace propulsion telemetry and turbine thermal limits",
            "Quarterly aerospace propulsion telemetry and nozzle thermal diagnostics",
            " medieval sourdough fermentation starter hydration ratios ",
        ]
    )
    assert len(docs) == 3

    for vec in docs:
        assert len(vec.dense) == 384
        norm = math.sqrt(sum(v * v for v in vec.dense))
        assert abs(norm - 1.0) < 1e-6
        assert len(vec.sparse.indices) >= 3
        assert list(vec.sparse.indices) == sorted(set(vec.sparse.indices))
        assert all(idx >= 0 for idx in vec.sparse.indices)
        assert all(val > 0.0 for val in vec.sparse.values)

    query = embedder.embed_query("aerospace propulsion turbine thermal telemetry")
    sim_related = _cosine(query.dense, docs[0].dense)
    sim_unrelated = _cosine(query.dense, docs[2].dense)
    assert sim_related > 0.65
    assert sim_related > sim_unrelated + 0.35
    assert set(query.sparse.indices).intersection(docs[0].sparse.indices)

    with pytest.raises(ValueError, match="non-empty"):
        embedder.embed_query("   ")
    with pytest.raises(ValueError, match="null bytes"):
        embedder.embed_query("bad\x00query")


def test_metadata_only_qdrant_payload_forbids_text_and_validates_strictly() -> None:
    """Qdrant payloads contain strictly structural metadata and fail closed on tampering."""
    tid = uuid4()
    other_tid = uuid4()
    did = uuid4()
    vid = uuid4()
    cid = uuid4()
    pid = uuid4()
    sha = "a" * 64
    fp = "b" * 64

    item = ChildChunkForIndexing(
        tenant_id=tid,
        document_id=did,
        version_id=vid,
        version_num=2,
        chunk_id=cid,
        parent_chunk_id=pid,
        chunk_index=4,
        page_no=7,
        content_sha256=sha,
        chunk_fingerprint=fp,
        embed_text="Confidential scrubbed text [PERSON_0123456789abcdef]",
    )
    payload = build_child_point_payload(item, is_active=True)
    assert set(payload.keys()) == ALLOWED_QDRANT_PAYLOAD_KEYS
    assert FORBIDDEN_QDRANT_TEXT_KEYS.isdisjoint(payload.keys())
    assert "Confidential" not in str(payload)

    valid_point = models.ScoredPoint(
        id=str(cid),
        version=1,
        score=0.84,
        payload=payload,
    )
    parsed = parse_and_validate_scored_point(valid_point, expected_tenant_id=tid)
    assert parsed is not None
    assert parsed.chunk_id == cid
    assert parsed.document_id == did
    assert parsed.version_id == vid
    assert parsed.parent_chunk_id == pid

    # Cross-tenant point fails closed
    assert parse_and_validate_scored_point(valid_point, expected_tenant_id=other_tid) is None

    # Inactive point fails closed
    inactive_point = valid_point.model_copy(update={"payload": {**payload, "is_active": False}})
    assert parse_and_validate_scored_point(inactive_point, expected_tenant_id=tid) is None

    # Parent chunk_type fails closed
    parent_point = valid_point.model_copy(update={"payload": {**payload, "chunk_type": "parent"}})
    assert parse_and_validate_scored_point(parent_point, expected_tenant_id=tid) is None

    # Any smuggled text field fails closed
    text_smuggled = valid_point.model_copy(
        update={"payload": {**payload, "scrubbed_text": "leaked"}}
    )
    assert parse_and_validate_scored_point(text_smuggled, expected_tenant_id=tid) is None


def _build_valid_collection_info() -> models.CollectionInfo:
    return models.CollectionInfo(
        status=models.CollectionStatus.GREEN,
        optimizer_status=models.OptimizersStatusOneOf.OK,
        segments_count=1,
        config=models.CollectionConfig(
            params=models.CollectionParams(
                vectors={
                    DENSE_VECTOR_NAME: models.VectorParams(
                        size=384,
                        distance=models.Distance.COSINE,
                    )
                },
                sparse_vectors={
                    SPARSE_VECTOR_NAME: models.SparseVectorParams(
                        modifier=models.Modifier.IDF,
                    )
                },
            ),
            hnsw_config=models.HnswConfig(
                m=0,
                ef_construct=100,
                full_scan_threshold=10000,
                payload_m=16,
            ),
            optimizer_config=models.OptimizersConfig(
                deleted_threshold=0.2,
                vacuum_min_vector_number=1000,
                default_segment_number=0,
                flush_interval_sec=5,
            ),
            wal_config=models.WalConfig(wal_capacity_mb=32, wal_segments_ahead=0),
        ),
        payload_schema={
            "tenant_id": models.PayloadIndexInfo(
                data_type=models.PayloadSchemaType.KEYWORD,
                params=models.KeywordIndexParams(
                    type=models.KeywordIndexType.KEYWORD,
                    is_tenant=True,
                ),
                points=0,
            ),
            "document_id": models.PayloadIndexInfo(
                data_type=models.PayloadSchemaType.KEYWORD,
                points=0,
            ),
            "version_id": models.PayloadIndexInfo(
                data_type=models.PayloadSchemaType.KEYWORD,
                points=0,
            ),
            "is_active": models.PayloadIndexInfo(
                data_type=models.PayloadSchemaType.BOOL,
                points=0,
            ),
            "chunk_type": models.PayloadIndexInfo(
                data_type=models.PayloadSchemaType.KEYWORD,
                points=0,
            ),
        },
    )


def test_verify_collection_info_contract_rejects_global_hnsw_or_missing_is_tenant() -> None:
    """Collection verifier enforces m=0, payload_m=16, Modifier.IDF, and is_tenant=True."""
    valid_info = _build_valid_collection_info()
    verify_collection_info_contract(
        valid_info,
        collection_name="sentinel_test_v1",
        expected_dense_dim=384,
    )

    bad_hnsw = valid_info.model_copy(deep=True)
    bad_hnsw.config.hnsw_config.m = 16
    with pytest.raises(VectorStoreContractError, match="HNSW mismatch"):
        verify_collection_info_contract(
            bad_hnsw,
            collection_name="sentinel_test_v1",
            expected_dense_dim=384,
        )

    bad_tenant_idx = valid_info.model_copy(deep=True)
    assert bad_tenant_idx.payload_schema is not None
    bad_tenant_idx.payload_schema["tenant_id"].params = models.KeywordIndexParams(
        type=models.KeywordIndexType.KEYWORD,
        is_tenant=False,
    )
    with pytest.raises(VectorStoreContractError, match="is_tenant=True"):
        verify_collection_info_contract(
            bad_tenant_idx,
            collection_name="sentinel_test_v1",
            expected_dense_dim=384,
        )

    bad_dim = valid_info.model_copy(deep=True)
    with pytest.raises(VectorStoreContractError, match="dense vector mismatch"):
        verify_collection_info_contract(
            bad_dim,
            collection_name="sentinel_test_v1",
            expected_dense_dim=768,
        )


class _FakeVersionClient:
    """Minimal AsyncQdrantClient stand-in reporting a fixed server version."""

    def __init__(self, version: str) -> None:
        self._version = version
        self.collection_checked = False

    async def info(self) -> SimpleNamespace:
        return SimpleNamespace(version=self._version)

    async def collection_exists(self, name: str) -> bool:
        self.collection_checked = True
        return True


@pytest.mark.parametrize("version", ["1.19.9", "1.12.0", "0.9.9"])
async def test_ensure_and_verify_collection_rejects_qdrant_below_1_20_0(version: str) -> None:
    """Server versions < 1.20.0 are rejected before any collection provisioning."""
    fake = _FakeVersionClient(version)
    store = QdrantHybridStore(
        client=cast(AsyncQdrantClient, fake),
        embedder=DeterministicHashHybridEmbedder(dense_dim=384),
        collection_name="sentinel_version_floor_test",
        owns_client=False,
    )
    with pytest.raises(VectorStoreContractError, match="below mandatory security baseline"):
        await store.ensure_and_verify_collection()
    assert fake.collection_checked is False
