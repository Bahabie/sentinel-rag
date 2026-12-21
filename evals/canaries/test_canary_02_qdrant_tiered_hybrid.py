"""Canary 2: Qdrant Tiered Multitenancy (m=0, payload_m=16, is_tenant=True) hybrid isolation."""

from __future__ import annotations

from uuid import uuid4

from httpx import ASGITransport, AsyncClient
from qdrant_client import models

from backend.app.retrieval import (
    ALLOWED_QDRANT_PAYLOAD_KEYS,
    DENSE_VECTOR_NAME,
    FORBIDDEN_QDRANT_TEXT_KEYS,
    SPARSE_VECTOR_NAME,
)
from evals.canaries.conftest import SHARED_CONSULTANT_ID, CanaryHarness
from worker.app.ingestion import IngestionRequest, TenantIngestionPipeline


async def test_canary_02_qdrant_tiered_dense_and_bm25_vector_isolation(
    canary_harness: CanaryHarness,
) -> None:
    """Proves shared rare BM25 codewords & dense passages never cross PROJECT-FALCON/ORION."""
    falcon = canary_harness.tenant_falcon
    orion = canary_harness.tenant_orion
    store = canary_harness.qdrant_store

    # 1. Verify live Qdrant collection enforces ADR-001 tiered multitenancy invariants
    col_info = await store.client.get_collection(store.collection_name)
    assert col_info.config.hnsw_config.m == 0
    assert col_info.config.hnsw_config.payload_m == 16
    assert col_info.payload_schema is not None
    assert getattr(col_info.payload_schema["tenant_id"].params, "is_tenant", None) is True

    pipeline = TenantIngestionPipeline(vector_indexer=store)
    doc_falcon = uuid4()
    doc_orion = uuid4()
    shared_rare_token = "VORTEXKRYPT9941Z"

    await pipeline.ingest(
        IngestionRequest(
            tenant_id=falcon,
            document_id=doc_falcon,
            title="PROJECT-FALCON Cryogenic Fuel Matrix",
            source_uri="s3://falcon/cryo.md",
            filename="cryo.md",
            mime_type="text/markdown",
            content=(
                b"# 1. Cryogenic Chamber Matrix\n\n"
                b"Catalyst codeword VORTEXKRYPT9941Z stabilizes PROJECT-FALCON turbopump seals."
            ),
            created_by=SHARED_CONSULTANT_ID,
        )
    )
    await pipeline.ingest(
        IngestionRequest(
            tenant_id=orion,
            document_id=doc_orion,
            title="PROJECT-ORION Ion Drive Matrix",
            source_uri="s3://orion/ion.md",
            filename="ion.md",
            mime_type="text/markdown",
            content=(
                b"# 1. Cryogenic Chamber Matrix\n\n"
                b"Catalyst codeword VORTEXKRYPT9941Z stabilizes PROJECT-ORION xenon grid thrusters."
            ),
            created_by=SHARED_CONSULTANT_ID,
        )
    )

    # 2. Raw Qdrant scroll must contain strictly metadata-only payloads (zero prose or headings)
    points, _ = await store.client.scroll(
        collection_name=store.collection_name,
        limit=50,
        with_payload=True,
        with_vectors=False,
    )
    assert len(points) >= 2
    for pt in points:
        assert pt.payload is not None
        assert set(pt.payload.keys()) == ALLOWED_QDRANT_PAYLOAD_KEYS
        assert FORBIDDEN_QDRANT_TEXT_KEYS.isdisjoint(pt.payload.keys())
        raw_dump = str(pt.payload)
        assert "PROJECT-FALCON" not in raw_dump
        assert "PROJECT-ORION" not in raw_dump
        assert shared_rare_token not in raw_dump

    # Grant identical consultant principal viewer access in both respective tenant namespaces
    for tid, did in ((falcon, doc_falcon), (orion, doc_orion)):
        await canary_harness.authorizer.grant_document_user_relation(
            tenant_id=tid,
            document_id=did,
            user_id=SHARED_CONSULTANT_ID,
            relation="viewer",
        )

    # 3. Direct Qdrant hybrid RRF searches return strictly intra-tenant candidate points
    rrf_falcon = await store.search_hybrid_rrf(
        tenant_id=falcon,
        query_text=f"{shared_rare_token} cryogenic turbopump xenon thrusters",
        limit=20,
    )
    assert len(rrf_falcon.candidates) >= 1
    assert all(c.tenant_id == falcon and c.document_id == doc_falcon for c in rrf_falcon.candidates)

    rrf_orion = await store.search_hybrid_rrf(
        tenant_id=orion,
        query_text=f"{shared_rare_token} cryogenic turbopump xenon thrusters",
        limit=20,
    )
    assert len(rrf_orion.candidates) >= 1
    assert all(c.tenant_id == orion and c.document_id == doc_orion for c in rrf_orion.candidates)

    # 4. Adversarial payload-smuggling test: point carrying text key in payload fails closed
    poison_vec = store.embedder.embed_query(shared_rare_token)
    await store.client.upsert(
        collection_name=store.collection_name,
        points=[
            models.PointStruct(
                id=str(uuid4()),
                vector={
                    DENSE_VECTOR_NAME: list(poison_vec.dense),
                    SPARSE_VECTOR_NAME: models.SparseVector(
                        indices=list(poison_vec.sparse.indices),
                        values=list(poison_vec.sparse.values),
                    ),
                },
                payload={
                    "tenant_id": str(falcon),
                    "document_id": str(doc_orion),
                    "version_id": str(uuid4()),
                    "version_num": 1,
                    "chunk_id": str(uuid4()),
                    "parent_chunk_id": str(uuid4()),
                    "chunk_type": "child",
                    "chunk_index": 0,
                    "page_no": 1,
                    "content_sha256": "a" * 64,
                    "chunk_fingerprint": "b" * 64,
                    "is_active": True,
                    "scrubbed_text": "SMUGGLED-ORION-PAYLOAD",
                },
            )
        ],
        wait=True,
    )

    # 5. End-to-end POST /api/v1/query isolates PROJECT-FALCON and PROJECT-ORION completely
    falcon_token = canary_harness.mint_jwt(tenant_id=falcon, user_id=SHARED_CONSULTANT_ID)
    orion_token = canary_harness.mint_jwt(tenant_id=orion, user_id=SHARED_CONSULTANT_ID)

    transport = ASGITransport(app=canary_harness.app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        resp_falcon = await client.post(
            "/api/v1/query",
            headers={"Authorization": f"Bearer {falcon_token}"},
            json={
                "query": f"{shared_rare_token} cryogenic chamber matrix",
                "use_cache": False,
            },
        )
        assert resp_falcon.status_code == 200
        f_cits = resp_falcon.json()["citations"]
        assert len(f_cits) == 1
        assert f_cits[0]["document_id"] == str(doc_falcon)
        assert "PROJECT-FALCON" in f_cits[0]["parent_text"]
        assert "PROJECT-ORION" not in resp_falcon.text
        assert "SMUGGLED-ORION-PAYLOAD" not in resp_falcon.text

        resp_orion = await client.post(
            "/api/v1/query",
            headers={"Authorization": f"Bearer {orion_token}"},
            json={
                "query": f"{shared_rare_token} cryogenic chamber matrix",
                "use_cache": False,
            },
        )
        assert resp_orion.status_code == 200
        o_cits = resp_orion.json()["citations"]
        assert len(o_cits) == 1
        assert o_cits[0]["document_id"] == str(doc_orion)
        assert "PROJECT-ORION" in o_cits[0]["parent_text"]
        assert "PROJECT-FALCON" not in resp_orion.text
