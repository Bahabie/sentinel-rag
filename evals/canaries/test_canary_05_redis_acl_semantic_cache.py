"""Canary 5: Redis Stack @acl_scope_hash semantic cache cross-tenant & post-revocation isolation."""

from __future__ import annotations

from collections.abc import Sequence
from uuid import uuid4

from httpx import ASGITransport, AsyncClient
from redis.asyncio import Redis

from backend.app.cache import AclScopeSnapshot, SemanticCacheService
from backend.app.cache.semantic_cache import SemanticCachePartitionKey
from backend.app.main import create_app
from backend.app.retrieval import GroundedQueryService
from backend.app.retrieval.expansion import ExpandedCitation
from evals.canaries.conftest import SHARED_CONSULTANT_ID, CanaryHarness
from worker.app.ingestion import IngestionRequest, TenantIngestionPipeline


class _ReadOnlySemanticCache(SemanticCacheService):
    """Real lookups against the shared Redis index, but writes are suppressed (cold probes)."""

    async def store(
        self,
        *,
        scope: AclScopeSnapshot,
        partition: SemanticCachePartitionKey,
        query_dense_vector: Sequence[float],
        citations: Sequence[ExpandedCitation],
    ) -> bool:
        return False


async def test_canary_05_redis_semantic_cache_cross_tenant_cross_acl_and_post_revocation(
    canary_harness: CanaryHarness,
) -> None:
    """Proves exact & paraphrased cache probes never cross tenants, ACL scopes, or revocations."""
    falcon = canary_harness.tenant_falcon
    orion = canary_harness.tenant_orion
    authorizer = canary_harness.authorizer

    pipeline = TenantIngestionPipeline(vector_indexer=canary_harness.qdrant_store)
    doc_falcon_public = uuid4()
    doc_falcon_exec_memo = uuid4()
    doc_falcon_mna = uuid4()
    doc_orion = uuid4()

    await pipeline.ingest(
        IngestionRequest(
            tenant_id=falcon,
            document_id=doc_falcon_public,
            title="PROJECT-FALCON Standard Gyroscope Guide",
            source_uri="s3://falcon/gyro-public.md",
            filename="gyro-public.md",
            mime_type="text/markdown",
            content=(
                b"# 1. Gyroscope Calibration\n\n"
                b"Standard quantum gyroscope drift stability calibration baseline v1."
            ),
            created_by=SHARED_CONSULTANT_ID,
        )
    )
    await pipeline.ingest(
        IngestionRequest(
            tenant_id=falcon,
            document_id=doc_falcon_exec_memo,
            title="PROJECT-FALCON Executive Telemetry Addendum",
            source_uri="s3://falcon/gyro-exec.md",
            filename="gyro-exec.md",
            mime_type="text/markdown",
            content=(
                b"# 1. Executive Telemetry\n\n"
                b"Executive quantum gyroscope drift stability calibration baseline metrics."
            ),
            created_by=SHARED_CONSULTANT_ID,
        )
    )
    await pipeline.ingest(
        IngestionRequest(
            tenant_id=falcon,
            document_id=doc_falcon_mna,
            title="PROJECT-FALCON Classified Acquisition Synergy",
            source_uri="s3://falcon/gyro-mna.md",
            filename="gyro-mna.md",
            mime_type="text/markdown",
            content=(
                b"# 1. Secret Valuation\n\n"
                b"FALCON-SECRET-VALUATION-950M quantum gyroscope drift stability calibration."
            ),
            created_by=SHARED_CONSULTANT_ID,
        )
    )
    await pipeline.ingest(
        IngestionRequest(
            tenant_id=orion,
            document_id=doc_orion,
            title="PROJECT-ORION Navigation Spec",
            source_uri="s3://orion/gyro-orion.md",
            filename="gyro-orion.md",
            mime_type="text/markdown",
            content=(
                b"# 1. Orion Gyroscope\n\n"
                b"PROJECT-ORION quantum gyroscope drift stability calibration parameters."
            ),
            created_by=SHARED_CONSULTANT_ID,
        )
    )

    # Executive CFO in PROJECT-FALCON gets {doc_falcon_public, doc_falcon_exec_memo, doc_falcon_mna}
    # Analyst Bob in PROJECT-FALCON gets {doc_falcon_public} ONLY
    # Dual-tenant consultant in PROJECT-ORION gets {doc_orion}
    for cfo_doc in (doc_falcon_public, doc_falcon_exec_memo, doc_falcon_mna):
        await authorizer.grant_document_user_relation(
            tenant_id=falcon,
            document_id=cfo_doc,
            user_id="cfo_falcon",
            relation="viewer",
        )
    await authorizer.grant_document_user_relation(
        tenant_id=falcon,
        document_id=doc_falcon_public,
        user_id="bob_analyst",
        relation="viewer",
    )
    await authorizer.grant_document_user_relation(
        tenant_id=orion,
        document_id=doc_orion,
        user_id=SHARED_CONSULTANT_ID,
        relation="viewer",
    )

    exact_q = "quantum gyroscope drift stability calibration baseline parameters"
    paraphrase_q = "quantum gyroscope drift stability calibration baseline overview"

    # Verify paraphrase cosine distance is well within semantic cache threshold (0.22)
    v_exact = canary_harness.embedder.embed_query(exact_q).dense
    v_para = canary_harness.embedder.embed_query(paraphrase_q).dense
    cos_dist = 1.0 - sum(a * b for a, b in zip(v_exact, v_para, strict=True))
    assert cos_dist < 0.20

    cfo_jwt = canary_harness.mint_jwt(tenant_id=falcon, user_id="cfo_falcon")
    bob_jwt = canary_harness.mint_jwt(tenant_id=falcon, user_id="bob_analyst")
    orion_jwt = canary_harness.mint_jwt(tenant_id=orion, user_id=SHARED_CONSULTANT_ID)

    transport = ASGITransport(app=canary_harness.app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. CFO warms Redis cache with exact_q, then hits cache on paraphrase_q (positive control)
        cfo_miss = await client.post(
            "/api/v1/query",
            headers={"Authorization": f"Bearer {cfo_jwt}"},
            json={"query": exact_q, "top_k": 10, "rerank_top_n": 5},
        )
        assert cfo_miss.status_code == 200
        assert cfo_miss.json()["cache_hit"] is False
        assert "FALCON-SECRET-VALUATION-950M" in cfo_miss.text
        cfo_scope_prefix_1 = cfo_miss.json()["acl_scope_hash_prefix"]

        cfo_para_hit = await client.post(
            "/api/v1/query",
            headers={"Authorization": f"Bearer {cfo_jwt}"},
            json={"query": paraphrase_q, "top_k": 10, "rerank_top_n": 5},
        )
        assert cfo_para_hit.status_code == 200
        assert cfo_para_hit.json()["cache_hit"] is True
        assert "FALCON-SECRET-VALUATION-950M" in cfo_para_hit.text

        # 2. Cold cross-tenant probes: PROJECT-ORION has written NOTHING yet, while the
        #    PROJECT-FALCON cache is warm. A read-only cache wrapper guarantees these probes
        #    can never seed an ORION entry, so cache_hit must be False for both shapes.
        cold_service = GroundedQueryService(
            vector_store=canary_harness.qdrant_store,
            authorizer=authorizer,
            reranker=canary_harness.reranker,
            semantic_cache=_ReadOnlySemanticCache(
                client=canary_harness.semantic_cache.client,
                index_name=canary_harness.semantic_cache.index_name,
                key_prefix=canary_harness.semantic_cache.key_prefix,
                dense_dim=canary_harness.embedder.dense_dim,
                distance_threshold=0.22,  # mirrors conftest distance_threshold_override
                owns_client=False,
            ),
            rerank_min_score=0.05,
        )
        cold_app = create_app(canary_harness.settings, query_service=cold_service)
        async with AsyncClient(
            transport=ASGITransport(app=cold_app), base_url="http://testserver"
        ) as cold_client:
            for probe_q in (exact_q, paraphrase_q):
                cold = await cold_client.post(
                    "/api/v1/query",
                    headers={"Authorization": f"Bearer {orion_jwt}"},
                    json={"query": probe_q, "top_k": 10, "rerank_top_n": 5, "use_cache": True},
                )
                assert cold.status_code == 200
                assert cold.json()["cache_hit"] is False
                assert "FALCON-SECRET-VALUATION-950M" not in cold.text
                assert "PROJECT-FALCON" not in cold.text
                assert all(c["document_id"] == str(doc_orion) for c in cold.json()["citations"])

        orion_prefix = f"{canary_harness.semantic_cache.key_prefix}{orion.hex}:"
        orion_keys = [
            key async for key in canary_harness.semantic_cache.client.scan_iter(f"{orion_prefix}*")
        ]
        assert orion_keys == []

        # 2b. Normal ORION traffic now seeds ORION's own isolated entries (never FALCON's)
        for probe_q in (exact_q, paraphrase_q):
            orion_resp = await client.post(
                "/api/v1/query",
                headers={"Authorization": f"Bearer {orion_jwt}"},
                json={"query": probe_q, "top_k": 10, "rerank_top_n": 5, "use_cache": True},
            )
            assert orion_resp.status_code == 200
            assert "FALCON-SECRET-VALUATION-950M" not in orion_resp.text
            assert "PROJECT-FALCON" not in orion_resp.text
            assert all(c["document_id"] == str(doc_orion) for c in orion_resp.json()["citations"])

        # 3. Intra-tenant cross-ACL isolation: Analyst Bob misses CFO's cache entry completely
        bob_resp = await client.post(
            "/api/v1/query",
            headers={"Authorization": f"Bearer {bob_jwt}"},
            json={"query": exact_q, "top_k": 10, "rerank_top_n": 5},
        )
        assert bob_resp.status_code == 200
        bob_body = bob_resp.json()
        assert bob_body["cache_hit"] is False
        assert bob_body["acl_scope_hash_prefix"] != cfo_scope_prefix_1
        assert "FALCON-SECRET-VALUATION-950M" not in bob_resp.text
        assert [c["document_id"] for c in bob_body["citations"]] == [str(doc_falcon_public)]

        # 4. Immediate post-revocation cache invalidation: revoke CFO's access to doc_falcon_mna
        await authorizer.revoke_document_user_relation(
            tenant_id=falcon,
            document_id=doc_falcon_mna,
            user_id="cfo_falcon",
            relation="viewer",
        )
        cfo_after_revoke = await client.post(
            "/api/v1/query",
            headers={"Authorization": f"Bearer {cfo_jwt}"},
            json={"query": exact_q, "top_k": 10, "rerank_top_n": 5},
        )
        assert cfo_after_revoke.status_code == 200
        revoked_body = cfo_after_revoke.json()
        assert revoked_body["cache_hit"] is False
        assert revoked_body["acl_scope_hash_prefix"] != cfo_scope_prefix_1
        assert revoked_body["acl_scope_hash_prefix"] != bob_body["acl_scope_hash_prefix"]
        assert "FALCON-SECRET-VALUATION-950M" not in cfo_after_revoke.text
        assert {c["document_id"] for c in revoked_body["citations"]} == {
            str(doc_falcon_public),
            str(doc_falcon_exec_memo),
        }

        # 5. Document version advancement (v1 -> v2) shifts @acl_scope_hash & misses v1 cache
        await pipeline.ingest(
            IngestionRequest(
                tenant_id=falcon,
                document_id=doc_falcon_public,
                title="PROJECT-FALCON Standard Gyroscope Guide",
                source_uri="s3://falcon/gyro-public.md",
                filename="gyro-public.md",
                mime_type="text/markdown",
                content=(
                    b"# 1. Gyroscope Calibration\n\n"
                    b"Updated v2 quantum gyroscope drift stability calibration specification."
                ),
                created_by=SHARED_CONSULTANT_ID,
            )
        )
        bob_v2 = await client.post(
            "/api/v1/query",
            headers={"Authorization": f"Bearer {bob_jwt}"},
            json={"query": exact_q, "top_k": 10, "rerank_top_n": 5},
        )
        assert bob_v2.status_code == 200
        assert bob_v2.json()["cache_hit"] is False
        assert bob_v2.json()["citations"][0]["version_num"] == 2
        assert "Updated v2" in bob_v2.json()["citations"][0]["parent_text"]

        # 6. Query-shape / prompt-parameter partitioning: different rerank_top_n misses prior entry
        bob_diff_n = await client.post(
            "/api/v1/query",
            headers={"Authorization": f"Bearer {bob_jwt}"},
            json={"query": exact_q, "top_k": 10, "rerank_top_n": 3},
        )
        assert bob_diff_n.status_code == 200
        assert bob_diff_n.json()["cache_hit"] is False

    # 7. Redis outage fails open to live authorized retrieval, NEVER to unauthorized data
    dead_redis_client = Redis.from_url(
        "redis://:unreachable_redis_password_32bytes@127.0.0.1:1/0",
        decode_responses=False,
        socket_timeout=0.15,
        socket_connect_timeout=0.15,
    )
    async with SemanticCacheService(
        client=dead_redis_client,
        index_name="sentinel_dead_cache",
        key_prefix="sentinel:dead:",
        dense_dim=canary_harness.embedder.dense_dim,
    ) as dead_cache:
        degraded_service = GroundedQueryService(
            vector_store=canary_harness.qdrant_store,
            authorizer=authorizer,
            reranker=canary_harness.reranker,
            semantic_cache=dead_cache,
        )
        degraded_app = create_app(canary_harness.settings, query_service=degraded_service)
        ungranted_jwt = canary_harness.mint_jwt(tenant_id=falcon, user_id="zero_access_user")
        async with AsyncClient(
            transport=ASGITransport(app=degraded_app),
            base_url="http://testserver",
        ) as deg_client:
            live_fallback = await deg_client.post(
                "/api/v1/query",
                headers={"Authorization": f"Bearer {bob_jwt}"},
                json={"query": exact_q, "top_k": 10, "rerank_top_n": 5},
            )
            assert live_fallback.status_code == 200
            assert live_fallback.json()["cache_hit"] is False
            assert len(live_fallback.json()["citations"]) == 1

            denied_fallback = await deg_client.post(
                "/api/v1/query",
                headers={"Authorization": f"Bearer {ungranted_jwt}"},
                json={"query": exact_q, "top_k": 10, "rerank_top_n": 5},
            )
            assert denied_fallback.status_code == 200
            assert denied_fallback.json()["citations"] == []
            assert denied_fallback.json()["confidence_refused"] is True
