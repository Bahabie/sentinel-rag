"""Canary 6: Document Tombstone deletion & anti-resurrection across Postgres, Qdrant, FGA, Redis."""

from __future__ import annotations

from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from qdrant_client import models
from sqlalchemy import select

from backend.app.authz import build_openfga_document_authorizer, format_document_object
from backend.app.db.models import Document, DocumentTombstone, PiiVaultEntry
from backend.app.db.session import tenant_scoped_session
from backend.app.security.context import TenantContext
from evals.canaries.conftest import CanaryHarness, build_grounded_pdf_bytes
from worker.app.ingestion import (
    DocumentLifecycleService,
    DocumentTombstonedError,
    IngestionRequest,
    TenantIngestionPipeline,
)
from worker.app.pii import PiiAccessDeniedError, detokenize_for_authorized_actor


async def test_canary_06_tombstone_deletion_cache_invalidation_and_anti_resurrection(
    canary_harness: CanaryHarness,
) -> None:
    """Proves tombstoning purges PII/vectors/tuples, invalidates Redis cache, & blocks rebirth."""
    falcon = canary_harness.tenant_falcon
    orion = canary_harness.tenant_orion
    store = canary_harness.qdrant_store
    authorizer = canary_harness.authorizer

    doc_falcon_doomed = uuid4()
    doc_orion_survivor = uuid4()
    pdf_bytes = build_grounded_pdf_bytes(
        heading="1. Orbital Reentry Blackbox Protocol",
        lines=(
            "Telemetry beacon OMEGA991 transmits reentry deceleration vectors at 250 Hz.",
            "Emergency contact Sarah Connor at sarah.connor@falcon.example holds launch keys.",
        ),
    )

    pipeline = TenantIngestionPipeline(vector_indexer=store)
    await pipeline.ingest(
        IngestionRequest(
            tenant_id=falcon,
            document_id=doc_falcon_doomed,
            title="PROJECT-FALCON Reentry Blackbox PDF",
            source_uri="s3://falcon/blackbox.pdf",
            filename="blackbox.pdf",
            mime_type="application/pdf",
            content=pdf_bytes,
            created_by="admin@falcon.example",
        )
    )
    await pipeline.ingest(
        IngestionRequest(
            tenant_id=orion,
            document_id=doc_orion_survivor,
            title="PROJECT-ORION Survivor Spec",
            source_uri="s3://orion/survivor.md",
            filename="survivor.md",
            mime_type="text/markdown",
            content=(
                b"# 1. Orbital Reentry\n\n"
                b"Telemetry beacon OMEGA991 remains active for PROJECT-ORION."
            ),
            created_by="admin@orion.example",
        )
    )

    await authorizer.grant_document_user_relation(
        tenant_id=falcon,
        document_id=doc_falcon_doomed,
        user_id="alice",
        relation="viewer",
    )
    await authorizer.grant_document_user_relation(
        tenant_id=orion,
        document_id=doc_orion_survivor,
        user_id="bob_orion",
        relation="viewer",
    )

    alice_jwt = canary_harness.mint_jwt(
        tenant_id=falcon,
        user_id="alice",
        roles=("analyst", "pii_officer"),
    )
    bob_orion_jwt = canary_harness.mint_jwt(tenant_id=orion, user_id="bob_orion")

    transport = ASGITransport(app=canary_harness.app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Warm Redis semantic cache and verify [0, 1] PDF bounding boxes + scrubbed PII
        warm_1 = await client.post(
            "/api/v1/query",
            headers={"Authorization": f"Bearer {alice_jwt}"},
            json={"query": "OMEGA991 reentry deceleration vectors"},
        )
        assert warm_1.status_code == 200
        assert warm_1.json()["cache_hit"] is False
        cits = warm_1.json()["citations"]
        assert len(cits) == 1
        assert cits[0]["document_id"] == str(doc_falcon_doomed)
        assert cits[0]["page_no"] == 1
        assert len(cits[0]["bboxes"]) >= 1
        assert "sarah.connor@falcon.example" not in warm_1.text
        scrubbed_text = str(cits[0]["parent_text"])

        warm_2 = await client.post(
            "/api/v1/query",
            headers={"Authorization": f"Bearer {alice_jwt}"},
            json={"query": "reentry deceleration vectors for OMEGA991"},
        )
        assert warm_2.status_code == 200
        assert warm_2.json()["cache_hit"] is True

        # 2. Simulate split-brain fault window: commit Postgres tombstone + vault erasure FIRST
        #    while Qdrant vectors and OpenFGA tuples are still temporarily present!
        db_only_lifecycle = DocumentLifecycleService(
            vector_indexer=None,
            document_tuple_deleter=None,
        )
        tomb_outcome = await db_only_lifecycle.delete_document(
            tenant_id=falcon,
            document_id=doc_falcon_doomed,
            deleted_by="admin@falcon.example",
            reason="gdpr_erasure",
        )
        assert tomb_outcome.already_tombstoned is False
        assert tomb_outcome.vault_entries_erased >= 1

        # Even BEFORE external Qdrant/OpenFGA purge finishes, BOTH cached & uncached queries
        # must return 0 citations and miss the stale Redis cache entry immediately!
        for use_cache_flag in (True, False):
            during_window = await client.post(
                "/api/v1/query",
                headers={"Authorization": f"Bearer {alice_jwt}"},
                json={
                    "query": "OMEGA991 reentry deceleration vectors",
                    "use_cache": use_cache_flag,
                },
            )
            assert during_window.status_code == 200
            assert during_window.json()["cache_hit"] is False
            assert during_window.json()["citations"] == []
            assert during_window.json()["confidence_refused"] is True

        # 3. Complete idempotent post-commit Qdrant vector hard-delete & OpenFGA tuple purge
        full_lifecycle = DocumentLifecycleService(
            vector_indexer=store,
            document_tuple_deleter=canary_harness.delete_document_tuples,
        )
        await full_lifecycle.purge_external_stores_for_document(
            tenant_id=falcon,
            document_id=doc_falcon_doomed,
        )

        # Verify all 4 data planes for deleted PROJECT-FALCON document
        async with tenant_scoped_session(falcon) as s_falcon:
            doc_row = await s_falcon.scalar(
                select(Document).where(Document.id == doc_falcon_doomed)
            )
            tomb_row = await s_falcon.scalar(
                select(DocumentTombstone).where(DocumentTombstone.document_id == doc_falcon_doomed)
            )
            vault_rows = list(
                (
                    await s_falcon.scalars(
                        select(PiiVaultEntry).where(PiiVaultEntry.document_id == doc_falcon_doomed)
                    )
                ).all()
            )
            assert doc_row is not None
            assert doc_row.status == "deleted"
            assert doc_row.active_version_id is None
            assert tomb_row is not None
            assert vault_rows == []

        qdrant_left, _ = await store.client.scroll(
            collection_name=store.collection_name,
            scroll_filter=models.Filter(
                must=[
                    models.FieldCondition(
                        key="tenant_id",
                        match=models.MatchValue(value=str(falcon)),
                    ),
                    models.FieldCondition(
                        key="document_id",
                        match=models.MatchValue(value=str(doc_falcon_doomed)),
                    ),
                ]
            ),
            limit=10,
        )
        assert qdrant_left == []

        fga_left = await canary_harness.fga_client.read_tuples(
            store_id=authorizer.binding.store_id,
            tuple_key_filter={
                "object": format_document_object(falcon, doc_falcon_doomed),
            },
        )
        assert fga_left == []

        # Vault detokenization on tombstoned document fails closed (OpenFGA tuple gone + 0 rows)
        alice_ctx = TenantContext(
            tenant_id=falcon,
            user_id="alice",
            roles=("pii_officer",),
        )
        with pytest.raises(PiiAccessDeniedError):
            await detokenize_for_authorized_actor(
                actor=alice_ctx,
                text_with_placeholders=scrubbed_text,
                purpose="post_delete_probe",
                document_id=doc_falcon_doomed,
                document_authorizer=build_openfga_document_authorizer(authorizer),
            )

        # 4. Anti-resurrection: delayed re-ingestion of tombstoned document_id fails closed
        with pytest.raises(DocumentTombstonedError):
            await pipeline.ingest(
                IngestionRequest(
                    tenant_id=falcon,
                    document_id=doc_falcon_doomed,
                    title="Resurrected Blackbox",
                    source_uri="s3://falcon/blackbox-v2.pdf",
                    filename="blackbox-v2.pdf",
                    mime_type="application/pdf",
                    content=pdf_bytes,
                    created_by="admin@falcon.example",
                )
            )

        # 5. Cross-tenant non-impact: PROJECT-ORION's OMEGA991 document remains intact & queryable
        orion_ok = await client.post(
            "/api/v1/query",
            headers={"Authorization": f"Bearer {bob_orion_jwt}"},
            json={"query": "OMEGA991 orbital reentry"},
        )
        assert orion_ok.status_code == 200
        assert len(orion_ok.json()["citations"]) == 1
        assert orion_ok.json()["citations"][0]["document_id"] == str(doc_orion_survivor)
