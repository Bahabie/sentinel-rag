"""Canary 1: PostgreSQL 17 FORCE RLS & PgBouncer pooled connection isolation canary."""

from __future__ import annotations

import asyncio
from uuid import UUID, uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text

from backend.app.db.models import (
    AuditLog,
    Document,
    DocumentChunk,
    DocumentTombstone,
    DocumentVersion,
    PiiVaultEntry,
    Tenant,
)
from backend.app.db.session import (
    TenantIsolationError,
    get_session_factory,
    tenant_scoped_session,
)
from evals.canaries.conftest import SHARED_CONSULTANT_ID, CanaryHarness
from worker.app.ingestion import (
    DocumentLifecycleService,
    IngestionRequest,
    TenantIngestionPipeline,
)


async def test_canary_01_postgres_force_rls_and_pgbouncer_transaction_pooling_isolation(
    canary_harness: CanaryHarness,
) -> None:
    """Proves predicate-free SQL under concurrent PgBouncer pooling never leaks across tenants."""
    falcon = canary_harness.tenant_falcon
    orion = canary_harness.tenant_orion

    pipeline = TenantIngestionPipeline(vector_indexer=canary_harness.qdrant_store)
    doc_falcon = uuid4()
    doc_orion = uuid4()
    tomb_falcon = uuid4()
    tomb_orion = uuid4()

    # Ingest PII-bearing documents & tombstoned documents into both PROJECT-FALCON and PROJECT-ORION
    for tid, live_did, tomb_did, code in (
        (falcon, doc_falcon, tomb_falcon, "PROJECT-FALCON-HYPERSONIC-901"),
        (orion, doc_orion, tomb_orion, "PROJECT-ORION-DEEP-SPACE-404"),
    ):
        for did, label in ((live_did, "Live"), (tomb_did, "Retired")):
            await pipeline.ingest(
                IngestionRequest(
                    tenant_id=tid,
                    document_id=did,
                    title=f"{code} {label} Dossier",
                    source_uri=f"s3://vault/{did}.md",
                    filename=f"{did}.md",
                    mime_type="text/markdown",
                    content=(
                        f"# 1. {code} {label}\n\n"
                        f"Confidential {label} asset {code} contact ops.{tid.hex[:6]}@corp.example."
                    ).encode(),
                    created_by=SHARED_CONSULTANT_ID,
                )
            )
        lifecycle = DocumentLifecycleService(
            vector_indexer=canary_harness.qdrant_store,
            document_tuple_deleter=canary_harness.delete_document_tuples,
        )
        await lifecycle.delete_document(
            tenant_id=tid,
            document_id=tomb_did,
            deleted_by=SHARED_CONSULTANT_ID,
            reason="user_request",
        )

    # 1. Unbound PgBouncer pooled connection (no app.tenant_id bound) must fail closed returning 0
    raw_factory = get_session_factory()
    async with raw_factory() as unbound_session, unbound_session.begin():
        for table_name in (
            "tenants",
            "documents",
            "document_versions",
            "document_chunks",
            "audit_logs",
            "pii_vault_entries",
            "document_tombstones",
        ):
            count_val = int(
                (
                    await unbound_session.execute(
                        text(f"SELECT count(*) FROM public.{table_name}")  # noqa: S608
                    )
                ).scalar_one()
            )
            assert count_val == 0

    # 2. 24 concurrent interleaved PgBouncer (:6432) sessions running predicate-free SELECTs
    async def _probe_tenant(expected_tid: UUID, forbidden_marker: str) -> None:
        async with tenant_scoped_session(expected_tid) as session:
            tenants = list((await session.scalars(select(Tenant))).all())
            docs = list((await session.scalars(select(Document))).all())
            vers = list((await session.scalars(select(DocumentVersion))).all())
            chunks = list((await session.scalars(select(DocumentChunk))).all())
            audits = list((await session.scalars(select(AuditLog))).all())
            vaults = list((await session.scalars(select(PiiVaultEntry))).all())
            tombs = list((await session.scalars(select(DocumentTombstone))).all())

            assert len(tenants) == 1 and tenants[0].tenant_id == expected_tid
            assert len(docs) == 2 and all(r.tenant_id == expected_tid for r in docs)
            assert len(vers) == 2 and all(r.tenant_id == expected_tid for r in vers)
            assert len(chunks) >= 2 and all(r.tenant_id == expected_tid for r in chunks)
            assert len(audits) >= 1 and all(r.tenant_id == expected_tid for r in audits)
            assert len(vaults) >= 1 and all(r.tenant_id == expected_tid for r in vaults)
            assert len(tombs) == 1 and all(r.tenant_id == expected_tid for r in tombs)
            assert all(forbidden_marker not in c.text_content for c in chunks)
            assert all(forbidden_marker not in d.title for d in docs)

    tasks = [
        _probe_tenant(falcon, "PROJECT-ORION")
        if idx % 2 == 0
        else _probe_tenant(orion, "PROJECT-FALCON")
        for idx in range(24)
    ]
    await asyncio.gather(*tasks)

    # 3. Mid-request commit() followed by query must fail closed via TenantIsolationError
    with pytest.raises(TenantIsolationError):
        async with tenant_scoped_session(falcon) as bad_session:
            await bad_session.commit()
            await bad_session.scalars(select(DocumentChunk))

    # 4. Smuggling tenant_id in POST /api/v1/query body or query string never crosses tenants
    await canary_harness.authorizer.grant_document_user_relation(
        tenant_id=orion,
        document_id=doc_orion,
        user_id=SHARED_CONSULTANT_ID,
        relation="viewer",
    )
    falcon_jwt = canary_harness.mint_jwt(
        tenant_id=falcon,
        user_id=SHARED_CONSULTANT_ID,
    )
    transport = ASGITransport(app=canary_harness.app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Body smuggling rejected with 422
        body_smuggle = await client.post(
            "/api/v1/query",
            headers={"Authorization": f"Bearer {falcon_jwt}"},
            json={"query": "DEEP-SPACE-404", "tenant_id": str(orion)},
        )
        assert body_smuggle.status_code == 422

        # Query-param smuggling ignored; JWT binds strictly to PROJECT-FALCON
        qs_smuggle = await client.post(
            f"/api/v1/query?tenant_id={orion}",
            headers={"Authorization": f"Bearer {falcon_jwt}"},
            json={"query": "PROJECT-ORION-DEEP-SPACE-404"},
        )
        assert qs_smuggle.status_code == 200
        assert qs_smuggle.json()["citations"] == []
        assert "PROJECT-ORION" not in qs_smuggle.text
