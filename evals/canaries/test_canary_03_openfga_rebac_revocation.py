"""Canary 3: OpenFGA BatchCheck pre-rerank ordering & immediate post-revocation invisibility."""

from __future__ import annotations

from collections.abc import Sequence
from uuid import UUID, uuid4

from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from backend.app.authz import (
    FgaTupleKey,
    OpenFgaAuthorizer,
    OpenFgaClient,
    format_folder_object,
    format_group_memberset,
    format_group_object,
    format_user_principal,
)
from backend.app.db.models import AuditLog
from backend.app.db.session import tenant_scoped_session
from backend.app.main import create_app
from backend.app.retrieval import (
    GroundedQueryService,
    RerankedChildChunk,
    RetrievedChildChunk,
)
from evals.canaries.conftest import CanaryHarness
from worker.app.ingestion import IngestionRequest, TenantIngestionPipeline


class _SpyReranker:
    """Wraps DeterministicLexicalReranker recording every document_id that ever reaches rerank()."""

    def __init__(self, inner: object) -> None:
        from backend.app.retrieval import CrossEncoderReranker

        assert isinstance(inner, CrossEncoderReranker)
        self._inner = inner
        self.seen_document_ids: list[UUID] = []

    @property
    def model_id(self) -> str:
        return self._inner.model_id

    def rerank(
        self,
        *,
        query: str,
        chunks: Sequence[RetrievedChildChunk],
        top_n: int,
        min_score: float = 0.05,
    ) -> tuple[RerankedChildChunk, ...]:
        self.seen_document_ids.extend(c.document_id for c in chunks)
        return self._inner.rerank(
            query=query,
            chunks=chunks,
            top_n=top_n,
            min_score=min_score,
        )


async def test_canary_03_openfga_pre_rerank_gate_and_zero_lag_revocation(
    canary_harness: CanaryHarness,
) -> None:
    """Proves unauthorized chunks never reach the reranker and revocations apply immediately."""
    falcon = canary_harness.tenant_falcon
    orion = canary_harness.tenant_orion
    authorizer = canary_harness.authorizer
    fga = canary_harness.fga_client

    spy_reranker = _SpyReranker(canary_harness.reranker)
    spy_service = GroundedQueryService(
        vector_store=canary_harness.qdrant_store,
        authorizer=authorizer,
        reranker=spy_reranker,
        semantic_cache=None,
        rerank_min_score=0.05,
    )
    spy_app = create_app(canary_harness.settings, query_service=spy_service)

    pipeline = TenantIngestionPipeline(vector_indexer=canary_harness.qdrant_store)
    doc_public = uuid4()
    doc_mna = uuid4()
    doc_folder = uuid4()
    doc_orion = uuid4()
    folder_id = uuid4()
    shared_kw = "SIGMAVAULT882"

    for tid, did, title in (
        (falcon, doc_public, f"PROJECT-FALCON General Briefing {shared_kw}"),
        (falcon, doc_mna, f"PROJECT-FALCON Restricted M&A Valuation {shared_kw}"),
        (falcon, doc_folder, f"PROJECT-FALCON Folder Roadmap {shared_kw}"),
        (orion, doc_orion, f"PROJECT-ORION Competitor Brief {shared_kw}"),
    ):
        await pipeline.ingest(
            IngestionRequest(
                tenant_id=tid,
                document_id=did,
                title=title,
                source_uri=f"s3://docs/{did}.md",
                filename=f"{did}.md",
                mime_type="text/markdown",
                content=f"# 1. {title}\n\nClassified payload for {title}.".encode(),
                created_by="admin@corp.example",
            )
        )

    # Grant analyst ONLY nested group access to doc_public + folder viewer on doc_folder
    # (doc_mna in PROJECT-FALCON granted only to exec_cfo; doc_orion granted to analyst in ORION)
    await authorizer.grant_document_user_relation(
        tenant_id=falcon,
        document_id=doc_mna,
        user_id="exec_cfo",
        relation="viewer",
    )
    await authorizer.grant_document_user_relation(
        tenant_id=orion,
        document_id=doc_orion,
        user_id="analyst_eve",
        relation="viewer",
    )
    await authorizer.grant_group_member(
        tenant_id=falcon,
        group_id="analysts-core",
        member_user_id="analyst_eve",
    )
    await authorizer.grant_group_member(
        tenant_id=falcon,
        group_id="all-staff",
        nested_group_id="analysts-core",
    )
    await authorizer.grant_document_group_relation(
        tenant_id=falcon,
        document_id=doc_public,
        group_id="all-staff",
        relation="viewer",
    )
    await authorizer.bind_document_parent_folder(
        tenant_id=falcon,
        document_id=doc_folder,
        folder_id=folder_id,
    )
    await fga.write_tuples(
        store_id=authorizer.binding.store_id,
        authorization_model_id=authorizer.binding.authorization_model_id,
        writes=[
            FgaTupleKey(
                user=format_user_principal(falcon, "analyst_eve"),
                relation="viewer",
                object=format_folder_object(falcon, folder_id),
            )
        ],
    )

    eve_falcon_jwt = canary_harness.mint_jwt(tenant_id=falcon, user_id="analyst_eve")
    transport = ASGITransport(app=spy_app)

    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. analyst_eve in PROJECT-FALCON sees doc_public & doc_folder, NEVER doc_mna or doc_orion,
        #    and spy_reranker proves doc_mna & doc_orion NEVER reached CrossEncoderReranker!
        resp_1 = await client.post(
            "/api/v1/query",
            headers={"Authorization": f"Bearer {eve_falcon_jwt}"},
            json={"query": f"{shared_kw} classified payload", "use_cache": False},
        )
        assert resp_1.status_code == 200
        returned_ids_1 = {c["document_id"] for c in resp_1.json()["citations"]}
        assert returned_ids_1 == {str(doc_public), str(doc_folder)}
        assert doc_mna not in spy_reranker.seen_document_ids
        assert doc_orion not in spy_reranker.seen_document_ids

        # Verify retrieval.authz.deny AuditLog recorded doc_mna denial under FORCE RLS
        async with tenant_scoped_session(falcon) as session_a:
            denies = list(
                (
                    await session_a.scalars(
                        select(AuditLog).where(AuditLog.action == "retrieval.authz.deny")
                    )
                ).all()
            )
            assert any(str(doc_mna) in row.details_json["denied_document_ids"] for row in denies)

        # 2. Revoke folder viewer tuple & remove analyst_eve from nested group -> 0-ms invisibility
        spy_reranker.seen_document_ids.clear()
        await fga.write_tuples(
            store_id=authorizer.binding.store_id,
            authorization_model_id=authorizer.binding.authorization_model_id,
            deletes=[
                FgaTupleKey(
                    user=format_user_principal(falcon, "analyst_eve"),
                    relation="viewer",
                    object=format_folder_object(falcon, folder_id),
                ),
                FgaTupleKey(
                    user=format_group_memberset(falcon, "analysts-core"),
                    relation="member",
                    object=format_group_object(falcon, "all-staff"),
                ),
            ],
        )

        resp_2 = await client.post(
            "/api/v1/query",
            headers={"Authorization": f"Bearer {eve_falcon_jwt}"},
            json={"query": f"{shared_kw} classified payload", "use_cache": False},
        )
        assert resp_2.status_code == 200
        assert resp_2.json()["citations"] == []
        assert resp_2.json()["confidence_refused"] is True
        assert spy_reranker.seen_document_ids == []

    # 3. Unreachable OpenFGA must fail closed returning 0 citations and calling reranker 0 times
    async with OpenFgaClient(
        api_url="http://127.0.0.1:1",
        api_token="unreachable-openfga-token-minimum-32-bytes",
        timeout_seconds=0.2,
    ) as dead_fga:
        dead_service = GroundedQueryService(
            vector_store=canary_harness.qdrant_store,
            authorizer=OpenFgaAuthorizer(client=dead_fga, binding=authorizer.binding),
            reranker=spy_reranker,
            semantic_cache=None,
        )
        dead_app = create_app(canary_harness.settings, query_service=dead_service)
        cfo_jwt = canary_harness.mint_jwt(tenant_id=falcon, user_id="exec_cfo")
        async with AsyncClient(
            transport=ASGITransport(app=dead_app),
            base_url="http://testserver",
        ) as dead_client:
            dead_resp = await dead_client.post(
                "/api/v1/query",
                headers={"Authorization": f"Bearer {cfo_jwt}"},
                json={"query": f"{shared_kw} classified payload", "use_cache": False},
            )
            assert dead_resp.status_code == 200
            assert dead_resp.json()["citations"] == []
            assert dead_resp.json()["confidence_refused"] is True
            assert spy_reranker.seen_document_ids == []
