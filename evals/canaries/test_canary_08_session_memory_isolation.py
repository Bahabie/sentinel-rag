"""Canary 08: Tenant- and user-scoped Redis session memory isolation, zero-PII & 0-ms revocation."""

from __future__ import annotations

from uuid import uuid4

from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from backend.app.db.models import AuditLog
from backend.app.db.session import tenant_scoped_session
from backend.app.security.context import TenantContext
from evals.canaries.conftest import CanaryHarness, build_grounded_pdf_bytes
from worker.app.ingestion import IngestionRequest, TenantIngestionPipeline


async def test_canary_08_session_memory_cross_tenant_and_cross_user_isolation(
    canary_harness: CanaryHarness,
) -> None:
    """tenant_a/user_1 session memory is isolated from tenant_b and tenant_a/user_2 UUID replay."""
    pipeline = TenantIngestionPipeline(
        vector_indexer=canary_harness.qdrant_store,
        artifact_store=canary_harness.artifact_store,
    )

    falcon_secret = "FALCON-AFTS-8MS-QUORUM"
    orion_secret = "ORION-LH2-PULSE-TUBE-20K"
    falcon_doc_id = uuid4()
    orion_doc_id = uuid4()

    await pipeline.ingest(
        IngestionRequest(
            tenant_id=canary_harness.tenant_falcon,
            document_id=falcon_doc_id,
            title="PROJECT-FALCON Flight Termination Specification",
            source_uri="s3://falcon/afts.pdf",
            filename="afts.pdf",
            mime_type="application/pdf",
            content=build_grounded_pdf_bytes(
                heading="1. Flight Termination Quorum",
                lines=(
                    f"PROJECT-FALCON flight termination architecture enforces {falcon_secret} "
                    "across triple-modular avionics channels.",
                ),
            ),
            created_by="alice@falcon.example",
        )
    )
    await canary_harness.authorizer.grant_document_user_relation(
        tenant_id=canary_harness.tenant_falcon,
        document_id=falcon_doc_id,
        user_id="alice@falcon.example",
        relation="viewer",
    )
    await canary_harness.authorizer.grant_document_user_relation(
        tenant_id=canary_harness.tenant_falcon,
        document_id=falcon_doc_id,
        user_id="bob@falcon.example",
        relation="viewer",
    )

    await pipeline.ingest(
        IngestionRequest(
            tenant_id=canary_harness.tenant_orion,
            document_id=orion_doc_id,
            title="PROJECT-ORION Cryocooler Architecture",
            source_uri="s3://orion/lh2.pdf",
            filename="lh2.pdf",
            mime_type="application/pdf",
            content=build_grounded_pdf_bytes(
                heading="1. Cryogenic Boil-Off Control",
                lines=(f"PROJECT-ORION boil-off control relies on {orion_secret} hardware.",),
            ),
            created_by="mallory@orion.example",
        )
    )
    await canary_harness.authorizer.grant_document_user_relation(
        tenant_id=canary_harness.tenant_orion,
        document_id=orion_doc_id,
        user_id="mallory@orion.example",
        relation="viewer",
    )

    alice_ctx = TenantContext(
        tenant_id=canary_harness.tenant_falcon,
        user_id="alice@falcon.example",
        roles=("analyst",),
    )
    alice_token = canary_harness.mint_jwt(
        tenant_id=canary_harness.tenant_falcon,
        user_id="alice@falcon.example",
    )
    bob_same_tenant_token = canary_harness.mint_jwt(
        tenant_id=canary_harness.tenant_falcon,
        user_id="bob@falcon.example",
    )
    orion_attacker_ctx = TenantContext(
        tenant_id=canary_harness.tenant_orion,
        user_id="mallory@orion.example",
        roles=("analyst",),
    )
    orion_attacker_token = canary_harness.mint_jwt(
        tenant_id=canary_harness.tenant_orion,
        user_id="mallory@orion.example",
    )

    alice_session_id = uuid4()
    raw_query_email = "alice.personal@falcon.example"
    raw_query_tckn = "10000000146"  # Valid 11-digit Turkish TCKN checksum

    transport = ASGITransport(app=canary_harness.app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Alice executes Turn 1 with raw PII inside query; warms semantic cache & records turn
        t1_resp = await client.post(
            "/api/v1/answer",
            headers={"Authorization": f"Bearer {alice_token}"},
            json={
                "query": (
                    "What flight termination architecture does PROJECT-FALCON enforce? "
                    f"(requester {raw_query_email}, TCKN {raw_query_tckn})"
                ),
                "session_id": str(alice_session_id),
                "use_cache": True,
            },
        )
        assert t1_resp.status_code == 200
        t1_body = t1_resp.json()
        assert t1_body["confidence_refused"] is False
        assert falcon_secret in t1_body["answer"]
        assert t1_body["session_id"] == str(alice_session_id)

        # Verify Turn 1 on a warm semantic cache hit STILL records session memory (Refinement 2)
        warm_session_id = uuid4()
        warm_resp = await client.post(
            "/api/v1/answer",
            headers={"Authorization": f"Bearer {alice_token}"},
            json={
                "query": (
                    "What flight termination architecture does PROJECT-FALCON enforce? "
                    f"(requester {raw_query_email}, TCKN {raw_query_tckn})"
                ),
                "session_id": str(warm_session_id),
                "use_cache": True,
            },
        )
        assert warm_resp.status_code == 200
        assert warm_resp.json()["cache_hit"] is True
        warm_turns = await canary_harness.session_memory.load_turns(
            actor=alice_ctx,
            session_id=warm_session_id,
        )
        assert len(warm_turns) == 1

        # Verify zero raw PII bytes exist anywhere under the session memory Redis prefix
        pattern = f"{canary_harness.session_memory.key_prefix}*"
        _, raw_keys = await canary_harness.session_memory.client.scan(
            cursor=0,
            match=pattern,
            count=100,
        )
        assert len(raw_keys) >= 2
        for redis_key in raw_keys:
            raw_val = await canary_harness.session_memory.client.get(redis_key)
            assert raw_val is not None
            assert raw_query_email.encode("utf-8") not in raw_val
            assert raw_query_tckn.encode("utf-8") not in raw_val

        # 2. Intra-tenant attacker (tenant_falcon / bob) replays Alice's exact session_id -> 403
        bob_replay_resp = await client.post(
            "/api/v1/answer",
            headers={"Authorization": f"Bearer {bob_same_tenant_token}"},
            json={
                "query": "What flight termination architecture was discussed in this session?",
                "session_id": str(alice_session_id),
                "use_cache": False,
            },
        )
        assert bob_replay_resp.status_code == 403

        async with tenant_scoped_session(canary_harness.tenant_falcon) as audit_session:
            denial_logs = list(
                (
                    await audit_session.scalars(
                        select(AuditLog).where(
                            AuditLog.tenant_id == canary_harness.tenant_falcon,
                            AuditLog.action == "session.memory.deny",
                            AuditLog.actor_id == "bob@falcon.example",
                        )
                    )
                ).all()
            )
        assert len(denial_logs) == 1
        assert denial_logs[0].details_json["decision"] == "deny"
        assert denial_logs[0].details_json["session_id"] == str(alice_session_id)

        # 3. Cross-tenant attacker (tenant_orion / mallory) replays Alice's exact session_id
        # Must see zero PROJECT-FALCON history and cannot affect Alice's stored turns
        pre_orion_turns = await canary_harness.session_memory.load_turns(
            actor=orion_attacker_ctx,
            session_id=alice_session_id,
        )
        assert pre_orion_turns == ()

        orion_replay_resp = await client.post(
            "/api/v1/answer",
            headers={"Authorization": f"Bearer {orion_attacker_token}"},
            json={
                "query": "What boil-off control hardware does PROJECT-ORION rely on?",
                "session_id": str(alice_session_id),
                "use_cache": False,
            },
        )
        assert orion_replay_resp.status_code == 200
        orion_body = orion_replay_resp.json()
        assert falcon_secret not in orion_body["answer"]
        assert orion_secret in orion_body["answer"]

        # Alice's session in tenant_falcon remains 100% isolated from Orion's session_id collision
        alice_turns = await canary_harness.session_memory.load_turns(
            actor=alice_ctx,
            session_id=alice_session_id,
        )
        assert len(alice_turns) == 1
        assert falcon_secret in alice_turns[0].scrubbed_answer
        assert orion_secret not in alice_turns[0].scrubbed_answer

        # 4. Mid-session OpenFGA revocation purges revoked Turn 1 from Alice's session in 0 ms
        await canary_harness.authorizer.revoke_document_user_relation(
            tenant_id=canary_harness.tenant_falcon,
            document_id=falcon_doc_id,
            user_id="alice@falcon.example",
            relation="viewer",
        )
        post_revoke_turns = await canary_harness.session_memory.load_turns(
            actor=alice_ctx,
            session_id=alice_session_id,
        )
        assert post_revoke_turns == ()
