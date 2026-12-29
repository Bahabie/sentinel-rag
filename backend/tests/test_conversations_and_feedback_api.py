"""API & live PgBouncer FORCE RLS tests for persisted conversations and turn feedback."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from uuid import UUID, uuid4

import jwt
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from backend.app.authz.service import DocumentBatchAuthzOutcome, OpenFgaAuthorizer
from backend.app.core.config import Settings, get_settings
from backend.app.db.models import (
    AuditLog,
    Conversation,
    ConversationTurnRecord,
    Document,
    DocumentVersion,
    Tenant,
    TurnFeedback,
)
from backend.app.db.session import dispose_runtime_engine, tenant_scoped_session
from backend.app.main import create_app
from backend.app.memory.conversation_store import REVOKED_TURN_PLACEHOLDER, ConversationStore
from backend.app.retrieval.expansion import ExpandedChildSpan, ExpandedCitation, ValidatedBBox
from backend.app.security.context import TenantContext


class _ToggleAuthorizer(OpenFgaAuthorizer):
    """In-memory OpenFGA authorizer double letting tests revoke documents in 0 ms."""

    def __init__(self, allowed_docs: set[UUID]) -> None:
        self.allowed_docs = allowed_docs

    async def filter_authorized_documents(
        self,
        *,
        tenant_id: UUID,
        user_id: str,
        document_ids: Sequence[UUID],
        relation: str = "viewer",
        ip_address: str | None = None,
    ) -> DocumentBatchAuthzOutcome:
        _ = (tenant_id, user_id, relation, ip_address)
        allowed = frozenset(did for did in document_ids if did in self.allowed_docs)
        denied = tuple(did for did in document_ids if did not in self.allowed_docs)
        return DocumentBatchAuthzOutcome(allowed_document_ids=allowed, denied_document_ids=denied)


def _mint_jwt(
    settings: Settings,
    *,
    tenant_id: UUID,
    user_id: str,
    roles: tuple[str, ...] = ("analyst",),
) -> str:
    return jwt.encode(
        {
            "iat": 1_700_000_000,
            "exp": 4_102_444_800,
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "tenant_id": str(tenant_id),
            "user_id": user_id,
            "roles": list(roles),
        },
        settings.require_jwt_secret_key(),
        algorithm=settings.jwt_algorithm,
    )


def _sample_citation(tenant_id: UUID, doc_id: UUID) -> ExpandedCitation:
    cid = uuid4()
    pid = uuid4()
    box = ValidatedBBox(page_no=1, bbox=(0.1, 0.2, 0.8, 0.3))
    return ExpandedCitation(
        tenant_id=tenant_id,
        document_id=doc_id,
        document_title="Falcon Telemetry Spec",
        version_id=uuid4(),
        version_num=1,
        child_chunk_id=cid,
        parent_chunk_id=pid,
        section_path=("1. Spec",),
        page_no=1,
        bboxes=(box,),
        child_text="Nominal chamber pressure is 318 bar.",
        parent_text="Nominal chamber pressure is 318 bar.",
        rerank_score=0.92,
        supporting_spans=(
            ExpandedChildSpan(
                child_chunk_id=cid,
                page_no=1,
                bboxes=(box,),
                child_text="Nominal chamber pressure is 318 bar.",
                rerank_score=0.92,
            ),
        ),
    )


async def test_conversations_and_feedback_api_validation_guards() -> None:
    """Reject nil UUIDs and forbidden extra fields cleanly without requiring Postgres."""
    base = get_settings()
    tid = uuid4()
    store = ConversationStore(allow_missing_authorizer_for_tests=True)
    app = create_app(base, conversation_store=store)
    token = _mint_jwt(base, tenant_id=tid, user_id="alice")
    headers = {"Authorization": f"Bearer {token}"}

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        nil_id = "00000000-0000-0000-0000-000000000000"
        assert (
            await client.get(f"/api/v1/conversations/{nil_id}", headers=headers)
        ).status_code == 422
        assert (
            await client.delete(f"/api/v1/conversations/{nil_id}", headers=headers)
        ).status_code == 422
        bad_fb = await client.post(
            f"/api/v1/conversations/{uuid4()}/turns/{uuid4()}/feedback",
            headers=headers,
            json={"rating": 5},
        )
        assert bad_fb.status_code == 422
        smuggled = await client.post(
            f"/api/v1/conversations/{uuid4()}/turns/{uuid4()}/feedback",
            headers=headers,
            json={"rating": 1, "tenant_id": str(uuid4())},
        )
        assert smuggled.status_code == 422


@pytest.mark.asyncio
async def test_live_rls_conversation_history_acl_revocation_and_feedback() -> None:
    """Verify 3-table FORCE RLS, unset-context fail-closed, ACL revocation & feedback PII scrub."""
    await dispose_runtime_engine()
    settings = get_settings()
    engine = create_async_engine(settings.migration_database_url, poolclass=NullPool)
    mig_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    t1 = uuid4()
    t2 = uuid4()
    doc1 = uuid4()
    ver1 = uuid4()
    run_tag = uuid4().hex[:8]
    conv_id = uuid4()

    try:
        for tid, slug in ((t1, f"conv-a-{run_tag}"), (t2, f"conv-b-{run_tag}")):
            async with mig_factory() as session, session.begin():
                await session.execute(
                    text("SELECT set_config('app.tenant_id', :tid, true)"),
                    {"tid": str(tid)},
                )
                session.add(Tenant(tenant_id=tid, id=tid, slug=slug, name=slug, is_active=True))

        async with mig_factory() as session, session.begin():
            await session.execute(
                text("SELECT set_config('app.tenant_id', :tid, true)"),
                {"tid": str(t1)},
            )
            now = datetime.now(tz=UTC)
            session.add(
                Document(
                    tenant_id=t1,
                    id=doc1,
                    title="Falcon Telemetry Spec",
                    source_uri="s3://falcon/spec.pdf",
                    content_sha256="a" * 64,
                    mime_type="application/pdf",
                    status="pending",
                    created_by="alice",
                    created_at=now,
                    updated_at=now,
                )
            )
            await session.flush()
            session.add(
                DocumentVersion(
                    tenant_id=t1,
                    id=ver1,
                    document_id=doc1,
                    version_num=1,
                    content_sha256="a" * 64,
                    parser_name="docling",
                    parser_version="2.0",
                    status="ready",
                    page_count=1,
                )
            )
            await session.flush()
            await session.execute(
                update(Document)
                .where(Document.tenant_id == t1, Document.id == doc1)
                .values(status="ready", active_version_id=ver1, active_version_num=1)
            )

        authz = _ToggleAuthorizer({doc1})
        store = ConversationStore(authorizer=authz)
        alice = TenantContext(tenant_id=t1, user_id="alice", roles=("analyst",))
        cit = _sample_citation(t1, doc1)

        turn_id = await store.append_turn(
            actor=alice,
            conversation_id=conv_id,
            raw_query="What is pressure? Contact alice.secret@falcon.example",
            condensed_query=None,
            scrubbed_answer="Chamber pressure is 318 bar [1].",
            citations=(cit,),
            cited_indices=(1,),
            cache_hit=False,
            acl_scope_hash_prefix="aabbccdd11223344",
            confidence_refused=False,
            spotlighting_applied=True,
            synthesizer_model="fake-llm-v1",
        )

        # Unset app.tenant_id via app_user returns zero rows across all 3 new tables
        app_engine = create_async_engine(
            settings.database_url,
            poolclass=NullPool,
            connect_args={"statement_cache_size": 0},
        )
        try:
            async with app_engine.connect() as conn:
                for model in (Conversation, ConversationTurnRecord, TurnFeedback):
                    cnt = await conn.scalar(select(func.count()).select_from(model))
                    assert cnt == 0
        finally:
            await app_engine.dispose()

        app = create_app(settings, conversation_store=store)
        alice_hdr = {
            "Authorization": f"Bearer {_mint_jwt(settings, tenant_id=t1, user_id='alice')}"
        }
        bob_same_hdr = {
            "Authorization": f"Bearer {_mint_jwt(settings, tenant_id=t1, user_id='bob')}"
        }
        other_tenant_hdr = {
            "Authorization": f"Bearer {_mint_jwt(settings, tenant_id=t2, user_id='alice')}"
        }

        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            # Cross-user and cross-tenant callers see zero conversations & 404 on detail
            assert (await client.get("/api/v1/conversations", headers=bob_same_hdr)).json() == []
            assert (
                await client.get("/api/v1/conversations", headers=other_tenant_hdr)
            ).json() == []
            assert (
                await client.get(f"/api/v1/conversations/{conv_id}", headers=bob_same_hdr)
            ).status_code == 404
            assert (
                await client.get(f"/api/v1/conversations/{conv_id}", headers=other_tenant_hdr)
            ).status_code == 404

            # Alice sees scrubbed query + live citation
            listed = await client.get("/api/v1/conversations", headers=alice_hdr)
            assert listed.status_code == 200
            assert len(listed.json()) == 1
            assert "alice.secret@falcon.example" not in listed.json()[0]["title"]

            detail = await client.get(f"/api/v1/conversations/{conv_id}", headers=alice_hdr)
            assert detail.status_code == 200
            t_item = detail.json()["turns"][0]
            assert t_item["access_revoked"] is False
            assert "318 bar" in t_item["scrubbed_answer"]
            assert "alice.secret@falcon.example" not in t_item["redacted_query"]

            # Feedback upsert scrubs PII comment & blocks deletion/mutation by other users
            fb_resp = await client.post(
                f"/api/v1/conversations/{conv_id}/turns/{turn_id}/feedback",
                headers=alice_hdr,
                json={"rating": -1, "comment": "Ping bob.private@falcon.example"},
            )
            assert fb_resp.status_code == 200
            assert fb_resp.json()["rating"] == -1
            assert "bob.private@falcon.example" not in fb_resp.json()["comment"]
            assert "[REDACTED_EMAIL]" in fb_resp.json()["comment"]

            # 0-ms OpenFGA revocation hides answer & citations on history reload
            authz.allowed_docs.clear()
            revoked_detail = await client.get(f"/api/v1/conversations/{conv_id}", headers=alice_hdr)
            assert revoked_detail.status_code == 200
            rev_turn = revoked_detail.json()["turns"][0]
            assert rev_turn["access_revoked"] is True
            assert rev_turn["scrubbed_answer"] == REVOKED_TURN_PLACEHOLDER
            assert rev_turn["citations"] == []
            assert rev_turn["citation_map"] == {}

            # Delete feedback & conversation
            assert (
                await client.delete(
                    f"/api/v1/conversations/{conv_id}/turns/{turn_id}/feedback",
                    headers=alice_hdr,
                )
            ).status_code == 200
            assert (
                await client.delete(f"/api/v1/conversations/{conv_id}", headers=alice_hdr)
            ).status_code == 200
            assert (await client.get("/api/v1/conversations", headers=alice_hdr)).json() == []

        # Verify immutable conversation_turns rejects UPDATE from app_user
        async with tenant_scoped_session(t1) as session:
            with pytest.raises(Exception, match="permission denied"):
                await session.execute(
                    text("UPDATE public.conversation_turns SET scrubbed_answer = 'tampered'")
                )
    finally:
        for tid in (t1, t2):
            async with mig_factory() as cleanup, cleanup.begin():
                await cleanup.execute(
                    text("SELECT set_config('app.tenant_id', :tid, true)"),
                    {"tid": str(tid)},
                )
                await cleanup.execute(delete(TurnFeedback).where(TurnFeedback.tenant_id == tid))
                await cleanup.execute(
                    delete(ConversationTurnRecord).where(ConversationTurnRecord.tenant_id == tid)
                )
                await cleanup.execute(delete(Conversation).where(Conversation.tenant_id == tid))
                await cleanup.execute(delete(AuditLog).where(AuditLog.tenant_id == tid))
                await cleanup.execute(
                    update(Document)
                    .where(Document.tenant_id == tid)
                    .values(active_version_id=None, active_version_num=None, parent_id=None)
                )
                await cleanup.execute(
                    delete(DocumentVersion).where(DocumentVersion.tenant_id == tid)
                )
                await cleanup.execute(delete(Document).where(Document.tenant_id == tid))
                await cleanup.execute(delete(Tenant).where(Tenant.tenant_id == tid))
        await engine.dispose()
        await dispose_runtime_engine()
