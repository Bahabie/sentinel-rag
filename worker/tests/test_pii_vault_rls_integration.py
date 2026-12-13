"""Live PgBouncer FORCE RLS integration tests for PII scrubbing, vault, detokenization & erasure."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from backend.app.core.config import get_settings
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
    dispose_runtime_engine,
    get_session_factory,
    tenant_scoped_session,
)
from backend.app.security.context import TenantContext
from worker.app.chunking.types import ChunkDraft
from worker.app.ingestion import IngestionRequest, TenantIngestionPipeline
from worker.app.parsers.types import ParsedDocument
from worker.app.pii import (
    PiiAccessDeniedError,
    VaultIntegrityError,
    build_vault_aad,
    decrypt_pii_value,
    derive_tenant_key,
    detokenize_for_authorized_actor,
    erase_pii_for_document,
    erase_pii_for_subject,
    get_pii_vault_settings,
)


@asynccontextmanager
async def _migration_tenant_session(tenant_id: UUID) -> AsyncIterator[AsyncSession]:
    settings = get_settings()
    engine = create_async_engine(settings.migration_database_url, poolclass=NullPool)
    factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    try:
        async with factory() as session, session.begin():
            await session.execute(
                text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
                {"tenant_id": str(tenant_id)},
            )
            yield session
    finally:
        await engine.dispose()


@pytest.fixture
async def pii_tenants() -> AsyncIterator[dict[str, UUID]]:
    """Provision isolated Tenant A and Tenant B for live PgBouncer PII vault tests."""
    await dispose_runtime_engine()
    tenant_a = uuid4()
    tenant_b = uuid4()

    for tid, slug_prefix, name in (
        (tenant_a, "pii-falcon", "PII Falcon"),
        (tenant_b, "pii-orion", "PII Orion"),
    ):
        async with _migration_tenant_session(tid) as admin:
            admin.add(
                Tenant(
                    tenant_id=tid,
                    id=tid,
                    slug=f"{slug_prefix}-{tid.hex[:8]}",
                    name=name,
                    is_active=True,
                )
            )

    try:
        yield {"tenant_a": tenant_a, "tenant_b": tenant_b}
    finally:
        for tid in (tenant_a, tenant_b):
            async with _migration_tenant_session(tid) as cleanup:
                await cleanup.execute(
                    update(Document)
                    .where(Document.tenant_id == tid)
                    .values(active_version_id=None, active_version_num=None, parent_id=None)
                )
                await cleanup.execute(delete(AuditLog).where(AuditLog.tenant_id == tid))
                await cleanup.execute(delete(PiiVaultEntry).where(PiiVaultEntry.tenant_id == tid))
                await cleanup.execute(
                    delete(DocumentTombstone).where(DocumentTombstone.tenant_id == tid)
                )
                await cleanup.execute(
                    delete(DocumentChunk).where(
                        DocumentChunk.tenant_id == tid,
                        DocumentChunk.chunk_level == "child",
                    )
                )
                await cleanup.execute(
                    delete(DocumentChunk).where(
                        DocumentChunk.tenant_id == tid,
                        DocumentChunk.chunk_level == "parent",
                    )
                )
                await cleanup.execute(
                    delete(DocumentVersion).where(DocumentVersion.tenant_id == tid)
                )
                await cleanup.execute(delete(Document).where(Document.tenant_id == tid))
                await cleanup.execute(delete(Tenant).where(Tenant.tenant_id == tid))
        await dispose_runtime_engine()


class RecordingContextEnricher:
    """Spy ContextEnricher capturing exact title, ParsedDocument, and ChunkDrafts passed to it."""

    def __init__(self) -> None:
        self.seen_titles: list[str] = []
        self.seen_documents: list[ParsedDocument] = []
        self.seen_chunks: list[tuple[ChunkDraft, ...]] = []

    async def enrich_chunks(
        self,
        *,
        document_title: str,
        parsed_document: ParsedDocument,
        chunks: Sequence[ChunkDraft],
    ) -> Sequence[str | None]:
        self.seen_titles.append(document_title)
        self.seen_documents.append(parsed_document)
        self.seen_chunks.append(tuple(chunks))
        return [f"Context for {document_title}"] * len(chunks)


async def test_pii_scrubbed_before_context_enricher_and_isolated_in_vault_under_rls(
    pii_tenants: dict[str, UUID],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Raw PII never reaches ContextEnricher, chunks, or logs; vault enforces FORCE RLS."""
    caplog.set_level(logging.DEBUG)
    tenant_a = pii_tenants["tenant_a"]
    tenant_b = pii_tenants["tenant_b"]
    doc_a = uuid4()
    doc_b = uuid4()

    raw_pii = (
        "Jane Doe",
        "jane.doe@falcon.example",
        "+1 212-555-0187",
        "TR330006100519786457841326",
        "453-29-8174",
    )
    markdown_body = (
        b"# 1. Executive Payroll: Jane Doe\n\n"
        b"Send payroll notices for Jane Doe to jane.doe@falcon.example or +1 212-555-0187.\n\n"
        b"| Employee | SSN | Settlement IBAN |\n"
        b"| --- | --- | --- |\n"
        b"| Jane Doe | 453-29-8174 | TR330006100519786457841326 |\n"
    )

    spy_enricher = RecordingContextEnricher()
    pipeline = TenantIngestionPipeline(context_enricher=spy_enricher)

    res_a = await pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=doc_a,
            title="Payroll File - Jane Doe",
            source_uri="s3://falcon/payroll-jane.md",
            filename="payroll-jane.md",
            mime_type="text/markdown",
            content=markdown_body,
            created_by="hr-bot@falcon.example",
        )
    )
    assert res_a.version_num == 1
    assert res_a.pii_redaction_count >= 5

    # 1. ContextEnricher spy NEVER saw raw PII in title, ParsedDocument, or ChunkDrafts
    assert len(spy_enricher.seen_titles) == 1
    enricher_corpus = "\n".join(
        [
            spy_enricher.seen_titles[0],
            *(el.text for el in spy_enricher.seen_documents[0].elements),
            *(p for el in spy_enricher.seen_documents[0].elements for p in el.section_path),
            *(c.text_content for c in spy_enricher.seen_chunks[0]),
            *(p for c in spy_enricher.seen_chunks[0] for p in c.section_path),
        ]
    )
    for secret in raw_pii:
        assert secret not in enricher_corpus

    # 2. Stored document title, chunk text_content, contextual_prefix, and section_path contain
    # zero raw PII; pii_vault_entries is append-only for app_user and unreadable with wrong key.
    pii_settings = get_pii_vault_settings()
    wrong_tenant_enc_key = derive_tenant_key(
        pii_settings.master_key_bytes(),
        tenant_id=tenant_b,
        purpose="enc",
        key_version=pii_settings.pii_vault_key_version,
    )

    async with tenant_scoped_session(tenant_a) as session_a:
        doc_row = await session_a.scalar(select(Document).where(Document.id == doc_a))
        assert doc_row is not None
        assert doc_row.active_version_num == 1
        assert doc_row.active_version_id == res_a.version_id

        chunks_a = list(
            (
                await session_a.scalars(
                    select(DocumentChunk).where(DocumentChunk.document_id == doc_a)
                )
            ).all()
        )
        assert len(chunks_a) >= 2
        persisted_text = "\n".join(
            [
                doc_row.title,
                *(c.text_content for c in chunks_a),
                *(c.contextual_prefix or "" for c in chunks_a),
                *(part for c in chunks_a for part in c.section_path),
            ]
        )
        for secret in raw_pii:
            assert secret not in persisted_text

        vault_rows_a = list(
            (
                await session_a.scalars(
                    select(PiiVaultEntry).where(PiiVaultEntry.document_id == doc_a)
                )
            ).all()
        )
        total_vault_a = len(vault_rows_a)
        assert total_vault_a >= 5
        for v_row in vault_rows_a:
            for secret in raw_pii:
                assert secret.encode("utf-8") not in bytes(v_row.ciphertext)
            aad = build_vault_aad(
                tenant_id=v_row.tenant_id,
                document_id=v_row.document_id,
                entity_type=v_row.entity_type,
                placeholder_token=v_row.placeholder_token,
                key_version=v_row.key_version,
            )
            with pytest.raises(VaultIntegrityError):
                decrypt_pii_value(
                    wrong_tenant_enc_key,
                    nonce=bytes(v_row.nonce),
                    ciphertext=bytes(v_row.ciphertext),
                    aad=aad,
                )

        # Runtime app_user cannot UPDATE or DELETE pii_vault_entries directly
        with pytest.raises(DBAPIError, match="permission denied"):
            async with session_a.begin_nested():
                await session_a.execute(
                    update(PiiVaultEntry)
                    .where(PiiVaultEntry.document_id == doc_a)
                    .values(key_version=99)
                )

        with pytest.raises(DBAPIError, match="permission denied"):
            async with session_a.begin_nested():
                await session_a.execute(
                    delete(PiiVaultEntry).where(PiiVaultEntry.document_id == doc_a)
                )

    # 3. Cross-tenant vault queries and unset-tenant queries return 0 rows under FORCE RLS
    async with tenant_scoped_session(tenant_b) as session_b:
        assert (await session_b.scalars(select(PiiVaultEntry))).all() == []

    raw_factory = get_session_factory()
    async with raw_factory() as unbound, unbound.begin():
        await unbound.execute(text("SELECT set_config('app.tenant_id', '', true)"))
        assert (await unbound.scalars(select(PiiVaultEntry))).all() == []

    # 4. Authorized detokenization restores original PII and commits an allow audit_logs row
    child_text = next(c.text_content for c in chunks_a if c.chunk_level == "child")
    officer_a = TenantContext(
        tenant_id=tenant_a,
        user_id="compliance-officer-a",
        roles=("pii_officer",),
    )
    detok_a = await detokenize_for_authorized_actor(
        actor=officer_a,
        text_with_placeholders=child_text,
        purpose="legal_discovery_review",
        document_id=doc_a,
        ip_address="127.0.0.1",
    )
    assert len(detok_a.resolved_tokens) >= 1
    assert detok_a.unresolved_tokens == ()
    assert any(secret in detok_a.text for secret in raw_pii)

    # Unauthorized role fails closed and writes a decision="deny" audit_logs row
    reader_a = TenantContext(
        tenant_id=tenant_a,
        user_id="basic-reader-a",
        roles=("reader",),
    )
    with pytest.raises(PiiAccessDeniedError):
        await detokenize_for_authorized_actor(
            actor=reader_a,
            text_with_placeholders=child_text,
            purpose="unauthorized_peek",
            document_id=doc_a,
        )

    # Cross-tenant authorized actor in Tenant B cannot detokenize Tenant A placeholders
    officer_b = TenantContext(
        tenant_id=tenant_b,
        user_id="compliance-officer-b",
        roles=("admin",),
    )
    detok_b = await detokenize_for_authorized_actor(
        actor=officer_b,
        text_with_placeholders=child_text,
        purpose="cross_tenant_probe",
    )
    assert detok_b.resolved_tokens == ()
    assert len(detok_b.unresolved_tokens) == len(detok_a.resolved_tokens)
    assert detok_b.text == child_text

    # 5. Tenant B ingests identical PII; GDPR subject erasure in Tenant A purges ONLY Tenant A
    await pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_b,
            document_id=doc_b,
            title="Orion Contractor Jane Doe",
            source_uri="s3://orion/contractor.md",
            filename="contractor.md",
            mime_type="text/markdown",
            content=markdown_body,
            created_by="hr-bot@orion.example",
        )
    )

    admin_a = TenantContext(
        tenant_id=tenant_a,
        user_id="dpo-falcon",
        roles=("compliance_admin",),
    )
    erased_subject = await erase_pii_for_subject(
        actor=admin_a,
        entity_type="EMAIL_ADDRESS",
        raw_value="jane.doe@falcon.example",
        reason="gdpr_art17_subject_request",
    )
    assert erased_subject == 1

    erased_remaining = await erase_pii_for_document(
        actor=admin_a,
        document_id=doc_a,
        reason="gdpr_document_erasure",
    )
    assert erased_remaining == total_vault_a - 1

    # After erasure, detokenization in Tenant A resolves 0 tokens, while Tenant B's vault is intact
    post_erase_detok = await detokenize_for_authorized_actor(
        actor=officer_a,
        text_with_placeholders=child_text,
        purpose="post_erasure_verification",
        document_id=doc_a,
    )
    assert post_erase_detok.resolved_tokens == ()

    async with tenant_scoped_session(tenant_b) as session_b:
        intact_b = list(
            (
                await session_b.scalars(
                    select(PiiVaultEntry).where(PiiVaultEntry.document_id == doc_b)
                )
            ).all()
        )
        assert len(intact_b) >= 5

    # Calling SECURITY DEFINER erasure function without app.tenant_id bound must fail closed
    async with raw_factory() as unbound_erase, unbound_erase.begin():
        await unbound_erase.execute(text("SELECT set_config('app.tenant_id', '', true)"))
        with pytest.raises(DBAPIError, match="app.tenant_id must be bound"):
            await unbound_erase.execute(
                text(
                    "SELECT public.erase_pii_vault_entries("
                    ":doc_id, NULL, 'attacker', 'unauthorized_call'"
                    ")"
                ),
                {"doc_id": doc_b},
            )

    # Verify audit_logs captured allow, deny, and erase events with zero raw PII in logs or JSON
    async with tenant_scoped_session(tenant_a) as audit_session:
        audits = list(
            (
                await audit_session.scalars(select(AuditLog).order_by(AuditLog.created_at.asc()))
            ).all()
        )
        actions_and_decisions = [(a.action, a.details_json.get("decision")) for a in audits]
        assert ("pii.vault.detokenize", "allow") in actions_and_decisions
        assert ("pii.vault.detokenize", "deny") in actions_and_decisions
        assert ("pii.vault.erase", "allow") in actions_and_decisions
        serialized_audits = "\n".join(str(a.details_json) for a in audits)
        for secret in raw_pii:
            assert secret not in serialized_audits

    for secret in raw_pii:
        assert secret not in caplog.text
