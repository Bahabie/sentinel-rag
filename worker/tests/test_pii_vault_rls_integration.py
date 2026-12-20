"""Live PgBouncer FORCE RLS integration tests for PII scrubbing, vault, detokenization & erasure."""

from __future__ import annotations

import importlib.util
import logging
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from pydantic import SecretStr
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
from backend.app.security.context import NIL_UUID, TenantContext
from worker.app.chunking.types import ChunkDraft
from worker.app.ingestion import DocumentLifecycleService, IngestionRequest, TenantIngestionPipeline
from worker.app.parsers.types import ParsedDocument
from worker.app.pii import (
    PiiAccessDeniedError,
    PiiVaultSettings,
    PresidioPiiScrubber,
    ScrubOutcome,
    VaultIntegrityError,
    build_vault_aad,
    decrypt_pii_value,
    derive_tenant_key,
    detokenize_for_authorized_actor,
    erase_pii_for_document,
    erase_pii_for_subject,
    get_pii_vault_settings,
)

_CHECK_RLS_PATH = (
    Path(__file__).resolve().parents[2] / ".agents" / "skills" / "rls-audit" / "check_rls.py"
)


async def _allow_doc_for_rls_crypto_test(_tid: UUID, _did: UUID, _uid: str) -> bool:
    """Explicit allow stub isolating Phase 2B RLS/crypto tests from live OpenFGA tuples."""
    return True


def _load_check_rls_module() -> Any:
    spec = importlib.util.spec_from_file_location("check_rls_mod", _CHECK_RLS_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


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
            filename="Payroll_Jane_Doe_453-29-8174.md",
            mime_type="text/markdown",
            content=markdown_body,
            created_by="hr-bot@falcon.example",
        )
    )
    assert res_a.version_num == 1
    assert res_a.pii_redaction_count >= 5

    # 1. ContextEnricher spy NEVER saw raw PII in title, source_name, ParsedDocument, or ChunkDrafts
    assert len(spy_enricher.seen_titles) == 1
    enricher_corpus = "\n".join(
        [
            spy_enricher.seen_titles[0],
            spy_enricher.seen_documents[0].source_name,
            *(el.text for el in spy_enricher.seen_documents[0].elements),
            *(p for el in spy_enricher.seen_documents[0].elements for p in el.section_path),
            *(c.text_content for c in spy_enricher.seen_chunks[0]),
            *(p for c in spy_enricher.seen_chunks[0] for p in c.section_path),
        ]
    )
    for secret in (*raw_pii, "Jane_Doe"):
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
        document_authorizer=_allow_doc_for_rls_crypto_test,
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
        document_id=doc_a,
        document_authorizer=_allow_doc_for_rls_crypto_test,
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
        document_authorizer=_allow_doc_for_rls_crypto_test,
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
        with pytest.raises(DBAPIError, match="Active app.tenant_id must be bound"):
            await unbound_erase.execute(
                text(
                    "SELECT public.erase_pii_vault_entries("
                    ":doc_id, NULL, 'attacker', 'unauthorized_call'"
                    ")"
                ),
                {"doc_id": doc_b},
            )

    # Verify audit_logs captured allow, deny, resolved_document_ids, and zero raw PII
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
        allow_detok = next(
            a
            for a in audits
            if a.action == "pii.vault.detokenize"
            and a.details_json.get("purpose") == "legal_discovery_review"
        )
        assert allow_detok.details_json.get("resolved_document_ids") == [str(doc_a)]
        serialized_audits = "\n".join(str(a.details_json) for a in audits)
        for secret in raw_pii:
            assert secret not in serialized_audits

    for secret in raw_pii:
        assert secret not in caplog.text


class _BodyOnlyScrubberV1:
    """Simulates a legacy v1 policy scrubber that missed PII in document titles."""

    def __init__(self, inner: PresidioPiiScrubber) -> None:
        self._inner = inner

    @property
    def policy_version(self) -> str:
        return "2026-11-legacy-v1"

    def scrub_document(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        title: str,
        parsed: ParsedDocument,
    ) -> ScrubOutcome:
        res = self._inner.scrub_document(
            tenant_id=tenant_id,
            document_id=document_id,
            title="Clean Placeholder Title",
            parsed=parsed,
        )
        return ScrubOutcome(
            title=title,
            document=res.document,
            vault_entries=res.vault_entries,
            redaction_counts=res.redaction_counts,
            policy_version=self.policy_version,
        )


async def test_detokenize_acl_guards_multiversion_erasure_and_security_definer_hardening(
    pii_tenants: dict[str, UUID],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify mandatory doc ACLs, multi-key_version erasure, title refresh, and SECDEF checks."""
    tenant_a = pii_tenants["tenant_a"]
    tenant_b = pii_tenants["tenant_b"]
    base_settings = get_pii_vault_settings()
    master_b64 = base_settings.pii_vault_encryption_key.get_secret_value()

    v1_settings = PiiVaultSettings(
        environment="test",
        pii_vault_encryption_key=SecretStr(master_b64),
        pii_vault_key_version=1,
        pii_policy_version="2026-12-presidio-v2",
    )
    v2_settings = PiiVaultSettings(
        environment="test",
        pii_vault_encryption_key=SecretStr(master_b64),
        pii_vault_key_version=2,
        pii_policy_version="2026-12-presidio-v2",
    )

    doc_v1 = uuid4()
    doc_v2 = uuid4()
    shared_email = "subject.erasure@falcon.example"
    body_bytes = f"# 1. Dossier\n\nContact email: {shared_email}.".encode()

    # 1. Ingest doc_v1 with legacy v1 title-skipping scrubber so documents.title retains PII,
    # then re-ingest identical body bytes under v2 policy -> documents.title must be scrubbed!
    legacy_pipeline = TenantIngestionPipeline(
        pii_scrubber=_BodyOnlyScrubberV1(PresidioPiiScrubber(v1_settings))
    )
    await legacy_pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=doc_v1,
            title=f"Legacy Title Leak {shared_email}",
            source_uri="s3://falcon/doc-v1.md",
            filename="doc-v1.md",
            mime_type="text/markdown",
            content=body_bytes,
            created_by="ops@falcon.example",
        )
    )
    upgraded_pipeline = TenantIngestionPipeline(pii_scrubber=PresidioPiiScrubber(v1_settings))
    await upgraded_pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=doc_v1,
            title=f"Legacy Title Leak {shared_email}",
            source_uri="s3://falcon/doc-v1.md",
            filename="doc-v1.md",
            mime_type="text/markdown",
            content=body_bytes,
            created_by="ops@falcon.example",
        )
    )

    async with tenant_scoped_session(tenant_a) as session_a:
        refreshed_doc = await session_a.scalar(select(Document).where(Document.id == doc_v1))
        assert refreshed_doc is not None
        assert shared_email not in refreshed_doc.title
        v1_chunk = await session_a.scalar(
            select(DocumentChunk).where(
                DocumentChunk.document_id == doc_v1,
                DocumentChunk.chunk_level == "child",
            )
        )
        assert v1_chunk is not None
        v1_text = v1_chunk.text_content

    officer_a = TenantContext(
        tenant_id=tenant_a,
        user_id="officer-a",
        roles=("pii_reader",),
    )

    # 2. Missing / nil document_id and unauthorized document_authorizer must fail closed
    none_doc: Any = None
    with pytest.raises(ValueError, match="document_id is mandatory"):
        await detokenize_for_authorized_actor(
            actor=officer_a,
            text_with_placeholders=v1_text,
            purpose="missing_doc_check",
            document_id=none_doc,
            settings=v1_settings,
        )
    with pytest.raises(ValueError, match="document_id is mandatory"):
        await detokenize_for_authorized_actor(
            actor=officer_a,
            text_with_placeholders=v1_text,
            purpose="nil_doc_check",
            document_id=NIL_UUID,
            settings=v1_settings,
        )

    async def _deny_openfga(_tid: UUID, _did: UUID, _uid: str) -> bool:
        return False

    with pytest.raises(PiiAccessDeniedError, match="not authorized to detokenize document"):
        await detokenize_for_authorized_actor(
            actor=officer_a,
            text_with_placeholders=v1_text,
            purpose="acl_denied_check",
            document_id=doc_v1,
            document_authorizer=_deny_openfga,
            settings=v1_settings,
        )

    # 3. Non-ready ('processing') document must resolve 0 tokens
    async with tenant_scoped_session(tenant_a) as session_a:
        await session_a.execute(
            update(Document).where(Document.id == doc_v1).values(status="processing")
        )
    non_ready_detok = await detokenize_for_authorized_actor(
        actor=officer_a,
        text_with_placeholders=v1_text,
        purpose="processing_doc_check",
        document_id=doc_v1,
        document_authorizer=_allow_doc_for_rls_crypto_test,
        settings=v1_settings,
    )
    assert non_ready_detok.resolved_tokens == ()
    async with tenant_scoped_session(tenant_a) as session_a:
        await session_a.execute(
            update(Document).where(Document.id == doc_v1).values(status="ready")
        )

    # 4. Ingest doc_v2 under key_version=2; erase_pii_for_subject with key_version=2 settings
    # must purge BOTH key_version=1 and key_version=2 vault rows for shared_email!
    v2_pipeline = TenantIngestionPipeline(pii_scrubber=PresidioPiiScrubber(v2_settings))
    await v2_pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=doc_v2,
            title="Key Version 2 Doc",
            source_uri="s3://falcon/doc-v2.md",
            filename="doc-v2.md",
            mime_type="text/markdown",
            content=f"# 1. V2\n\nRotated key contact: {shared_email}.".encode(),
            created_by="ops@falcon.example",
        )
    )
    admin_a = TenantContext(
        tenant_id=tenant_a,
        user_id="dpo-a",
        roles=("compliance_admin",),
    )
    erased_across_versions = await erase_pii_for_subject(
        actor=admin_a,
        entity_type="EMAIL_ADDRESS",
        raw_value=shared_email,
        reason="gdpr_multiversion_subject_erasure",
        settings=v2_settings,
    )
    assert erased_across_versions == 2

    # 5. Tombstoned document resolves 0 tokens and erase_pii_for_document purges staging dir
    staged_doc_dir = tmp_path / tenant_a.hex / doc_v2.hex / uuid4().hex
    staged_doc_dir.mkdir(parents=True, exist_ok=True)
    (staged_doc_dir / "residual.request.bin").write_bytes(b"ciphertext")
    await erase_pii_for_document(
        actor=admin_a,
        document_id=doc_v2,
        staging_dir=tmp_path,
    )
    assert not (tmp_path / tenant_a.hex / doc_v2.hex).exists()

    lifecycle = DocumentLifecycleService(staging_dir=tmp_path)
    await lifecycle.delete_document(
        tenant_id=tenant_a,
        document_id=doc_v1,
        deleted_by="dpo-a",
        reason="gdpr_erasure",
    )
    tombstoned_detok = await detokenize_for_authorized_actor(
        actor=officer_a,
        text_with_placeholders=v1_text,
        purpose="tombstoned_doc_check",
        document_id=doc_v1,
        document_authorizer=_allow_doc_for_rls_crypto_test,
        settings=v1_settings,
    )
    assert tombstoned_detok.resolved_tokens == ()

    # 6. SECURITY DEFINER function rejects invalid hex HMACs and suspended tenants
    raw_factory = get_session_factory()
    async with tenant_scoped_session(tenant_a) as session_a:
        with pytest.raises(DBAPIError, match="64-character lowercase hex"):
            async with session_a.begin_nested():
                await session_a.execute(
                    text(
                        "SELECT public.erase_pii_vault_entries("
                        "NULL, 'NOT_VALID_HEX_DIGEST', 'dpo-a', 'gdpr_erasure'"
                        ")"
                    )
                )

    async with _migration_tenant_session(tenant_b) as admin_b:
        await admin_b.execute(
            update(Tenant).where(Tenant.tenant_id == tenant_b).values(is_active=False)
        )
    async with raw_factory() as raw_b, raw_b.begin():
        await raw_b.execute(
            text("SELECT set_config('app.tenant_id', :tid, true)"),
            {"tid": str(tenant_b)},
        )
        with pytest.raises(DBAPIError, match="Active app.tenant_id must be bound"):
            await raw_b.execute(
                text(
                    "SELECT public.erase_pii_vault_entries("
                    ":doc_id, NULL, 'attacker', 'gdpr_erasure'"
                    ")"
                ),
                {"doc_id": uuid4()},
            )

    # 7. check_rls.py enforces exact ['pg_catalog', 'public', 'pg_temp'] token order & passes live
    runtime_cfg = get_settings()
    monkeypatch.setenv("DATABASE_URL", runtime_cfg.database_url)
    monkeypatch.setenv("MIGRATION_DATABASE_URL", runtime_cfg.migration_database_url)
    monkeypatch.setenv("EXPECTED_APP_DB_USER", runtime_cfg.expected_app_db_user)
    check_rls_mod = _load_check_rls_module()
    parse_sp = check_rls_mod._parse_search_path_tokens
    assert parse_sp("search_path=pg_catalog, public, pg_temp") == [
        "pg_catalog",
        "public",
        "pg_temp",
    ]
    assert parse_sp("search_path=pg_catalog, public") != ["pg_catalog", "public", "pg_temp"]
    assert parse_sp("search_path=public, pg_temp") != ["pg_catalog", "public", "pg_temp"]
    assert await check_rls_mod.run_audit() == 0
