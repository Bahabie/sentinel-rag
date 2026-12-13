"""Live PgBouncer + PostgreSQL 17 FORCE RLS integration tests for Phase 2A ingestion."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError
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
from worker.app.config import get_worker_settings
from worker.app.ingestion import IngestionRequest, TenantIngestionPipeline
from worker.app.parsers import DoclingParser, DocumentParseError, ParseOptions
from worker.tests.pdf_builders import build_technical_spec_pdf


@asynccontextmanager
async def _migration_tenant_session(tenant_id: UUID) -> AsyncIterator[AsyncSession]:
    """Provision or clean up test tenant fixtures as migration_owner with bound app.tenant_id."""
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
async def provisioned_ingestion_tenants() -> AsyncIterator[dict[str, UUID]]:
    """Provision isolated Tenant A (PROJECT-FALCON) and Tenant B (PROJECT-ORION)."""
    await dispose_runtime_engine()
    tenant_a = uuid4()
    tenant_b = uuid4()

    for tid, slug_prefix, name in (
        (tenant_a, "project-falcon", "Project Falcon"),
        (tenant_b, "project-orion", "Project Orion"),
    ):
        async with _migration_tenant_session(tid) as admin_session:
            admin_session.add(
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


@pytest.fixture(scope="module")
def shared_pdf_parser() -> DoclingParser:
    """Reuse initialized CPU DoclingParser across module tests to avoid repeated model init."""
    return DoclingParser(
        ParseOptions(
            do_ocr=False,
            do_table_structure=True,
            generate_page_images=False,
        )
    )


async def test_pdf_ingestion_persists_hierarchy_and_visual_grounding_under_rls(
    provisioned_ingestion_tenants: dict[str, UUID],
    shared_pdf_parser: DoclingParser,
) -> None:
    """Ingesting a real PDF persists valid parent-child links, section_path, and [0,1] BBoxes."""
    tenant_a = provisioned_ingestion_tenants["tenant_a"]
    doc_id = uuid4()
    pdf_bytes = build_technical_spec_pdf()

    pipeline = TenantIngestionPipeline(parser=shared_pdf_parser)
    result = await pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=doc_id,
            title="PROJECT-FALCON Security Architecture",
            source_uri="s3://falcon/security-architecture.pdf",
            filename="security-architecture.pdf",
            mime_type="application/pdf",
            content=pdf_bytes,
            created_by="alice@falcon.example",
        )
    )

    assert result.version_num == 1
    assert result.document_unchanged is False
    assert len(result.diff.to_embed) >= 4
    assert result.diff.unchanged == ()

    async with tenant_scoped_session(tenant_a) as session_a:
        versions = list(
            (
                await session_a.scalars(
                    select(DocumentVersion).where(DocumentVersion.document_id == doc_id)
                )
            ).all()
        )
        assert len(versions) == 1
        assert versions[0].page_count == 1
        assert versions[0].parser_name == "docling"

        chunks = list(
            (
                await session_a.scalars(
                    select(DocumentChunk)
                    .where(DocumentChunk.version_id == result.version_id)
                    .order_by(DocumentChunk.chunk_level.desc(), DocumentChunk.chunk_index.asc())
                )
            ).all()
        )
        parents = [c for c in chunks if c.chunk_level == "parent"]
        children = [c for c in chunks if c.chunk_level == "child"]
        assert len(parents) >= 2
        assert len(children) >= len(parents)

        parent_map = {p.id: p for p in parents}
        for parent in parents:
            assert parent.parent_chunk_id is None
            assert parent.page_no == 1
            assert parent.section_path
            assert parent.bboxes

        for child in children:
            assert child.parent_chunk_id in parent_map
            linked_parent = parent_map[child.parent_chunk_id]
            assert linked_parent.tenant_id == tenant_a
            assert child.section_path == linked_parent.section_path
            assert child.page_no == 1
            assert len(child.bboxes) >= 1
            for box_entry in child.bboxes:
                assert box_entry["page_no"] == 1
                l_val, t_val, r_val, b_val = box_entry["bbox"]
                assert 0.0 <= l_val < r_val <= 1.0
                assert 0.0 <= t_val < b_val <= 1.0

        # Verify self-parenting check constraint fails closed in PostgreSQL DDL.
        bad_chunk_id = uuid4()
        async with session_a.begin_nested():
            session_a.add(
                DocumentChunk(
                    tenant_id=tenant_a,
                    id=bad_chunk_id,
                    document_id=doc_id,
                    version_id=result.version_id,
                    parent_chunk_id=bad_chunk_id,
                    chunk_level="child",
                    chunk_index=999,
                    section_path=["Invalid"],
                    text_content="Self parent attempt",
                    contextual_prefix=None,
                    token_count=3,
                    content_sha256="a" * 64,
                    chunk_fingerprint="b" * 64,
                    page_no=1,
                    bboxes=[],
                )
            )
            with pytest.raises(IntegrityError):
                await session_a.flush()


async def test_reingestion_idempotency_and_single_paragraph_delta_via_pgbouncer(
    provisioned_ingestion_tenants: dict[str, UUID],
    shared_pdf_parser: DoclingParser,
) -> None:
    """Identical re-ingest produces 0 changed chunks; editing 1 paragraph marks only its chunks."""
    tenant_a = provisioned_ingestion_tenants["tenant_a"]
    doc_id = uuid4()
    pipeline = TenantIngestionPipeline(parser=shared_pdf_parser)

    pdf_v1 = build_technical_spec_pdf(
        operations_paragraph=(
            "Original operations paragraph: chunk identifiers are derived via UUIDv5."
        )
    )
    first = await pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=doc_id,
            title="PROJECT-FALCON Ops Guide",
            source_uri="s3://falcon/ops.pdf",
            filename="ops.pdf",
            content=pdf_v1,
            created_by="alice@falcon.example",
        )
    )
    assert first.version_num == 1
    assert first.document_unchanged is False
    initial_total = len(first.diff.to_embed)
    assert initial_total >= 4

    # Re-ingesting identical bytes short-circuits with 0 chunks to embed and no new version row.
    second = await pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=doc_id,
            title="PROJECT-FALCON Ops Guide",
            source_uri="s3://falcon/ops.pdf",
            filename="ops.pdf",
            content=pdf_v1,
            created_by="alice@falcon.example",
        )
    )
    assert second.document_unchanged is True
    assert second.version_num == 1
    assert second.version_id == first.version_id
    assert second.diff.to_embed == ()
    assert len(second.diff.unchanged) == initial_total

    # Edit only Section 2 paragraph; Section 1 prose & Control Matrix table stay untouched.
    pdf_v2 = build_technical_spec_pdf(
        operations_paragraph=(
            "Updated operations paragraph: modified retry backoff and circuit-breaker limits."
        )
    )
    third = await pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=doc_id,
            title="PROJECT-FALCON Ops Guide",
            source_uri="s3://falcon/ops.pdf",
            filename="ops.pdf",
            content=pdf_v2,
            created_by="alice@falcon.example",
        )
    )
    assert third.document_unchanged is False
    assert third.version_num == 2
    assert 0 < len(third.diff.to_embed) < initial_total
    assert len(third.diff.unchanged) >= 2
    assert all(
        any("Ingestion Operations" in part for part in chunk.section_path)
        for chunk in third.diff.to_embed
    )
    assert all(
        all("Ingestion Operations" not in part for part in chunk.section_path)
        for chunk in third.diff.unchanged
    )


async def test_identical_upload_across_tenants_enforces_zero_cross_tenant_dedup_or_rls_leak(
    provisioned_ingestion_tenants: dict[str, UUID],
    shared_pdf_parser: DoclingParser,
) -> None:
    """Byte-identical uploads by Tenant A and Tenant B remain isolated in IDs, hashes, and RLS."""
    tenant_a = provisioned_ingestion_tenants["tenant_a"]
    tenant_b = provisioned_ingestion_tenants["tenant_b"]
    shared_pdf = build_technical_spec_pdf()
    shared_logical_doc_id = uuid4()

    pipeline = TenantIngestionPipeline(parser=shared_pdf_parser)

    res_a = await pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=shared_logical_doc_id,
            title="Shared Industry Regulation",
            source_uri="s3://falcon/reg.pdf",
            filename="reg.pdf",
            content=shared_pdf,
            created_by="alice@falcon.example",
        )
    )
    res_b = await pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_b,
            document_id=shared_logical_doc_id,
            title="Shared Industry Regulation",
            source_uri="s3://orion/reg.pdf",
            filename="reg.pdf",
            content=shared_pdf,
            created_by="bob@orion.example",
        )
    )

    # Identical content digest, yet zero cross-tenant deduplication or ID collision.
    assert res_a.document_sha256 == res_b.document_sha256
    assert res_a.document_unchanged is False
    assert res_b.document_unchanged is False
    assert res_b.diff.unchanged == ()
    assert len(res_b.diff.to_embed) == len(res_a.diff.to_embed)
    assert res_a.version_id != res_b.version_id

    ids_a = {c.id for c in res_a.diff.to_embed}
    ids_b = {c.id for c in res_b.diff.to_embed}
    assert ids_a.isdisjoint(ids_b)

    # Verify RLS visibility per tenant via PgBouncer app_user.
    async with tenant_scoped_session(tenant_a) as session_a:
        visible_versions_a = list((await session_a.scalars(select(DocumentVersion))).all())
        visible_chunks_a = list((await session_a.scalars(select(DocumentChunk))).all())
        assert len(visible_versions_a) == 1
        assert all(v.tenant_id == tenant_a for v in visible_versions_a)
        assert {c.id for c in visible_chunks_a} == ids_a

        # Cross-tenant forged INSERT into document_chunks must fail closed under RLS WITH CHECK.
        async with session_a.begin_nested():
            session_a.add(
                DocumentChunk(
                    tenant_id=tenant_b,
                    id=uuid4(),
                    document_id=shared_logical_doc_id,
                    version_id=res_b.version_id,
                    parent_chunk_id=None,
                    chunk_level="parent",
                    chunk_index=99,
                    section_path=["Forged"],
                    text_content="Cross-tenant write attempt",
                    contextual_prefix=None,
                    token_count=3,
                    content_sha256="c" * 64,
                    chunk_fingerprint="d" * 64,
                    page_no=1,
                    bboxes=[],
                )
            )
            with pytest.raises(DBAPIError):
                await session_a.flush()

    async with tenant_scoped_session(tenant_b) as session_b:
        visible_chunks_b = list((await session_b.scalars(select(DocumentChunk))).all())
        assert {c.id for c in visible_chunks_b} == ids_b

    # Unset app.tenant_id on raw PgBouncer app_user session must fail closed (0 rows).
    raw_factory = get_session_factory()
    async with raw_factory() as unbound_session, unbound_session.begin():
        await unbound_session.execute(text("SELECT set_config('app.tenant_id', '', true)"))
        leaked_versions = list((await unbound_session.scalars(select(DocumentVersion))).all())
        leaked_chunks = list((await unbound_session.scalars(select(DocumentChunk))).all())
        assert leaked_versions == []
        assert leaked_chunks == []


async def test_append_only_grants_and_cross_document_parent_fk_fail_closed(
    provisioned_ingestion_tenants: dict[str, UUID],
) -> None:
    """app_user cannot UPDATE/DELETE versions or chunks; cross-doc parent links fail FK."""
    tenant_a = provisioned_ingestion_tenants["tenant_a"]
    doc_1 = uuid4()
    doc_2 = uuid4()
    pipeline = TenantIngestionPipeline()

    res_1 = await pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=doc_1,
            title="Public Tenant Spec",
            source_uri="s3://falcon/public.md",
            filename="public.md",
            mime_type="text/markdown",
            content=b"# 1. Public Section\n\nGeneral tenant guidance paragraph.",
            created_by="alice@falcon.example",
        )
    )
    res_2 = await pipeline.ingest(
        IngestionRequest(
            tenant_id=tenant_a,
            document_id=doc_2,
            title="Restricted Executive Spec",
            source_uri="s3://falcon/restricted.md",
            filename="restricted.md",
            mime_type="text/markdown",
            content=b"# 1. Restricted Section\n\nConfidential board strategy notes.",
            created_by="alice@falcon.example",
        )
    )

    doc_2_parent_id = next(c.id for c in res_2.diff.to_embed if c.chunk_level == "parent")

    async with tenant_scoped_session(tenant_a) as session_a:
        # 1. UPDATE and DELETE on document_versions must fail with permission denied.
        with pytest.raises(DBAPIError, match="permission denied"):
            async with session_a.begin_nested():
                await session_a.execute(
                    update(DocumentVersion)
                    .where(DocumentVersion.id == res_1.version_id)
                    .values(status="failed")
                )

        with pytest.raises(DBAPIError, match="permission denied"):
            async with session_a.begin_nested():
                await session_a.execute(
                    delete(DocumentVersion).where(DocumentVersion.id == res_1.version_id)
                )

        # 2. UPDATE and DELETE on document_chunks must fail with permission denied.
        with pytest.raises(DBAPIError, match="permission denied"):
            async with session_a.begin_nested():
                await session_a.execute(
                    update(DocumentChunk)
                    .where(DocumentChunk.version_id == res_1.version_id)
                    .values(text_content="Tampered chunk body")
                )

        with pytest.raises(DBAPIError, match="permission denied"):
            async with session_a.begin_nested():
                await session_a.execute(
                    delete(DocumentChunk).where(DocumentChunk.version_id == res_1.version_id)
                )

        # 3. Linking a child chunk in doc_1 to a parent_chunk_id from doc_2 (same tenant!)
        # must fail closed at PostgreSQL DDL via 4-column fk_document_chunks_parent_chunk.
        with pytest.raises(IntegrityError):
            async with session_a.begin_nested():
                session_a.add(
                    DocumentChunk(
                        tenant_id=tenant_a,
                        id=uuid4(),
                        document_id=doc_1,
                        version_id=res_1.version_id,
                        parent_chunk_id=doc_2_parent_id,
                        chunk_level="child",
                        chunk_index=500,
                        section_path=["1. Public Section"],
                        text_content="Cross-document parent ACL bypass attempt",
                        contextual_prefix=None,
                        token_count=6,
                        content_sha256="e" * 64,
                        chunk_fingerprint="f" * 64,
                        page_no=None,
                        bboxes=[],
                    )
                )
                await session_a.flush()


async def test_pre_db_payload_rejection_and_concurrent_v1_advisory_lock(
    provisioned_ingestion_tenants: dict[str, UUID],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Oversized/malformed inputs fail before DB checkout; concurrent v1 ingests serialize."""
    tenant_a = provisioned_ingestion_tenants["tenant_a"]
    checkout_calls = 0

    def _forbidden_session_factory() -> Any:
        nonlocal checkout_calls
        checkout_calls += 1
        raise AssertionError("Database session must not be checked out before payload validation.")

    monkeypatch.setenv("WORKER_MAX_FILE_SIZE_BYTES", "16")
    get_worker_settings.cache_clear()
    try:
        capped_pipeline = TenantIngestionPipeline(
            session_factory=_forbidden_session_factory,  # type: ignore[arg-type]
        )
        with pytest.raises(DocumentParseError, match="exceeds max_file_size_bytes"):
            await capped_pipeline.ingest(
                IngestionRequest(
                    tenant_id=tenant_a,
                    document_id=uuid4(),
                    title="Oversized Payload",
                    source_uri="s3://falcon/huge.txt",
                    filename="huge.txt",
                    mime_type="text/plain",
                    content=b"x" * 64,
                    created_by="alice@falcon.example",
                )
            )
        assert checkout_calls == 0

        bad_tid: Any = "00000000-0000-0000-0000-000000000000"
        with pytest.raises(TypeError, match="UUID instance"):
            await capped_pipeline.ingest(
                IngestionRequest(
                    tenant_id=bad_tid,
                    document_id=uuid4(),
                    title="Bad Tenant Type",
                    source_uri="s3://falcon/ok.txt",
                    filename="ok.txt",
                    mime_type="text/plain",
                    content=b"ok",
                    created_by="alice@falcon.example",
                )
            )
        assert checkout_calls == 0
    finally:
        monkeypatch.delenv("WORKER_MAX_FILE_SIZE_BYTES", raising=False)
        get_worker_settings.cache_clear()

    # Concurrent initial v1 ingestions of the same brand-new (tenant_a, doc_id) must serialize
    # cleanly via pg_advisory_xact_lock without raising IntegrityError.
    concurrent_doc_id = uuid4()
    live_pipeline = TenantIngestionPipeline()
    req = IngestionRequest(
        tenant_id=tenant_a,
        document_id=concurrent_doc_id,
        title="Concurrent V1 Ingestion",
        source_uri="s3://falcon/concurrent.txt",
        filename="concurrent.txt",
        mime_type="text/plain",
        content=b"First concurrent paragraph.\n\nSecond concurrent paragraph.",
        created_by="alice@falcon.example",
    )
    res_left, res_right = await asyncio.gather(
        live_pipeline.ingest(req),
        live_pipeline.ingest(req),
    )
    assert res_left.version_num == 1
    assert res_right.version_num == 1
    assert res_left.version_id == res_right.version_id
    assert {res_left.document_unchanged, res_right.document_unchanged} == {False, True}
