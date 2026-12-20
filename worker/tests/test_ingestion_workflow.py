"""Unit, PgBouncer checkpoint-retry, and live Hatchet Engine E2E fair-queueing DAG tests."""

from __future__ import annotations

import asyncio
import contextlib
import os
import stat
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import UUID, uuid4

import jwt
import pytest
from dotenv import load_dotenv
from hatchet_sdk import ConcurrencyLimitStrategy, Hatchet
from hatchet_sdk.config import ClientConfig
from hatchet_sdk.exceptions import NonRetryableException
from hatchet_sdk.workflow_run import WorkflowRunRef
from sqlalchemy import delete, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from backend.app.core.config import get_qdrant_settings, get_settings
from backend.app.db.models import (
    AuditLog,
    Document,
    DocumentChunk,
    DocumentTombstone,
    DocumentVersion,
    PiiVaultEntry,
    Tenant,
)
from backend.app.db.session import dispose_runtime_engine, tenant_scoped_session
from backend.app.retrieval import DeterministicHashHybridEmbedder, QdrantHybridStore
from worker.app.config import WorkerSettings
from worker.app.ingestion import (
    DocumentLifecycleService,
    DocumentTombstonedError,
    IngestionRequest,
    TenantIngestionPipeline,
)
from worker.app.parsers.base import DocumentParseError
from worker.app.parsers.docling_parser import DoclingParser
from worker.app.parsers.types import ParsedDocument
from worker.app.workflows import (
    INGESTION_DAG_SPEC,
    EncryptedStagingStore,
    IngestionWorkflowInput,
    StagingIntegrityError,
    StepDependencies,
    build_ingestion_workflow,
    enqueue_ingestion,
    parse_document_step,
    persist_and_swap_version_step,
    prepare_and_stage_request,
    run_ingestion_and_wait,
    scrub_pii_and_chunk_step,
)
from worker.app.workflows.ingestion_workflow import _guard_non_retryable
from worker.app.workflows.worker_main import start_periodic_staging_sweeper


def _offline_hatchet_client() -> Hatchet:
    token = jwt.encode(
        {
            "sub": "8d420720-ef03-41dc-9c73-1c93f276db97",
            "server_url": "http://127.0.0.1:8888",
            "grpc_broadcast_address": "127.0.0.1:7077",
        },
        "offline-unit-test-signing-key-minimum-32-bytes!!",
        algorithm="HS256",
    )
    return Hatchet(config=ClientConfig(token=token))


async def test_dag_spec_fair_queueing_wiring_and_non_retryable_mapping(
    tmp_path: Path,
) -> None:
    """Verify 3-step DAG parent chain, GROUP_ROUND_ROBIN on input.tenant_id, and error guards."""
    assert INGESTION_DAG_SPEC.workflow_name == "sentinel-document-ingestion"
    assert INGESTION_DAG_SPEC.concurrency_expression == "input.tenant_id"
    assert INGESTION_DAG_SPEC.limit_strategy == ConcurrencyLimitStrategy.GROUP_ROUND_ROBIN
    assert [t.name for t in INGESTION_DAG_SPEC.tasks] == [
        "parse_document",
        "scrub_pii_and_chunk",
        "persist_and_swap_version",
    ]
    assert INGESTION_DAG_SPEC.tasks[0].parents == ()
    assert INGESTION_DAG_SPEC.tasks[1].parents == ("parse_document",)
    assert INGESTION_DAG_SPEC.tasks[2].parents == ("scrub_pii_and_chunk",)

    hatchet = _offline_hatchet_client()
    settings = WorkerSettings(hatchet_max_runs_per_tenant=3, staging_dir=tmp_path)
    deps = StepDependencies(
        pipeline=TenantIngestionPipeline(),
        staging=EncryptedStagingStore(root_dir=tmp_path),
    )
    bundle = build_ingestion_workflow(hatchet, settings=settings, deps=deps)

    assert bundle.max_runs_per_tenant == 3
    assert bundle.scrub_pii_and_chunk.parents == [bundle.parse_document]
    assert bundle.persist_and_swap_version.parents == [bundle.scrub_pii_and_chunk]

    async def _raise_staging_tamper() -> None:
        raise StagingIntegrityError("forged tenant_id")

    with pytest.raises(NonRetryableException, match="StagingIntegrityError") as exc_info:
        await _guard_non_retryable(_raise_staging_tamper)
    assert exc_info.value.__cause__ is None
    assert "forged tenant_id" not in str(exc_info.value)

    # Raw PII in filenames or parser errors must NEVER leak into NonRetryableException
    async def _raise_pii_filename_parse_error() -> None:
        raise DocumentParseError(
            "Docling failed to parse 'Tax_Jane_Doe_453-29-8174.pdf': corrupt trailer"
        )

    cleaned_called = False

    def _mark_cleaned() -> None:
        nonlocal cleaned_called
        cleaned_called = True

    with pytest.raises(NonRetryableException, match="DocumentParseError") as pii_exc:
        await _guard_non_retryable(
            _raise_pii_filename_parse_error,
            on_permanent_error=_mark_cleaned,
        )
    assert cleaned_called is True
    assert pii_exc.value.__cause__ is None
    for secret in ("Jane_Doe", "453-29-8174", "corrupt trailer"):
        assert secret not in str(pii_exc.value)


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
async def workflow_tenants() -> AsyncIterator[dict[str, UUID]]:
    """Provision Tenant A and Tenant B for workflow checkpoint and Hatchet E2E tests."""
    await dispose_runtime_engine()
    tenant_a = uuid4()
    tenant_b = uuid4()
    for tid, slug_prefix, name in (
        (tenant_a, "wf-falcon", "Workflow Falcon"),
        (tenant_b, "wf-orion", "Workflow Orion"),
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


class CountingParser:
    """Spy parser counting parse_bytes calls to prove step-level checkpoint reuse."""

    def __init__(self) -> None:
        self._inner = DoclingParser()
        self.parse_calls = 0

    def parse_bytes(
        self,
        content: bytes,
        *,
        filename: str,
        mime_type: str | None = None,
    ) -> ParsedDocument:
        self.parse_calls += 1
        return self._inner.parse_bytes(content, filename=filename, mime_type=mime_type)


async def test_encrypted_staging_zero_pii_contracts_and_checkpoint_retry_recovery(
    workflow_tenants: dict[str, UUID],
    tmp_path: Path,
) -> None:
    """Step I/O & disk contain zero raw PII; Step 3 retry recovers without re-running Step 1/2."""
    tenant_a = workflow_tenants["tenant_a"]
    tenant_b = workflow_tenants["tenant_b"]
    doc_id = uuid4()

    spy_parser = CountingParser()
    fail_once = True

    async def _transient_db_glitch(_session: AsyncSession) -> None:
        nonlocal fail_once
        if fail_once:
            fail_once = False
            raise ConnectionError("Simulated transient PgBouncer drop during Step 3")

    staging = EncryptedStagingStore(root_dir=tmp_path / "staging")
    pipeline = TenantIngestionPipeline(
        parser=spy_parser,
        before_publish_hook=_transient_db_glitch,
    )
    deps = StepDependencies(pipeline=pipeline, staging=staging)

    secret_email = "jane.doe@falcon.example"
    secret_ssn = "453-29-8174"
    request = IngestionRequest(
        tenant_id=tenant_a,
        document_id=doc_id,
        title="Confidential Onboarding - Jane Doe",
        source_uri="s3://falcon/onboarding.md",
        filename="onboarding.md",
        mime_type="text/markdown",
        content=(
            f"# 1. Summary\n\nOnboarding Jane Doe ({secret_email}), SSN {secret_ssn}."
        ).encode(),
        created_by="hr@falcon.example",
    )

    wf_input = prepare_and_stage_request(request, deps=deps)
    parse_out = await parse_document_step(wf_input, deps=deps)
    assert spy_parser.parse_calls == 1

    # 1. After Step 1, request.bin + parsed.bin exist under <tenant>/<doc>/<run>/ as 0600 ciphertext
    pre_scrub_files = list(staging.root_dir.rglob("*.bin"))
    assert len(pre_scrub_files) == 2
    for sf in pre_scrub_files:
        file_mode = stat.S_IMODE(sf.stat().st_mode)
        assert file_mode == 0o600
        raw_disk_bytes = sf.read_bytes()
        assert secret_email.encode("utf-8") not in raw_disk_bytes
        assert secret_ssn.encode("utf-8") not in raw_disk_bytes
        assert b"Jane Doe" not in raw_disk_bytes

    # 2. Tampering with tenant_id in workflow payload fails AES-GCM authentication
    forged_ref = wf_input.request_ref.model_copy(update={"tenant_id": tenant_b})
    forged_input = IngestionWorkflowInput(
        tenant_id=tenant_b,
        document_id=doc_id,
        run_id=wf_input.run_id,
        raw_bytes_sha256=wf_input.raw_bytes_sha256,
        request_ref=forged_ref,
    )
    with pytest.raises((FileNotFoundError, StagingIntegrityError)):
        await parse_document_step(forged_input, deps=deps)

    # Even if an attacker copied Tenant A's encrypted .bin file into Tenant B's run staging folder,
    # HKDF subkey + run-bound AAD verification rejects it with StagingIntegrityError!
    req_filename = f"{wf_input.raw_bytes_sha256}.request.bin"
    src_bin = staging.root_dir / tenant_a.hex / doc_id.hex / wf_input.run_id.hex / req_filename
    dst_dir = staging.root_dir / tenant_b.hex / doc_id.hex / wf_input.run_id.hex
    dst_dir.mkdir(parents=True, exist_ok=True)
    (dst_dir / src_bin.name).write_bytes(src_bin.read_bytes())
    with pytest.raises(StagingIntegrityError, match="AES-256-GCM authentication failed"):
        await parse_document_step(forged_input, deps=deps)

    # Step 2 writes scrubbed.bin and IMMEDIATELY unlinks raw-PII request.bin and parsed.bin!
    scrub_out = await scrub_pii_and_chunk_step(wf_input, parse_out, deps=deps)
    post_scrub_files = list(staging.root_dir.rglob("*.bin"))
    assert [f.name for f in post_scrub_files] == [f"{wf_input.raw_bytes_sha256}.scrubbed.bin"]

    serialized_contracts = "\n".join(
        [
            wf_input.model_dump_json(),
            parse_out.model_dump_json(),
            scrub_out.model_dump_json(),
        ]
    )
    for forbidden in (secret_email, secret_ssn, "Jane Doe", "Onboarding"):
        assert forbidden not in serialized_contracts

    # 3. First Step 3 attempt hits transient glitch; staged scrubbed artifact survives for retry
    with pytest.raises(ConnectionError, match="Simulated transient PgBouncer drop"):
        await persist_and_swap_version_step(wf_input, scrub_out, deps=deps)

    # Retry Step 3 from scrub_out checkpoint without re-running parse or scrub stages
    publish_out = await persist_and_swap_version_step(wf_input, scrub_out, deps=deps)
    assert spy_parser.parse_calls == 1
    assert publish_out.version_num == 1
    assert publish_out.document_unchanged is False
    assert publish_out.pii_redaction_count >= 3

    # Staged run & empty parent dirs for tenant_a/doc_id were purged upon successful publish
    assert not (staging.root_dir / tenant_a.hex / doc_id.hex).exists()


async def test_run_scoped_staging_isolation_error_cleanup_and_short_circuit_tombstone_guard(
    workflow_tenants: dict[str, UUID],
    tmp_path: Path,
) -> None:
    """Concurrent runs isolate files; permanent errors clean up; Step 3 checks tombstones."""
    tenant_a = workflow_tenants["tenant_a"]
    doc_id = uuid4()
    staging = EncryptedStagingStore(root_dir=tmp_path / "run_isolated_staging")
    pipeline = TenantIngestionPipeline()
    deps = StepDependencies(pipeline=pipeline, staging=staging)

    # 1. Permanent parse error (missing %PDF- header) cleans up staged request.bin & empty dirs
    bad_req = IngestionRequest(
        tenant_id=tenant_a,
        document_id=uuid4(),
        title="Corrupt PDF",
        source_uri="s3://falcon/corrupt.pdf",
        filename="corrupt.pdf",
        mime_type="application/pdf",
        content=b"NOT_A_VALID_PDF_HEADER",
        created_by="ops@falcon.example",
    )
    bad_wf_input = prepare_and_stage_request(bad_req, deps=deps)
    with pytest.raises(DocumentParseError):
        await parse_document_step(bad_wf_input, deps=deps)
    assert list(staging.root_dir.rglob("*.bin")) == []
    assert not (staging.root_dir / tenant_a.hex).exists()

    # 2. Two concurrent runs on the SAME (tenant_a, doc_id) isolate artifacts by run_id
    req_v1 = IngestionRequest(
        tenant_id=tenant_a,
        document_id=doc_id,
        title="Concurrent Run Doc",
        source_uri="s3://falcon/run.md",
        filename="run.md",
        mime_type="text/markdown",
        content=b"# 1. Run One\n\nVersion one payload.",
        created_by="ops@falcon.example",
    )
    req_v2 = IngestionRequest(
        tenant_id=tenant_a,
        document_id=doc_id,
        title="Concurrent Run Doc",
        source_uri="s3://falcon/run.md",
        filename="run.md",
        mime_type="text/markdown",
        content=b"# 1. Run Two\n\nVersion two updated payload.",
        created_by="ops@falcon.example",
    )
    in_1 = prepare_and_stage_request(req_v1, deps=deps)
    in_2 = prepare_and_stage_request(req_v2, deps=deps)
    assert in_1.run_id != in_2.run_id

    p1 = await parse_document_step(in_1, deps=deps)
    p2 = await parse_document_step(in_2, deps=deps)
    s1 = await scrub_pii_and_chunk_step(in_1, p1, deps=deps)
    s2 = await scrub_pii_and_chunk_step(in_2, p2, deps=deps)

    # Finishing Run 1 deletes ONLY Run 1's <run_hex>, leaving Run 2's scrubbed.bin intact!
    out_1 = await persist_and_swap_version_step(in_1, s1, deps=deps)
    assert out_1.version_num == 1
    assert not (staging.root_dir / tenant_a.hex / doc_id.hex / in_1.run_id.hex).exists()
    assert (staging.root_dir / tenant_a.hex / doc_id.hex / in_2.run_id.hex).exists()

    out_2 = await persist_and_swap_version_step(in_2, s2, deps=deps)
    assert out_2.version_num == 2
    assert not (staging.root_dir / tenant_a.hex / doc_id.hex).exists()

    # 3. Short-circuit tombstone race: Step 1 short-circuits on identical v2 bytes, then document
    # is tombstoned before Step 3 runs -> Step 3 MUST fail closed with DocumentTombstonedError!
    in_sc = prepare_and_stage_request(req_v2, deps=deps)
    p_sc = await parse_document_step(in_sc, deps=deps)
    assert p_sc.skipped is True
    s_sc = await scrub_pii_and_chunk_step(in_sc, p_sc, deps=deps)

    lifecycle = DocumentLifecycleService(staging_dir=staging.root_dir)
    await lifecycle.delete_document(
        tenant_id=tenant_a,
        document_id=doc_id,
        deleted_by="dpo@falcon.example",
        reason="gdpr_erasure",
    )
    with pytest.raises(DocumentTombstonedError):
        await persist_and_swap_version_step(in_sc, s_sc, deps=deps)

    # 4. Periodic runtime sweeper purges stale files and prunes empty directories
    stale_run = staging.root_dir / tenant_a.hex / uuid4().hex / uuid4().hex
    stale_run.mkdir(parents=True, exist_ok=True)
    stale_bin = stale_run / f"{'a' * 64}.request.bin"
    stale_bin.write_bytes(b"abandoned-ciphertext")
    old_ts = 1_700_000_000.0
    os.utime(stale_bin, (old_ts, old_ts))

    stop_evt, sweeper_thread = start_periodic_staging_sweeper(
        staging,
        max_age_seconds=60,
        interval_seconds=0.05,
    )
    try:
        assert not stale_bin.exists()
        assert not (staging.root_dir / tenant_a.hex).exists()
    finally:
        stop_evt.set()
        sweeper_thread.join(timeout=2.0)


@pytest.mark.skipif(
    os.environ.get("RUN_LIVE_HATCHET_TESTS") != "1",
    reason="Opt-in live Hatchet E2E test; set RUN_LIVE_HATCHET_TESTS=1 to execute.",
)
async def test_live_hatchet_engine_e2e_dag_and_tenant_fair_queueing(
    workflow_tenants: dict[str, UUID],
    tmp_path: Path,
) -> None:
    """Execute real 3-step DAG through live Hatchet Lite engine with 2-tenant GROUP_ROUND_ROBIN."""
    load_dotenv(".env")
    token = os.environ.get("HATCHET_CLIENT_TOKEN", "").strip()
    assert token, "HATCHET_CLIENT_TOKEN must be configured for live Hatchet verification."

    tenant_a = workflow_tenants["tenant_a"]
    tenant_b = workflow_tenants["tenant_b"]
    staging_root = tmp_path / "hatchet_live_staging"
    e2e_collection = f"sentinel_hatchet_e2e_{uuid4().hex[:10]}"

    worker_env = os.environ.copy()
    worker_env["WORKER_STAGING_DIR"] = str(staging_root)
    worker_env["WORKER_HATCHET_MAX_RUNS_PER_TENANT"] = "1"
    worker_env["WORKER_HATCHET_WORKER_SLOTS"] = "2"
    worker_env["QDRANT_COLLECTION_NAME"] = e2e_collection

    worker_proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "worker.app.workflows.worker_main",
        env=worker_env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    try:
        hatchet = Hatchet()
        live_settings = WorkerSettings(
            staging_dir=staging_root,
            hatchet_max_runs_per_tenant=1,
            hatchet_worker_slots=2,
        )
        deps = StepDependencies(
            pipeline=TenantIngestionPipeline(),
            staging=EncryptedStagingStore(root_dir=staging_root),
        )
        bundle = build_ingestion_workflow(hatchet, settings=live_settings, deps=deps)

        # Deterministically poll Hatchet REST catalog until subprocess registers workflow + worker
        registered = False
        for _ in range(50):
            if worker_proc.returncode is not None:
                raw_out = await worker_proc.stdout.read() if worker_proc.stdout else b""
                pytest.fail(
                    f"Hatchet worker exited prematurely: {raw_out.decode('utf-8', 'replace')}"
                )
            wf_list = await hatchet.workflows.aio_list()
            wk_list = await hatchet.workers.aio_list()
            wf_names = {row.name for row in (wf_list.rows or [])}
            active_workers = [
                w
                for w in (wk_list.rows or [])
                if (
                    "sentinel-ingestion-worker" in w.name
                    and str(w.status).upper().endswith("ACTIVE")
                )
            ]
            if INGESTION_DAG_SPEC.workflow_name in wf_names and active_workers:
                registered = True
                break
            await asyncio.sleep(0.5)

        if not registered:
            pytest.fail("Timed out waiting for Hatchet worker to register ingestion workflow.")

        # 1. Single E2E run with PII verification
        single_doc_id = uuid4()
        e2e_outcome = await run_ingestion_and_wait(
            IngestionRequest(
                tenant_id=tenant_a,
                document_id=single_doc_id,
                title="Live Hatchet E2E Spec - Jane Doe",
                source_uri="s3://falcon/hatchet-e2e.md",
                filename="hatchet-e2e.md",
                mime_type="text/markdown",
                content=(
                    b"# 1. Live DAG\n\n"
                    b"Escrow contact Jane Doe (jane.doe@falcon.example), SSN 453-29-8174."
                ),
                created_by="dag-test@falcon.example",
            ),
            bundle=bundle,
        )
        assert e2e_outcome.version_num == 1
        assert e2e_outcome.pii_redaction_count >= 3

        async with tenant_scoped_session(tenant_a) as session_a:
            persisted_doc = await session_a.scalar(
                select(Document).where(Document.id == single_doc_id)
            )
            assert persisted_doc is not None
            assert persisted_doc.active_version_num == 1
            assert persisted_doc.active_version_id == e2e_outcome.version_id

        # 2. Fair-queueing burst: Tenant A queues 4 jobs while Tenant B queues 1 job;
        # under GROUP_ROUND_ROBIN (max_runs=1 per tenant, 2 worker slots), Tenant B's job
        # completes without waiting behind Tenant A's entire backlog.
        a_doc_ids = [uuid4() for _ in range(4)]
        b_doc_id = uuid4()

        refs_a = [
            await enqueue_ingestion(
                IngestionRequest(
                    tenant_id=tenant_a,
                    document_id=did,
                    title=f"Noisy Neighbor Job {idx}",
                    source_uri=f"s3://falcon/burst-{idx}.txt",
                    filename=f"burst-{idx}.txt",
                    mime_type="text/plain",
                    content=f"Noisy neighbor Tenant A batch document {idx}.".encode(),
                    created_by="batch@falcon.example",
                ),
                bundle=bundle,
            )
            for idx, did in enumerate(a_doc_ids)
        ]
        ref_b = await enqueue_ingestion(
            IngestionRequest(
                tenant_id=tenant_b,
                document_id=b_doc_id,
                title="Quiet Tenant B Job",
                source_uri="s3://orion/quiet.txt",
                filename="quiet.txt",
                mime_type="text/plain",
                content=b"Quiet neighbor Tenant B urgent document.",
                created_by="urgent@orion.example",
            ),
            bundle=bundle,
        )

        completion_order: list[str] = []

        async def _await_ref(label: str, run_ref: WorkflowRunRef) -> None:
            await run_ref.aio_result()
            completion_order.append(label)

        await asyncio.gather(
            *(_await_ref(f"A{i}", r) for i, r in enumerate(refs_a)),
            _await_ref("B0", ref_b),
        )
        assert "B0" in completion_order
        # Tenant B's single job must finish strictly before Tenant A's final queued job
        assert completion_order.index("B0") < max(
            completion_order.index(f"A{i}") for i in range(len(refs_a))
        )
    finally:
        if worker_proc.returncode is None:
            worker_proc.terminate()
            try:
                await asyncio.wait_for(worker_proc.wait(), timeout=10.0)
            except TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    worker_proc.kill()
                await worker_proc.wait()
        async with QdrantHybridStore.from_settings(
            get_qdrant_settings(),
            embedder=DeterministicHashHybridEmbedder(dense_dim=384),
            collection_name_override=e2e_collection,
        ) as cleanup_store:
            if await cleanup_store.client.collection_exists(e2e_collection):
                await cleanup_store.client.delete_collection(e2e_collection)
