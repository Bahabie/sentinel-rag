"""Phase 4A tests for query PII redaction, Redis TLS, encrypted PDF store & visual PII masks."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import io
import os
import shutil
import stat
import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, cast
from unittest.mock import MagicMock, patch
from uuid import UUID, uuid4

import jwt
import pytest
from httpx import ASGITransport, AsyncClient
from PIL import Image
from pydantic import SecretStr
from redis.asyncio import Redis
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from sqlalchemy import delete, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from backend.app.api.demo_routes import (
    DEMO_DOC_FALCON_RESTRICTED_MA_ID,
    DEMO_TENANT_FALCON_ID,
    DEMO_TENANT_ORION_ID,
)
from backend.app.authz import (
    OPENFGA_AUTHORIZATION_MODEL_JSON,
    OpenFgaAuthorizer,
    OpenFgaClient,
    OpenFgaStoreBinding,
    clear_openfga_binding_cache,
)
from backend.app.core.config import RedisSettings, Settings, get_openfga_settings, get_settings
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
from backend.app.documents import (
    BoundedPdfPageRenderer,
    DocumentArtifactIntegrityError,
    EncryptedDocumentArtifactStore,
    PdfRenderSaturatedError,
    PdfRenderTimeoutError,
)
from backend.app.main import create_app
from backend.app.memory import SessionMemoryStore, redact_query_pii
from backend.app.memory.session_memory import _derive_pure_hex_keys
from backend.app.retrieval import ValidatedBBox
from backend.app.security.context import TenantContext
from worker.app.ingestion import DocumentLifecycleService, IngestionRequest, TenantIngestionPipeline
from worker.app.pii.config import get_pii_vault_settings
from worker.app.workflows import (
    EncryptedStagingStore,
    StepDependencies,
    parse_document_step,
    persist_and_swap_version_step,
    prepare_and_stage_request,
    scrub_pii_and_chunk_step,
)


def _build_pdf_with_pii_line(*, clean_line: str, pii_line: str) -> bytes:
    buf = io.BytesIO()
    pdf = canvas.Canvas(buf, pagesize=letter)
    pdf.setFont("Helvetica-Bold", 14)
    pdf.drawString(72, 720, "1. Confidential Launch Clearance")
    pdf.setFont("Helvetica", 12)
    pdf.drawString(72, 680, clean_line)
    pdf.drawString(72, 560, pii_line)
    pdf.showPage()
    pdf.save()
    return buf.getvalue()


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


def test_query_pii_redactor_and_session_memory_tls_parity() -> None:
    """redact_query_pii scrubs structured PII while preserving Presidio placeholders; TLS pinned."""
    raw = (
        "Check [PERSON_0123456789abcdef] email jane.doe@falcon.example, "
        "TCKN 10000000146, SSN 453-29-8174, phone +1-415-555-0194, "
        "dotted 415.555.0194, mobile +905551234567, "
        "IPs 192.168.100.200 10.0.0.5 2001:db8::1, "
        "versions v1.2.3.4 Release 10.123.456 0.8.7.1, "
        "IBAN DE89370400440532013000, "
        "spaced TR33 0006 1005 1978 6457 8413 26 in TRY, "
        "lowercase de89 3704 0044 0532 0130 00, Bearer secretTokenValue1234567890"
    )
    scrubbed = redact_query_pii(raw)
    assert "[PERSON_0123456789abcdef]" in scrubbed
    assert " in TRY" in scrubbed
    assert "v1.2.3.4" in scrubbed
    assert "Release 10.123.456" in scrubbed
    assert "0.8.7.1" in scrubbed
    assert scrubbed.count("[REDACTED_IP]") == 3
    for leaked in (
        "jane.doe@falcon.example",
        "10000000146",
        "453-29-8174",
        "415-555-0194",
        "415.555.0194",
        "905551234567",
        "192.168.100.200",
        "10.0.0.5",
        "2001:db8::1",
        "DE89370400440532013000",
        "TR33 0006",
        "6457 8413",
        "de89 3704",
        "secretTokenValue1234567890",
    ):
        assert leaked not in scrubbed

    captured_kwargs: dict[str, Any] = {}

    class _FakeRedis:
        pass

    def _spy_from_url(url: str, **kwargs: Any) -> _FakeRedis:
        captured_kwargs["url"] = url
        captured_kwargs.update(kwargs)
        return _FakeRedis()

    tls_redis_settings = RedisSettings(
        environment="production",
        redis_url=SecretStr(
            "rediss://:prod-redis-password-with-strong-entropy-48b!!@redis.prod.sentinel.internal:6379/0"
        ),
    )
    with patch("backend.app.memory.session_memory.Redis.from_url", side_effect=_spy_from_url):
        SessionMemoryStore.from_settings(tls_redis_settings)

    assert captured_kwargs["ssl_cert_reqs"] == "required"
    assert captured_kwargs["ssl_check_hostname"] is True
    assert captured_kwargs["socket_timeout"] == tls_redis_settings.redis_cache_timeout_seconds


def test_encrypted_document_artifact_store_aead_and_0600_permissions(tmp_path: Path) -> None:
    """PDF bytes and PII redaction BBoxes are sealed in one 0600 AEAD file bound to tenant AAD."""
    store = EncryptedDocumentArtifactStore(
        root_dir=tmp_path / "docs",
        master_key=os.urandom(32),
        key_version=1,
    )
    tenant_a = uuid4()
    tenant_b = uuid4()
    doc_id = uuid4()
    ver_id = uuid4()
    raw_pdf = _build_pdf_with_pii_line(
        clean_line="Nominal chamber pressure is 318 bar.",
        pii_line="Contact Jane Doe at jane.doe@falcon.example.",
    )
    sha = hashlib.sha256(raw_pdf).hexdigest()
    redaction_box = ValidatedBBox(page_no=1, bbox=(0.1, 0.2, 0.7, 0.25))

    saved_path = store.save_pdf_artifact(
        tenant_id=tenant_a,
        document_id=doc_id,
        version_id=ver_id,
        raw_bytes_sha256=sha,
        pdf_bytes=raw_pdf,
        redaction_bboxes=(redaction_box,),
    )
    assert stat.S_IMODE(saved_path.stat().st_mode) == 0o600
    disk_bytes = saved_path.read_bytes()
    assert b"%PDF-" not in disk_bytes
    assert b"jane.doe@falcon.example" not in disk_bytes

    loaded = store.load_pdf_artifact(
        tenant_id=tenant_a,
        document_id=doc_id,
        version_id=ver_id,
    )
    assert loaded.pdf_bytes == raw_pdf
    assert loaded.redaction_bboxes == (redaction_box,)

    # Cross-tenant copy into tenant_b's path fails AES-256-GCM AAD & HKDF subkey verification
    forged_dir = store.root_dir / tenant_b.hex / doc_id.hex / ver_id.hex
    forged_dir.mkdir(parents=True, exist_ok=True)
    (forged_dir / "source.pdf.enc").write_bytes(disk_bytes)
    with pytest.raises(DocumentArtifactIntegrityError, match="AES-256-GCM authentication failed"):
        store.load_pdf_artifact(
            tenant_id=tenant_b,
            document_id=doc_id,
            version_id=ver_id,
        )

    # M3: Envelope exceeding max_envelope_bytes is rejected via stat() before read
    capped_store = EncryptedDocumentArtifactStore(
        root_dir=tmp_path / "docs",
        master_key=store._master_key,
        key_version=1,
        max_envelope_bytes=64,
    )
    with pytest.raises(DocumentArtifactIntegrityError, match="exceeds maximum allowed ceiling"):
        capped_store.load_pdf_artifact(
            tenant_id=tenant_a,
            document_id=doc_id,
            version_id=ver_id,
        )

    # L8: Post-decrypt SHA-256 mismatch between metadata digest and PDF payload fails closed
    bad_ver_id = uuid4()
    store.save_pdf_artifact(
        tenant_id=tenant_a,
        document_id=doc_id,
        version_id=bad_ver_id,
        raw_bytes_sha256="b" * 64,
        pdf_bytes=raw_pdf,
    )
    with pytest.raises(DocumentArtifactIntegrityError, match="SHA-256 does not match"):
        store.load_pdf_artifact(
            tenant_id=tenant_a,
            document_id=doc_id,
            version_id=bad_ver_id,
        )


async def test_pdf_renderer_single_worker_timeout_and_cancellation_safe_release() -> None:
    """BoundedPdfPageRenderer uses 1 worker, enforces render timeout, and holds gates on cancel."""
    renderer = BoundedPdfPageRenderer(
        max_concurrency=1,
        tenant_max_concurrency=1,
        acquire_timeout_seconds=0.05,
        render_timeout_seconds=0.25,
    )
    assert renderer._executor._max_workers == 1

    tenant_id = uuid4()
    worker_started = threading.Event()
    allow_worker_exit = threading.Event()

    def _blocking_job() -> bytes:
        worker_started.set()
        allow_worker_exit.wait(timeout=3.0)
        return b"ok"

    try:
        task = asyncio.create_task(renderer._run_gated_job(tenant_id=tenant_id, job=_blocking_job))
        await asyncio.to_thread(worker_started.wait, 2.0)
        assert worker_started.is_set()

        # Cancel caller coroutine while worker thread is still executing in PDFium
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        # Gate MUST remain occupied while worker thread has not yet exited
        with pytest.raises(PdfRenderSaturatedError):
            await renderer._run_gated_job(tenant_id=tenant_id, job=lambda: b"second")

        # Once worker thread finishes, done_callback releases gate via call_soon_threadsafe
        allow_worker_exit.set()
        await asyncio.sleep(0.05)
        resumed = await renderer._run_gated_job(tenant_id=tenant_id, job=lambda: b"recovered")
        assert resumed == b"recovered"

        # Exceeding render_timeout_seconds raises PdfRenderTimeoutError
        hang_exit = threading.Event()
        with pytest.raises(PdfRenderTimeoutError):
            await renderer._run_gated_job(
                tenant_id=tenant_id,
                job=lambda: (hang_exit.wait(timeout=2.0), b"late")[1],
            )
        hang_exit.set()
        await asyncio.sleep(0.05)
    finally:
        allow_worker_exit.set()
        await renderer.aclose()


async def test_session_memory_cluster_hash_tags_fail_closed_authorizer_and_answer_redaction() -> (
    None
):
    """Verify L1 fail-closed authorizer=None, L2 answer PII redaction, and L9 cluster hash tags."""
    actor = TenantContext(
        tenant_id=uuid4(),
        user_id="alice@falcon.example",
        roles=("analyst",),
    )
    sid = uuid4()
    owner_key, turns_key, _ = _derive_pure_hex_keys(
        key_prefix="sentinel:sessmem:v1:",
        actor=actor,
        session_id=sid,
    )
    expected_tag = f"{{{actor.tenant_id.hex}:{sid.hex}}}"
    assert expected_tag in owner_key
    assert expected_tag in turns_key

    # L1: load_turns fails closed (returns ()) when authorizer is None without touching Redis
    unmocked_redis = MagicMock()
    fail_closed_store = SessionMemoryStore(client=unmocked_redis, authorizer=None)
    assert await fail_closed_store.load_turns(actor=actor, session_id=sid) == ()
    unmocked_redis.eval.assert_not_called()

    # L2: append_turn scrubs structured PII from scrubbed_answer as well as raw_query
    stored_blobs: list[str] = []

    class _InMemoryEvalRedis:
        async def eval(self, _script: str, _numkeys: int, *keys_and_args: str | bytes) -> Any:
            if len(keys_and_args) == 3:
                return ["OK", stored_blobs[-1] if stored_blobs else ""]
            stored_blobs.append(str(keys_and_args[3]))
            return "OK"

    mem_store = SessionMemoryStore(
        client=cast(Redis, _InMemoryEvalRedis()),
        authorizer=None,
    )
    appended = await mem_store.append_turn(
        actor=actor,
        session_id=sid,
        raw_query="Transfer details for TR33 0006 1005 1978 6457 8413 26?",
        scrubbed_answer="Confirmed wire to de89 3704 0044 0532 0130 00 and +905551234567 [1].",
        cited_document_ids=(uuid4(),),
    )
    assert appended is not None
    assert "TR33 0006" not in appended.redacted_query
    assert "de89 3704" not in appended.scrubbed_answer
    assert "905551234567" not in appended.scrubbed_answer
    assert "[REDACTED_IBAN]" in appended.scrubbed_answer
    assert "[REDACTED_PHONE]" in appended.scrubbed_answer
    assert "de89 3704" not in stored_blobs[-1]
    assert "905551234567" not in stored_blobs[-1]


async def test_authorized_pdf_page_rendering_visual_pii_mask_hatchet_and_demo_routes(
    tmp_path: Path,
) -> None:
    """Verify visual black-box PII redaction, unredacted RBAC audit, tombstone purge & demo gate."""
    await dispose_runtime_engine()
    clear_openfga_binding_cache()

    base_settings = get_settings()
    pii_settings = get_pii_vault_settings()
    artifact_dir = tmp_path / "doc_artifacts"
    staging_dir = tmp_path / "staging"
    artifact_store = EncryptedDocumentArtifactStore(
        root_dir=artifact_dir,
        master_key=pii_settings.master_key_bytes(),
        key_version=pii_settings.pii_vault_key_version,
    )

    tenant_a = uuid4()
    tenant_b = uuid4()
    created_tenants = (tenant_a, tenant_b, DEMO_TENANT_FALCON_ID, DEMO_TENANT_ORION_ID)
    for idx, tid in enumerate(created_tenants):
        async with _migration_tenant_session(tid) as admin:
            existing = await admin.scalar(
                select(Tenant).where(Tenant.tenant_id == tid, Tenant.id == tid)
            )
            if existing is None:
                admin.add(
                    Tenant(
                        tenant_id=tid,
                        id=tid,
                        slug=f"p4a-test-{idx}-{tid.hex[:8]}",
                        name=f"Phase4A Tenant {idx}",
                        is_active=True,
                    )
                )

    async with OpenFgaClient.from_settings(get_openfga_settings()) as fga_client:
        store_id = await fga_client.create_store(f"sentinel-p4a-test-{uuid4().hex[:8]}")
        model_id = await fga_client.write_authorization_model(
            store_id,
            OPENFGA_AUTHORIZATION_MODEL_JSON,
        )
        binding = OpenFgaStoreBinding(store_id=store_id, authorization_model_id=model_id)
        authorizer = OpenFgaAuthorizer(client=fga_client, binding=binding)

        try:
            # Ingest PDF with scrubbable PII through the 3-step Hatchet DAG executors
            pipeline = TenantIngestionPipeline(
                vector_indexer=None,
                artifact_store=artifact_store,
            )
            staging = EncryptedStagingStore(root_dir=staging_dir, pii_settings=pii_settings)
            deps = StepDependencies(pipeline=pipeline, staging=staging)

            doc_id = uuid4()
            pdf_bytes = _build_pdf_with_pii_line(
                clean_line="Booster cold-gas attitude control holds 12-meter landing dispersion.",
                pii_line="Signed by Jane Doe (jane.doe@falcon.example, SSN 453-29-8174).",
            )
            req = IngestionRequest(
                tenant_id=tenant_a,
                document_id=doc_id,
                title="Flight Clearance Record",
                source_uri="s3://falcon/clearance.pdf",
                filename="clearance.pdf",
                mime_type="application/pdf",
                content=pdf_bytes,
                created_by="alice@falcon.example",
            )
            wf_in = prepare_and_stage_request(req, deps=deps)
            s1 = await parse_document_step(wf_in, deps=deps)
            s2 = await scrub_pii_and_chunk_step(wf_in, s1, deps=deps)
            s3 = await persist_and_swap_version_step(wf_in, s2, deps=deps)
            assert s3.pii_redaction_count >= 2

            # Verify encrypted PDF bundle persisted with >= 1 PII redaction BBox on page 1
            decrypted = artifact_store.load_pdf_artifact(
                tenant_id=tenant_a,
                document_id=doc_id,
                version_id=s3.version_id,
            )
            page1_boxes = [b for b in decrypted.redaction_bboxes if b.page_no == 1]
            assert len(page1_boxes) >= 1

            # Grant OpenFGA viewer to analyst_user and pii_officer_user, NOT ungranted_user
            await authorizer.grant_document_user_relation(
                tenant_id=tenant_a,
                document_id=doc_id,
                user_id="analyst.one@falcon.example",
                relation="viewer",
            )
            await authorizer.grant_document_user_relation(
                tenant_id=tenant_a,
                document_id=doc_id,
                user_id="officer.pii@falcon.example",
                relation="viewer",
            )

            app_settings = base_settings.model_copy(
                update={
                    "document_artifact_dir": artifact_dir,
                    "enable_local_demo_routes": False,
                }
            )
            app = create_app(
                app_settings,
                authorizer=authorizer,
                artifact_store=artifact_store,
            )

            analyst_token = _mint_jwt(
                app_settings,
                tenant_id=tenant_a,
                user_id="analyst.one@falcon.example",
                roles=("analyst",),
            )
            ungranted_token = _mint_jwt(
                app_settings,
                tenant_id=tenant_a,
                user_id="ungranted@falcon.example",
                roles=("analyst",),
            )
            cross_tenant_token = _mint_jwt(
                app_settings,
                tenant_id=tenant_b,
                user_id="bob@orion.example",
                roles=("analyst",),
            )
            pii_officer_token = _mint_jwt(
                app_settings,
                tenant_id=tenant_a,
                user_id="officer.pii@falcon.example",
                roles=("analyst", "pii_officer"),
            )

            transport = ASGITransport(app=app)
            async with AsyncClient(transport=transport, base_url="http://testserver") as client:
                # 1. Default demo routes are disabled: unauthenticated blocked by JWT (401),
                # and authenticated callers receive 404 Not Found (router not mounted).
                demo_unauth = await client.get("/api/v1/demo/bootstrap")
                assert demo_unauth.status_code == 401
                demo_404 = await client.get(
                    "/api/v1/demo/bootstrap",
                    headers={"Authorization": f"Bearer {analyst_token}"},
                )
                assert demo_404.status_code == 404

                # 2. Default GET /api/v1/documents enforces authorized_only=True;
                # non-admin authorized_only=false fails closed with 403 (M1).
                docs_ok = await client.get(
                    "/api/v1/documents",
                    headers={"Authorization": f"Bearer {analyst_token}"},
                )
                assert docs_ok.status_code == 200
                assert [d["id"] for d in docs_ok.json()] == [str(doc_id)]
                assert docs_ok.json()[0]["page_count"] == 1

                docs_empty = await client.get(
                    "/api/v1/documents",
                    headers={"Authorization": f"Bearer {ungranted_token}"},
                )
                assert docs_empty.status_code == 200
                assert docs_empty.json() == []

                docs_bypass_denied = await client.get(
                    "/api/v1/documents?authorized_only=false",
                    headers={"Authorization": f"Bearer {analyst_token}"},
                )
                assert docs_bypass_denied.status_code == 403

                # 3. Unauthorized intra-tenant & cross-tenant page requests fail closed -> 403
                for bad_tok in (ungranted_token, cross_tenant_token):
                    deny_page = await client.get(
                        f"/api/v1/documents/{doc_id}/pages/1",
                        headers={"Authorization": f"Bearer {bad_tok}"},
                    )
                    assert deny_page.status_code == 403

                # 4. Authorized analyst receives PNG with opaque black PII redaction overlay!
                redacted_resp = await client.get(
                    f"/api/v1/documents/{doc_id}/pages/1",
                    headers={"Authorization": f"Bearer {analyst_token}"},
                )
                assert redacted_resp.status_code == 200
                assert redacted_resp.headers["content-type"] == "image/png"
                assert "no-store" in redacted_resp.headers["cache-control"]

                redacted_img = Image.open(io.BytesIO(redacted_resp.content)).convert("RGB")
                rw, rh = redacted_img.size
                target_box = page1_boxes[0].bbox
                cx = int(((target_box[0] + target_box[2]) / 2.0) * rw)
                cy = int(((target_box[1] + target_box[3]) / 2.0) * rh)
                assert redacted_img.getpixel((cx, cy)) == (0, 0, 0)

                # 5. Analyst without PII_DETOKENIZE_ROLES requesting unredacted=true -> 403 + Audit
                unredacted_deny = await client.get(
                    f"/api/v1/documents/{doc_id}/pages/1?unredacted=true",
                    headers={"Authorization": f"Bearer {analyst_token}"},
                )
                assert unredacted_deny.status_code == 403

                # 6. PII Officer requesting unredacted=true -> 200 unmasked PNG + allow AuditLog
                unredacted_ok = await client.get(
                    f"/api/v1/documents/{doc_id}/pages/1?unredacted=true",
                    headers={"Authorization": f"Bearer {pii_officer_token}"},
                )
                assert unredacted_ok.status_code == 200
                unredacted_img = Image.open(io.BytesIO(unredacted_ok.content)).convert("RGB")
                # Unmasked PDF bbox contains white background + glyphs, unlike solid black mask
                box_x0 = max(0, int(target_box[0] * rw))
                box_y0 = max(0, int(target_box[1] * rh))
                box_x1 = min(rw, int(target_box[2] * rw))
                box_y1 = min(rh, int(target_box[3] * rh))
                redacted_crop = redacted_img.crop((box_x0, box_y0, box_x1, box_y1))
                unredacted_crop = unredacted_img.crop((box_x0, box_y0, box_x1, box_y1))
                cropped_redacted = [
                    redacted_crop.getpixel((px_x, px_y))
                    for px_y in range(redacted_crop.height)
                    for px_x in range(redacted_crop.width)
                ]
                cropped_unredacted = [
                    unredacted_crop.getpixel((px_x, px_y))
                    for px_y in range(unredacted_crop.height)
                    for px_x in range(unredacted_crop.width)
                ]
                assert all(px == (0, 0, 0) for px in cropped_redacted)
                assert any(px != (0, 0, 0) for px in cropped_unredacted)

                # Sub-span tightening leaves non-PII prefix ("Signed by") unmasked on the same line
                assert any(
                    redacted_img.getpixel((px_x, cy)) != (0, 0, 0)
                    for px_x in range(int(0.118 * rw), int(0.18 * rw))
                )

                async with tenant_scoped_session(tenant_a) as audit_sess:
                    unredacted_audits = list(
                        (
                            await audit_sess.scalars(
                                select(AuditLog).where(
                                    AuditLog.tenant_id == tenant_a,
                                    AuditLog.action == "document.page.render_unredacted",
                                )
                            )
                        ).all()
                    )
                decisions = {a.actor_id: a.details_json["decision"] for a in unredacted_audits}
                assert decisions["analyst.one@falcon.example"] == "deny"
                assert decisions["officer.pii@falcon.example"] == "allow"

                # 7. Tombstone deletion purges encrypted PDF artifact from disk immediately
                lifecycle = DocumentLifecycleService(
                    staging_dir=staging_dir,
                    document_artifact_dir=artifact_dir,
                    document_tuple_deleter=lambda tid, did: authorizer.delete_document_tuples(
                        tenant_id=tid,
                        document_id=did,
                    ),
                )
                await lifecycle.delete_document(
                    tenant_id=tenant_a,
                    document_id=doc_id,
                    deleted_by="admin@falcon.example",
                    reason="user_request",
                )
                assert not (artifact_dir / tenant_a.hex / doc_id.hex).exists()

            # 8. Opt-in local demo router mints hardcoded persona JWTs & toggles live OpenFGA tuple
            demo_doc_req = IngestionRequest(
                tenant_id=DEMO_TENANT_FALCON_ID,
                document_id=DEMO_DOC_FALCON_RESTRICTED_MA_ID,
                title="Demo Revocable M&A Memo",
                source_uri="s3://falcon/demo-ma.pdf",
                filename="demo-ma.pdf",
                mime_type="application/pdf",
                content=pdf_bytes,
                created_by="alice@falcon.example",
            )
            await pipeline.ingest(demo_doc_req)
            await authorizer.grant_document_user_relation(
                tenant_id=DEMO_TENANT_FALCON_ID,
                document_id=DEMO_DOC_FALCON_RESTRICTED_MA_ID,
                user_id="alex.mercer@partner.example",
                relation="viewer",
            )

            demo_settings = app_settings.model_copy(
                update={"environment": "local", "enable_local_demo_routes": True}
            )
            demo_app = create_app(
                demo_settings,
                authorizer=authorizer,
                artifact_store=artifact_store,
            )
            async with AsyncClient(
                transport=ASGITransport(app=demo_app),
                base_url="http://127.0.0.1",
            ) as demo_client:
                # M4: Missing/invalid X-Sentinel-Demo -> 403; DNS-rebinding Host -> 400
                missing_hdr = await demo_client.get("/api/v1/demo/bootstrap")
                assert missing_hdr.status_code == 403

                rebind_resp = await demo_client.get(
                    "/api/v1/demo/bootstrap",
                    headers={"Host": "evil.rebind.invalid", "X-Sentinel-Demo": "1"},
                )
                assert rebind_resp.status_code == 400

                demo_preflight = await demo_client.options(
                    "/api/v1/demo/bootstrap",
                    headers={
                        "Origin": "http://localhost:3000",
                        "Access-Control-Request-Method": "GET",
                        "Access-Control-Request-Headers": "x-sentinel-demo",
                    },
                )
                assert demo_preflight.status_code == 200
                allowed_hdrs = demo_preflight.headers.get("access-control-allow-headers", "")
                assert "x-sentinel-demo" in allowed_hdrs.lower()

                boot = await demo_client.get(
                    "/api/v1/demo/bootstrap",
                    headers={"X-Sentinel-Demo": "1"},
                )
                assert boot.status_code == 200
                boot_body = boot.json()
                assert boot_body["partner_viewer_granted"] is True
                personas_by_user = {p["user_id"]: p for p in boot_body["personas"]}
                assert set(personas_by_user.keys()) == {
                    "alice@falcon.example",
                    "alex.mercer@partner.example",
                    "bob@orion.example",
                }
                alice_demo_tok = personas_by_user["alice@falcon.example"]["access_token"]
                alex_demo_tok = personas_by_user["alex.mercer@partner.example"]["access_token"]

                # Non-admin Alex cannot toggle ACLs -> 403
                bad_toggle = await demo_client.post(
                    "/api/v1/demo/acl/toggle",
                    headers={"Authorization": f"Bearer {alex_demo_tok}"},
                    json={
                        "document_id": str(DEMO_DOC_FALCON_RESTRICTED_MA_ID),
                        "target_user_id": "alex.mercer@partner.example",
                        "grant": False,
                    },
                )
                assert bad_toggle.status_code == 403

                # L4: Simulated commit failure reverts OpenFGA tuple so ACL never drifts un-audited
                @contextlib.asynccontextmanager
                async def _failing_commit_session(
                    tenant_id: UUID,
                ) -> AsyncIterator[AsyncSession]:
                    async with tenant_scoped_session(tenant_id=tenant_id) as real_sess:
                        yield real_sess
                        raise RuntimeError("Simulated commit drop after OpenFGA write")

                with (
                    patch(
                        "backend.app.api.demo_routes.tenant_scoped_session",
                        side_effect=_failing_commit_session,
                    ),
                    pytest.raises(RuntimeError, match="Simulated commit drop"),
                ):
                    await demo_client.post(
                        "/api/v1/demo/acl/toggle",
                        headers={"Authorization": f"Bearer {alice_demo_tok}"},
                        json={
                            "document_id": str(DEMO_DOC_FALCON_RESTRICTED_MA_ID),
                            "target_user_id": "alex.mercer@partner.example",
                            "grant": False,
                        },
                    )
                still_granted = await authorizer.check_document_access(
                    tenant_id=DEMO_TENANT_FALCON_ID,
                    document_id=DEMO_DOC_FALCON_RESTRICTED_MA_ID,
                    user_id="alex.mercer@partner.example",
                    relation="viewer",
                )
                assert still_granted is True

                # Admin Alice revokes Alex's viewer tuple -> 0-ms denial on Alex's page fetch
                revoke_resp = await demo_client.post(
                    "/api/v1/demo/acl/toggle",
                    headers={"Authorization": f"Bearer {alice_demo_tok}"},
                    json={
                        "document_id": str(DEMO_DOC_FALCON_RESTRICTED_MA_ID),
                        "target_user_id": "alex.mercer@partner.example",
                        "grant": False,
                    },
                )
                assert revoke_resp.status_code == 200
                assert revoke_resp.json()["granted"] is False

                alex_page = await demo_client.get(
                    f"/api/v1/documents/{DEMO_DOC_FALCON_RESTRICTED_MA_ID}/pages/1",
                    headers={"Authorization": f"Bearer {alex_demo_tok}"},
                )
                assert alex_page.status_code == 403
        finally:
            await fga_client.delete_store(store_id)
            shutil.rmtree(artifact_dir, ignore_errors=True)
            shutil.rmtree(staging_dir, ignore_errors=True)
            for tid in created_tenants:
                async with _migration_tenant_session(tid) as cleanup:
                    await cleanup.execute(
                        update(Document)
                        .where(Document.tenant_id == tid)
                        .values(active_version_id=None, active_version_num=None, parent_id=None)
                    )
                    await cleanup.execute(delete(AuditLog).where(AuditLog.tenant_id == tid))
                    await cleanup.execute(
                        delete(PiiVaultEntry).where(PiiVaultEntry.tenant_id == tid)
                    )
                    await cleanup.execute(
                        delete(DocumentTombstone).where(DocumentTombstone.tenant_id == tid)
                    )
                    for lvl in ("child", "parent"):
                        await cleanup.execute(
                            delete(DocumentChunk).where(
                                DocumentChunk.tenant_id == tid,
                                DocumentChunk.chunk_level == lvl,
                            )
                        )
                    await cleanup.execute(
                        delete(DocumentVersion).where(DocumentVersion.tenant_id == tid)
                    )
                    await cleanup.execute(delete(Document).where(Document.tenant_id == tid))
                    if tid in (tenant_a, tenant_b):
                        await cleanup.execute(delete(Tenant).where(Tenant.tenant_id == tid))
            clear_openfga_binding_cache()
            await dispose_runtime_engine()
