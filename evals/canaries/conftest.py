"""Shared live-stack adversarial harness for PROJECT-FALCON vs PROJECT-ORION isolation canaries."""

from __future__ import annotations

import io
import shutil
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import jwt
import pytest
from fastapi import FastAPI
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from sqlalchemy import delete, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from backend.app.authz import (
    OPENFGA_AUTHORIZATION_MODEL_JSON,
    OpenFgaAuthorizer,
    OpenFgaClient,
    OpenFgaStoreBinding,
    clear_openfga_binding_cache,
)
from backend.app.cache import SemanticCacheService
from backend.app.core.config import (
    Settings,
    get_openfga_settings,
    get_qdrant_settings,
    get_redis_settings,
    get_settings,
)
from backend.app.db.models import (
    AuditLog,
    Conversation,
    ConversationTurnRecord,
    Document,
    DocumentChunk,
    DocumentTombstone,
    DocumentVersion,
    PiiVaultEntry,
    Tenant,
    TurnFeedback,
)
from backend.app.db.session import dispose_runtime_engine
from backend.app.documents import EncryptedDocumentArtifactStore
from backend.app.generation import AnswerService, GroundedExtractiveSynthesizer
from backend.app.main import create_app
from backend.app.memory import SessionMemoryStore
from backend.app.retrieval import (
    DeterministicHashHybridEmbedder,
    DeterministicLexicalReranker,
    GroundedQueryService,
    QdrantHybridStore,
)
from worker.app.config import get_worker_settings
from worker.app.pii.config import get_pii_vault_settings

SHARED_CONSULTANT_ID = "alex.mercer@partner.example"


@asynccontextmanager
async def migration_tenant_session(tenant_id: UUID) -> AsyncIterator[AsyncSession]:
    """Open an explicit migration_owner transaction bound to app.tenant_id for test provisioning."""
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


def build_grounded_pdf_bytes(*, heading: str, lines: Sequence[str]) -> bytes:
    """Render a deterministic 1-page PDF so Docling extracts real [0, 1] normalized bboxes."""
    buf = io.BytesIO()
    pdf = canvas.Canvas(buf, pagesize=letter)
    pdf.setFont("Helvetica-Bold", 14)
    pdf.drawString(72, 730, heading)
    pdf.setFont("Helvetica", 11)
    y_pos = 700
    for line in lines:
        pdf.drawString(72, y_pos, line)
        y_pos -= 22
    pdf.showPage()
    pdf.save()
    return buf.getvalue()


@dataclass(frozen=True, slots=True)
class CanaryHarness:
    """Isolated live harness for PROJECT-FALCON (tenant_a) vs PROJECT-ORION (tenant_b)."""

    tenant_falcon: UUID
    tenant_orion: UUID
    settings: Settings
    embedder: DeterministicHashHybridEmbedder
    reranker: DeterministicLexicalReranker
    qdrant_store: QdrantHybridStore
    fga_client: OpenFgaClient
    authorizer: OpenFgaAuthorizer
    semantic_cache: SemanticCacheService
    session_memory: SessionMemoryStore
    artifact_store: EncryptedDocumentArtifactStore
    query_service: GroundedQueryService
    answer_service: AnswerService
    app: FastAPI

    def mint_jwt(
        self,
        *,
        tenant_id: UUID,
        user_id: str,
        roles: tuple[str, ...] = ("analyst",),
    ) -> str:
        """Issue a signed JWT bound strictly to (tenant_id, user_id, roles)."""
        now = datetime.now(tz=UTC)
        payload: dict[str, Any] = {
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=15)).timestamp()),
            "iss": self.settings.jwt_issuer,
            "aud": self.settings.jwt_audience,
            "tenant_id": str(tenant_id),
            "user_id": user_id,
            "roles": list(roles),
        }
        return jwt.encode(
            payload,
            self.settings.require_jwt_secret_key(),
            algorithm=self.settings.jwt_algorithm,
        )

    async def delete_document_tuples(self, tenant_id: UUID, document_id: UUID) -> int:
        """Positional DocumentTupleDeleter adapter for DocumentLifecycleService."""
        return await self.authorizer.delete_document_tuples(
            tenant_id=tenant_id,
            document_id=document_id,
        )


@pytest.fixture
async def canary_harness() -> AsyncIterator[CanaryHarness]:
    """Provision isolated PROJECT-FALCON & PROJECT-ORION state across all 4 live stores."""
    await dispose_runtime_engine()
    clear_openfga_binding_cache()

    settings = get_settings()
    run_tag = uuid4().hex[:10]
    tenant_falcon = uuid4()
    tenant_orion = uuid4()
    collection_name = f"sentinel_canary_qdrant_{run_tag}"
    redis_index = f"sentinel_canary_redis_{run_tag}"
    redis_prefix = f"sentinel:canary:{run_tag}:"
    sessmem_prefix = f"sentinel:canary:sessmem:{run_tag}:"
    fga_store_name = f"sentinel-canary-{run_tag}"

    for tid, slug_prefix, display_name in (
        (tenant_falcon, "project-falcon", "PROJECT-FALCON"),
        (tenant_orion, "project-orion", "PROJECT-ORION"),
    ):
        async with migration_tenant_session(tid) as admin:
            admin.add(
                Tenant(
                    tenant_id=tid,
                    id=tid,
                    slug=f"{slug_prefix}-{run_tag}",
                    name=display_name,
                    is_active=True,
                )
            )

    embedder = DeterministicHashHybridEmbedder(dense_dim=384)
    reranker = DeterministicLexicalReranker()

    async with (
        QdrantHybridStore.from_settings(
            get_qdrant_settings(),
            embedder=embedder,
            collection_name_override=collection_name,
        ) as qdrant_store,
        OpenFgaClient.from_settings(get_openfga_settings()) as fga_client,
        SemanticCacheService.from_settings(
            get_redis_settings(),
            dense_dim=embedder.dense_dim,
            index_name_override=redis_index,
            key_prefix_override=redis_prefix,
            distance_threshold_override=0.22,
        ) as semantic_cache,
    ):
        await qdrant_store.ensure_and_verify_collection()
        await semantic_cache.ensure_index()
        store_id = await fga_client.create_store(fga_store_name)
        model_id = await fga_client.write_authorization_model(
            store_id,
            OPENFGA_AUTHORIZATION_MODEL_JSON,
        )
        binding = OpenFgaStoreBinding(store_id=store_id, authorization_model_id=model_id)
        authorizer = OpenFgaAuthorizer(client=fga_client, binding=binding)
        pii_settings = get_pii_vault_settings()
        artifact_store = EncryptedDocumentArtifactStore(
            root_dir=get_worker_settings().document_artifact_dir,
            master_key=pii_settings.master_key_bytes(),
            key_version=pii_settings.pii_vault_key_version,
        )
        session_memory = SessionMemoryStore(
            client=semantic_cache.client,
            authorizer=authorizer,
            key_prefix=sessmem_prefix,
            ttl_seconds=900,
            max_turns=6,
            owns_client=False,
        )

        query_service = GroundedQueryService(
            vector_store=qdrant_store,
            authorizer=authorizer,
            reranker=reranker,
            semantic_cache=semantic_cache,
            rerank_min_score=0.05,
        )
        answer_service = AnswerService(
            query_service=query_service,
            synthesizer=GroundedExtractiveSynthesizer(),
            session_memory=session_memory,
        )
        app = create_app(
            settings,
            query_service=query_service,
            answer_service=answer_service,
            authorizer=authorizer,
            artifact_store=artifact_store,
        )

        try:
            yield CanaryHarness(
                tenant_falcon=tenant_falcon,
                tenant_orion=tenant_orion,
                settings=settings,
                embedder=embedder,
                reranker=reranker,
                qdrant_store=qdrant_store,
                fga_client=fga_client,
                authorizer=authorizer,
                semantic_cache=semantic_cache,
                session_memory=session_memory,
                artifact_store=artifact_store,
                query_service=query_service,
                answer_service=answer_service,
                app=app,
            )
        finally:
            await query_service.aclose()
            await _teardown_isolated_stores(
                semantic_cache=semantic_cache,
                session_memory=session_memory,
                qdrant_store=qdrant_store,
                fga_client=fga_client,
                collection_name=collection_name,
                store_id=store_id,
                tenants=(tenant_falcon, tenant_orion),
            )
            clear_openfga_binding_cache()
            await dispose_runtime_engine()


async def _teardown_isolated_stores(
    *,
    semantic_cache: SemanticCacheService,
    session_memory: SessionMemoryStore,
    qdrant_store: QdrantHybridStore,
    fga_client: OpenFgaClient,
    collection_name: str,
    store_id: str,
    tenants: tuple[UUID, UUID],
) -> None:
    """Fault-isolated teardown: a failure in one store never orphans cleanup in the others."""
    failures: list[str] = []

    try:
        await session_memory.drop_keys_by_prefix()
    except Exception as exc:
        failures.append(f"redis_sessmem:{type(exc).__name__}")
    try:
        await semantic_cache.drop_index_and_keys()
    except Exception as exc:
        failures.append(f"redis:{type(exc).__name__}")
    try:
        await qdrant_store.client.delete_collection(collection_name)
    except Exception as exc:
        failures.append(f"qdrant:{type(exc).__name__}")
    try:
        await fga_client.delete_store(store_id)
    except Exception as exc:
        failures.append(f"openfga:{type(exc).__name__}")
    try:
        worker_cfg = get_worker_settings()
        for root in (worker_cfg.staging_dir, worker_cfg.document_artifact_dir):
            for tid in tenants:
                tenant_dir = root / tid.hex
                if tenant_dir.exists():
                    shutil.rmtree(tenant_dir, ignore_errors=True)
    except Exception as exc:
        failures.append(f"staging:{type(exc).__name__}")

    for tid in tenants:
        try:
            async with migration_tenant_session(tid) as cleanup:
                await cleanup.execute(
                    update(Document)
                    .where(Document.tenant_id == tid)
                    .values(active_version_id=None, active_version_num=None, parent_id=None)
                )
                await cleanup.execute(delete(TurnFeedback).where(TurnFeedback.tenant_id == tid))
                await cleanup.execute(
                    delete(ConversationTurnRecord).where(ConversationTurnRecord.tenant_id == tid)
                )
                await cleanup.execute(delete(Conversation).where(Conversation.tenant_id == tid))
                await cleanup.execute(delete(AuditLog).where(AuditLog.tenant_id == tid))
                await cleanup.execute(delete(PiiVaultEntry).where(PiiVaultEntry.tenant_id == tid))
                await cleanup.execute(
                    delete(DocumentTombstone).where(DocumentTombstone.tenant_id == tid)
                )
                for level in ("child", "parent"):
                    await cleanup.execute(
                        delete(DocumentChunk).where(
                            DocumentChunk.tenant_id == tid,
                            DocumentChunk.chunk_level == level,
                        )
                    )
                await cleanup.execute(
                    delete(DocumentVersion).where(DocumentVersion.tenant_id == tid)
                )
                await cleanup.execute(delete(Document).where(Document.tenant_id == tid))
                await cleanup.execute(delete(Tenant).where(Tenant.tenant_id == tid))
        except Exception as exc:
            failures.append(f"postgres:{type(exc).__name__}")

    if failures:
        msg = f"Canary teardown partial failures (cleanup of other stores completed): {failures}"
        raise RuntimeError(msg)
