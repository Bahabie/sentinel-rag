"""Unit & API tests for Document Lifecycle API (upload, status, delete, sharing)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import jwt
import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr

from backend.app.api import document_routes
from backend.app.authz.identifiers import parse_principal_for_tenant
from backend.app.authz.service import DocumentShareTuple
from backend.app.core.config import Settings
from backend.app.db.models import AuditLog, Document, DocumentTombstone, DocumentVersion
from backend.app.documents.contracts import IngestionWorkflowInput
from backend.app.documents.deletion import DocumentDeletionService, TombstoneResult
from backend.app.documents.staging import EncryptedStagingStore
from backend.app.main import create_app
from worker.app.workflows.steps import classify_failure_code


def _test_settings(tmp_path: Path, **overrides: Any) -> Settings:
    master_key_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
    defaults: dict[str, Any] = {
        "environment": "test",
        "database_url": "postgresql+asyncpg://app_user:pw@127.0.0.1:6432/sentinel",
        "migration_database_url": "postgresql+asyncpg://migration_owner:pw@127.0.0.1:5432/sentinel",
        "jwt_secret_key": "test-only-hs256-signing-key-with-sufficient-entropy-0123456789",
        "pii_vault_encryption_key": SecretStr(master_key_b64),
        "worker_staging_dir": tmp_path / "staging",
        "document_artifact_dir": tmp_path / "documents",
        "document_upload_max_bytes": 4096,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _mint_jwt(
    settings: Settings,
    *,
    tenant_id: UUID,
    user_id: str,
    roles: tuple[str, ...],
) -> str:
    token = jwt.encode(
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
    return str(token)


class _FakeAuthorizer:
    """In-memory tenant-scoped OpenFGA authorizer matching OpenFgaAuthorizer methods used."""

    def __init__(self) -> None:
        # (tenant_id, document_id) -> set of (principal_type, principal_id, relation)
        self.tuples: dict[tuple[UUID, UUID], set[tuple[str, str, str]]] = {}
        self.fail_grant: Exception | None = None

    def _has_relation(
        self,
        tenant_id: UUID,
        document_id: UUID,
        user_id: str,
        relation: str,
    ) -> bool:
        entries = self.tuples.get((tenant_id, document_id), set())
        direct = {rel for pt, pid, rel in entries if pt == "user" and pid == user_id}
        if relation == "owner":
            return "owner" in direct
        if relation == "editor":
            return bool({"owner", "editor"}.intersection(direct))
        return bool({"owner", "editor", "viewer"}.intersection(direct))

    async def check_document_access(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        user_id: str,
        relation: str = "viewer",
    ) -> bool:
        return self._has_relation(tenant_id, document_id, user_id, relation)

    async def grant_document_user_relation(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        user_id: str,
        relation: str = "viewer",
        bind_tenant: bool = True,
    ) -> None:
        _ = bind_tenant
        if self.fail_grant is not None:
            raise self.fail_grant
        self.tuples.setdefault((tenant_id, document_id), set()).add(("user", user_id, relation))

    async def revoke_document_user_relation(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        user_id: str,
        relation: str = "viewer",
    ) -> None:
        self.tuples.setdefault((tenant_id, document_id), set()).discard(("user", user_id, relation))

    async def grant_document_group_relation(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        group_id: str,
        relation: str = "viewer",
    ) -> None:
        if self.fail_grant is not None:
            raise self.fail_grant
        self.tuples.setdefault((tenant_id, document_id), set()).add(("group", group_id, relation))

    async def revoke_document_group_relation(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        group_id: str,
        relation: str = "viewer",
    ) -> None:
        self.tuples.setdefault((tenant_id, document_id), set()).discard(
            ("group", group_id, relation)
        )

    async def list_document_shares(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
    ) -> tuple[DocumentShareTuple, ...]:
        out: list[DocumentShareTuple] = []
        for ptype, pid, rel in sorted(self.tuples.get((tenant_id, document_id), set())):
            out.append(
                DocumentShareTuple(
                    principal_type="user" if ptype == "user" else "group",
                    principal_id=pid,
                    relation=(
                        "owner" if rel == "owner" else ("editor" if rel == "editor" else "viewer")
                    ),
                )
            )
        return tuple(out)


class _FakeTrigger:
    def __init__(self, *, fail_exc: Exception | None = None) -> None:
        self.inputs: list[IngestionWorkflowInput] = []
        self.fail_exc = fail_exc

    async def trigger_ingestion(self, wf_input: IngestionWorkflowInput) -> str:
        if self.fail_exc is not None:
            raise self.fail_exc
        self.inputs.append(wf_input)
        return f"run-{len(self.inputs)}"


class _FakeDeletionService(DocumentDeletionService):
    def __init__(self) -> None:
        super().__init__(purge_after_days=30)
        self.calls: list[tuple[UUID, UUID, str, str]] = []
        self.fail_post_commit: Exception | None = None

    async def delete_document(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        deleted_by: str,
        reason: str = "user_request",
        purge_after_days: int | None = None,
        staging_dir: Path | None = None,
        document_artifact_dir: Path | None = None,
    ) -> TombstoneResult:
        _ = (purge_after_days, staging_dir, document_artifact_dir)
        self.calls.append((tenant_id, document_id, deleted_by, reason))
        if self.fail_post_commit is not None:
            raise self.fail_post_commit
        return TombstoneResult(
            tenant_id=tenant_id,
            document_id=document_id,
            tombstone_id=uuid4(),
            deleted_version=2,
            already_tombstoned=False,
            vault_entries_erased=3,
            purge_after=datetime.now(tz=UTC) + timedelta(days=30),
        )


class _FakeResult:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def first(self) -> Any:
        return self._rows[0] if self._rows else None


class _FakeDbStore:
    def __init__(self) -> None:
        self.docs: dict[tuple[UUID, UUID], Document] = {}
        self.versions: dict[tuple[UUID, UUID], DocumentVersion] = {}
        self.tombstones: dict[tuple[UUID, UUID], DocumentTombstone] = {}
        self.audits: list[AuditLog] = []
        self.fail_on_audit_action: str | None = None


class _FakeSession:
    def __init__(self, store: _FakeDbStore, tenant_id: UUID) -> None:
        self._store = store
        self._tenant_id = tenant_id
        self._pending: list[Any] = []

    def add(self, obj: Any) -> None:
        self._pending.append(obj)

    async def flush(self) -> None:
        now = datetime.now(tz=UTC)
        for obj in self._pending:
            if isinstance(obj, Document):
                if obj.created_at is None:
                    obj.created_at = now
                if obj.updated_at is None:
                    obj.updated_at = now
                self._store.docs[(obj.tenant_id, obj.id)] = obj
            elif isinstance(obj, AuditLog):
                if (
                    self._store.fail_on_audit_action is not None
                    and obj.action == self._store.fail_on_audit_action
                ):
                    raise RuntimeError("Simulated commit failure")
                self._store.audits.append(obj)
        self._pending.clear()

    async def scalar(self, stmt: Any) -> Any:
        sql = str(stmt)
        params = stmt.compile().params
        tid = self._tenant_id
        # Standalone tombstone existence lookup (not outer NOT EXISTS subquery)
        if sql.lstrip().startswith("SELECT document_tombstones."):
            doc_id = next(
                (
                    v
                    for k, v in params.items()
                    if k.startswith("document_id") and isinstance(v, UUID)
                ),
                None,
            )
            tb = self._store.tombstones.get((tid, doc_id)) if doc_id is not None else None
            return tb.id if tb is not None else None
        # Duplicate check on documents.content_sha256
        if "documents.content_sha256 =" in sql:
            sha = next(
                (v for k, v in params.items() if "content_sha256" in k and isinstance(v, str)),
                None,
            )
            for (t, did), doc in self._store.docs.items():
                if (
                    t == tid
                    and doc.status != "deleted"
                    and doc.content_sha256 == sha
                    and (t, did) not in self._store.tombstones
                ):
                    return doc.id
            return None
        # Duplicate check on document_versions.parse_metadata_json['raw_bytes_sha256']
        if "JOIN document_versions" in sql:
            raw_sha = next(
                (v for v in params.values() if isinstance(v, str) and len(v) == 64),
                None,
            )
            for (t, did), doc in self._store.docs.items():
                if t != tid or doc.status == "deleted" or (t, did) in self._store.tombstones:
                    continue
                ver = self._store.versions.get((t, did))
                if ver is not None and ver.parse_metadata_json.get("raw_bytes_sha256") == raw_sha:
                    return doc.id
            return None
        # Point lookup on documents.id
        if "FROM documents" in sql:
            doc_id = next(
                (v for k, v in params.items() if k.startswith("id_") and isinstance(v, UUID)),
                None,
            )
            doc = self._store.docs.get((tid, doc_id)) if doc_id is not None else None
            if doc is None:
                return None
            if "status !=" in sql and doc.status == "deleted":
                return None
            if (
                "NOT (EXISTS" in sql
                and doc_id is not None
                and (tid, doc_id) in self._store.tombstones
            ):
                return None
            return doc.id if "SELECT documents.id" in sql else doc
        return None

    async def execute(self, stmt: Any) -> _FakeResult:
        params = stmt.compile().params
        tid = self._tenant_id
        doc_id = next(
            (v for k, v in params.items() if k.startswith("id_") and isinstance(v, UUID)),
            None,
        )
        doc = self._store.docs.get((tid, doc_id)) if doc_id is not None else None
        if (
            doc is None
            or doc.status == "deleted"
            or (doc_id is not None and (tid, doc_id) in self._store.tombstones)
        ):
            return _FakeResult([])
        ver = self._store.versions.get((tid, doc_id)) if doc_id is not None else None
        return _FakeResult([(doc, ver)])


def _patch_fake_db(monkeypatch: pytest.MonkeyPatch, store: _FakeDbStore) -> None:
    @asynccontextmanager
    async def _fake_scoped_session(tenant_id: UUID) -> AsyncIterator[_FakeSession]:
        yield _FakeSession(store, tenant_id)

    monkeypatch.setattr(document_routes, "tenant_scoped_session", _fake_scoped_session)


def test_parse_principal_for_tenant_strict_bounds() -> None:
    tid = uuid4()
    other = uuid4()
    assert parse_principal_for_tenant(
        f"user:{tid}/alice@falcon.example", expected_tenant_id=tid
    ) == (
        "user",
        "alice@falcon.example",
    )
    assert parse_principal_for_tenant(f"group:{tid}/eng-team#member", expected_tenant_id=tid) == (
        "group",
        "eng-team",
    )
    assert parse_principal_for_tenant(f"tenant:{tid}", expected_tenant_id=tid) is None
    assert parse_principal_for_tenant(f"user:{other}/alice", expected_tenant_id=tid) is None
    assert parse_principal_for_tenant("user:*", expected_tenant_id=tid) is None
    assert parse_principal_for_tenant(f"group:{tid}/eng#owner", expected_tenant_id=tid) is None


def test_classify_failure_code_sanitizes_errors() -> None:
    from backend.app.documents.deletion import DocumentTombstonedError, DuplicateContentError
    from worker.app.parsers.base import DocumentParseError
    from worker.app.pii.scrubber import PiiScrubbingError

    assert classify_failure_code(DocumentParseError("bad pdf")) == "parse_error"
    assert classify_failure_code(DuplicateContentError("dup")) == "duplicate_content"
    assert classify_failure_code(PiiScrubbingError("pii")) == "pii_error"
    assert classify_failure_code(DocumentTombstonedError("gone")) == "tombstoned"
    assert classify_failure_code(ValueError("secret filename.pdf")) == "ingestion_failed"


async def test_upload_validates_rbac_size_archive_pii_title_and_grants_owner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _test_settings(tmp_path)
    store = _FakeDbStore()
    _patch_fake_db(monkeypatch, store)
    authz = _FakeAuthorizer()
    trigger = _FakeTrigger()
    staging = EncryptedStagingStore.from_settings(settings)

    app = create_app(
        settings,
        authorizer=authz,  # type: ignore[arg-type]
        staging_store=staging,
        ingestion_trigger=trigger,
    )
    tid = uuid4()
    reader_tok = _mint_jwt(settings, tenant_id=tid, user_id="reader1", roles=("reader",))
    analyst_tok = _mint_jwt(
        settings, tenant_id=tid, user_id="alice@falcon.example", roles=("analyst",)
    )

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Pure reader role -> 403
        r = await client.post(
            "/api/v1/documents",
            headers={"Authorization": f"Bearer {reader_tok}"},
            files={"file": ("note.txt", b"hello world", "text/plain")},
        )
        assert r.status_code == 403

        # 2. Oversized file -> 413
        r = await client.post(
            "/api/v1/documents",
            headers={"Authorization": f"Bearer {analyst_tok}"},
            files={"file": ("big.txt", b"x" * 5000, "text/plain")},
        )
        assert r.status_code == 413

        # 3. Archive-smuggled ZIP disguised as .md -> 422
        r = await client.post(
            "/api/v1/documents",
            headers={"Authorization": f"Bearer {analyst_tok}"},
            files={"file": ("evil.md", b"PK\x03\x04fakezip", "text/markdown")},
        )
        assert r.status_code == 422

        # 4. Bad PDF header -> 422
        r = await client.post(
            "/api/v1/documents",
            headers={"Authorization": f"Bearer {analyst_tok}"},
            files={"file": ("fake.pdf", b"not a pdf", "application/pdf")},
        )
        assert r.status_code == 422

        # 5. Valid upload -> 202, scrubs PII from title, grants OpenFGA owner, encrypts staging
        payload_bytes = b"# Falcon Spec\nStage-1 pressure is 318 bar.\n"
        r = await client.post(
            "/api/v1/documents",
            headers={"Authorization": f"Bearer {analyst_tok}"},
            files={"file": ("spec.md", payload_bytes, "text/markdown")},
            data={"title": "Briefing for alice@secret.example"},
        )
        assert r.status_code == 202
        body = r.json()
        doc_id = UUID(body["id"])
        assert body["status"] == "pending"
        assert body["ingestion_stage"] == "queued"
        assert body["hatchet_run_id"] == "run-1"
        assert "alice@secret.example" not in body["title"]
        assert "[REDACTED_EMAIL]" in body["title"]

        # Uploader automatically holds OpenFGA owner tuple
        assert await authz.check_document_access(
            tenant_id=tid,
            document_id=doc_id,
            user_id="alice@falcon.example",
            relation="owner",
        )
        # Hatchet payload contains zero raw content and staged file decrypts properly
        assert len(trigger.inputs) == 1
        wf_in = trigger.inputs[0]
        assert wf_in.raw_bytes_sha256 == hashlib.sha256(payload_bytes).hexdigest()
        decrypted = json.loads(staging.load_bytes(wf_in.request_ref).decode("utf-8"))
        assert base64.b64decode(decrypted["content_b64"]) == payload_bytes

        # 6. Duplicate content in same tenant -> generic 409 without leaking doc_id
        r_dup = await client.post(
            "/api/v1/documents",
            headers={"Authorization": f"Bearer {analyst_tok}"},
            files={"file": ("spec-copy.md", payload_bytes, "text/markdown")},
        )
        assert r_dup.status_code == 409
        assert str(doc_id) not in r_dup.text


async def test_upload_marks_failed_and_cleans_staging_on_trigger_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _test_settings(tmp_path)
    store = _FakeDbStore()
    _patch_fake_db(monkeypatch, store)
    authz = _FakeAuthorizer()
    trigger = _FakeTrigger(fail_exc=RuntimeError("hatchet down"))
    staging = EncryptedStagingStore.from_settings(settings)

    app = create_app(
        settings,
        authorizer=authz,  # type: ignore[arg-type]
        staging_store=staging,
        ingestion_trigger=trigger,
    )
    tid = uuid4()
    tok = _mint_jwt(settings, tenant_id=tid, user_id="alice@falcon.example", roles=("analyst",))

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r = await client.post(
            "/api/v1/documents",
            headers={"Authorization": f"Bearer {tok}"},
            files={"file": ("note.txt", b"hello enqueue failure", "text/plain")},
        )
        assert r.status_code == 503
        assert len(store.docs) == 1
        doc = next(iter(store.docs.values()))
        assert doc.status == "failed"
        assert doc.metadata_json["failure_code"] == "enqueue_failed"
        # No orphaned encrypted staging files left behind
        assert not any(settings.worker_staging_dir.rglob("*.bin"))


async def test_detail_share_last_owner_revert_and_delete_authorization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _test_settings(tmp_path)
    store = _FakeDbStore()
    _patch_fake_db(monkeypatch, store)
    authz = _FakeAuthorizer()
    deleter = _FakeDeletionService()

    tid = uuid4()
    doc_id = uuid4()
    ver_id = uuid4()
    now = datetime.now(tz=UTC)
    store.docs[(tid, doc_id)] = Document(
        tenant_id=tid,
        id=doc_id,
        title="Falcon Launch Spec",
        source_uri=f"sentinel://upload/{doc_id.hex}/pdf",
        content_sha256="a" * 64,
        mime_type="application/pdf",
        status="ready",
        active_version_id=ver_id,
        active_version_num=2,
        metadata_json={"ingestion_stage": "ready"},
        created_by="alice@falcon.example",
        created_at=now,
        updated_at=now,
    )
    store.versions[(tid, doc_id)] = DocumentVersion(
        tenant_id=tid,
        id=ver_id,
        document_id=doc_id,
        version_num=2,
        content_sha256="a" * 64,
        parser_name="docling",
        parser_version="2.0",
        status="ready",
        page_count=4,
        parse_metadata_json={"pii_redaction_count": 3},
        created_at=now,
        updated_at=now,
    )
    await authz.grant_document_user_relation(
        tenant_id=tid,
        document_id=doc_id,
        user_id="alice@falcon.example",
        relation="owner",
    )
    await authz.grant_document_user_relation(
        tenant_id=tid,
        document_id=doc_id,
        user_id="alex@partner.example",
        relation="viewer",
    )

    app = create_app(
        settings,
        authorizer=authz,  # type: ignore[arg-type]
        deletion_service=deleter,
    )
    owner_tok = _mint_jwt(
        settings, tenant_id=tid, user_id="alice@falcon.example", roles=("analyst",)
    )
    viewer_tok = _mint_jwt(
        settings, tenant_id=tid, user_id="alex@partner.example", roles=("analyst",)
    )
    other_tenant_tok = _mint_jwt(
        settings, tenant_id=uuid4(), user_id="bob@orion.example", roles=("admin",)
    )

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Cross-tenant admin gets 403
        r = await client.get(
            f"/api/v1/documents/{doc_id}",
            headers={"Authorization": f"Bearer {other_tenant_tok}"},
        )
        assert r.status_code == 403

        # Owner gets detail with can_share=True, can_delete=True
        r = await client.get(
            f"/api/v1/documents/{doc_id}",
            headers={"Authorization": f"Bearer {owner_tok}"},
        )
        assert r.status_code == 200
        detail = r.json()
        assert detail["can_share"] is True
        assert detail["can_delete"] is True
        assert detail["pii_redaction_count"] == 3

        # Viewer gets detail with can_share=False, can_delete=False
        r = await client.get(
            f"/api/v1/documents/{doc_id}",
            headers={"Authorization": f"Bearer {viewer_tok}"},
        )
        assert r.status_code == 200
        assert r.json()["can_share"] is False

        # Viewer cannot list shares or delete
        assert (
            await client.get(
                f"/api/v1/documents/{doc_id}/shares",
                headers={"Authorization": f"Bearer {viewer_tok}"},
            )
        ).status_code == 403
        assert (
            await client.delete(
                f"/api/v1/documents/{doc_id}",
                headers={"Authorization": f"Bearer {viewer_tok}"},
            )
        ).status_code == 403

        # Reject Zanzibar wildcard principal
        assert (
            await client.post(
                f"/api/v1/documents/{doc_id}/shares",
                headers={"Authorization": f"Bearer {owner_tok}"},
                json={"principal_type": "user", "principal_id": "user:*", "relation": "viewer"},
            )
        ).status_code == 422

        # Last-owner guard -> 409
        r_last = await client.delete(
            f"/api/v1/documents/{doc_id}/shares",
            headers={"Authorization": f"Bearer {owner_tok}"},
            params={
                "principal_type": "user",
                "principal_id": "alice@falcon.example",
                "relation": "owner",
            },
        )
        assert r_last.status_code == 409

        # Grant group share, list, then revoke
        assert (
            await client.post(
                f"/api/v1/documents/{doc_id}/shares",
                headers={"Authorization": f"Bearer {owner_tok}"},
                json={"principal_type": "group", "principal_id": "eng-team", "relation": "editor"},
            )
        ).status_code == 200
        shares_resp = await client.get(
            f"/api/v1/documents/{doc_id}/shares",
            headers={"Authorization": f"Bearer {owner_tok}"},
        )
        assert shares_resp.status_code == 200
        assert any(
            s["principal_type"] == "group" and s["principal_id"] == "eng-team"
            for s in shares_resp.json()["shares"]
        )
        assert (
            await client.delete(
                f"/api/v1/documents/{doc_id}/shares",
                headers={"Authorization": f"Bearer {owner_tok}"},
                params={
                    "principal_type": "group",
                    "principal_id": "eng-team",
                    "relation": "editor",
                },
            )
        ).status_code == 200

        # Owner can delete -> tombstone + external cleanup
        r_del = await client.delete(
            f"/api/v1/documents/{doc_id}",
            headers={"Authorization": f"Bearer {owner_tok}"},
        )
        assert r_del.status_code == 200
        del_body = r_del.json()
        assert del_body["status"] == "deleted"
        assert del_body["external_cleanup_complete"] is True
        assert del_body["vault_entries_erased"] == 3
        assert deleter.calls == [(tid, doc_id, "alice@falcon.example", "user_request")]


async def test_share_grant_audit_failure_reverts_no_stale_tuple_and_preserves_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _test_settings(tmp_path)
    store = _FakeDbStore()
    _patch_fake_db(monkeypatch, store)
    authz = _FakeAuthorizer()

    tid = uuid4()
    doc_id = uuid4()
    now = datetime.now(tz=UTC)
    store.docs[(tid, doc_id)] = Document(
        tenant_id=tid,
        id=doc_id,
        title="Audit Guard Spec",
        source_uri=f"sentinel://upload/{doc_id.hex}/txt",
        content_sha256="b" * 64,
        mime_type="text/plain",
        status="ready",
        metadata_json={"ingestion_stage": "ready"},
        created_by="alice@falcon.example",
        created_at=now,
        updated_at=now,
    )
    await authz.grant_document_user_relation(
        tenant_id=tid,
        document_id=doc_id,
        user_id="alice@falcon.example",
        relation="owner",
    )
    store.fail_on_audit_action = "document.share.grant"

    app = create_app(settings, authorizer=authz)  # type: ignore[arg-type]
    owner_tok = _mint_jwt(
        settings, tenant_id=tid, user_id="alice@falcon.example", roles=("analyst",)
    )

    async with AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://test",
    ) as client:
        r = await client.post(
            f"/api/v1/documents/{doc_id}/shares",
            headers={"Authorization": f"Bearer {owner_tok}"},
            json={
                "principal_type": "user",
                "principal_id": "carol@falcon.example",
                "relation": "viewer",
            },
        )
        assert r.status_code == 500
        # Pre-commit flush failed before OpenFGA write -> zero unauthorized tuple granted
        assert not await authz.check_document_access(
            tenant_id=tid,
            document_id=doc_id,
            user_id="carol@falcon.example",
            relation="viewer",
        )


async def test_worker_stage_and_failure_transitions_preserve_ready_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify pending->processing stages, pending->failed, and v2 fail keeps v1 ready."""
    from worker.app.workflows import steps as worker_steps

    store = _FakeDbStore()
    tid = uuid4()
    pending_id = uuid4()
    ready_id = uuid4()
    ver_id = uuid4()
    now = datetime.now(tz=UTC)

    store.docs[(tid, pending_id)] = Document(
        tenant_id=tid,
        id=pending_id,
        title="New Pending Doc",
        source_uri=f"sentinel://upload/{pending_id.hex}/pdf",
        content_sha256="c" * 64,
        mime_type="application/pdf",
        status="pending",
        metadata_json={"ingestion_stage": "queued"},
        created_by="alice@falcon.example",
        created_at=now,
        updated_at=now,
    )
    store.docs[(tid, ready_id)] = Document(
        tenant_id=tid,
        id=ready_id,
        title="Live Ready Doc",
        source_uri=f"sentinel://upload/{ready_id.hex}/pdf",
        content_sha256="d" * 64,
        mime_type="application/pdf",
        status="ready",
        active_version_id=ver_id,
        active_version_num=1,
        metadata_json={"ingestion_stage": "ready"},
        created_by="alice@falcon.example",
        created_at=now,
        updated_at=now,
    )

    @asynccontextmanager
    async def _fake_step_session(
        tenant_id: UUID,
        session_factory: Any = None,
    ) -> AsyncIterator[_FakeSession]:
        _ = session_factory
        yield _FakeSession(store, tenant_id)

    async def _noop_lock(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(worker_steps, "tenant_scoped_session", _fake_step_session)
    monkeypatch.setattr(worker_steps, "acquire_document_lock", _noop_lock)

    await worker_steps.update_document_ingestion_stage(
        tenant_id=tid,
        document_id=pending_id,
        stage="parsing",
        set_processing=True,
    )
    assert store.docs[(tid, pending_id)].status == "processing"
    assert store.docs[(tid, pending_id)].metadata_json["ingestion_stage"] == "parsing"

    await worker_steps.update_document_ingestion_stage(
        tenant_id=tid,
        document_id=pending_id,
        stage="scrubbing",
    )
    assert store.docs[(tid, pending_id)].metadata_json["ingestion_stage"] == "scrubbing"

    await worker_steps.mark_document_failed(
        tenant_id=tid,
        document_id=pending_id,
        failure_code="parse_error",
    )
    assert store.docs[(tid, pending_id)].status == "failed"
    assert store.docs[(tid, pending_id)].metadata_json["failure_code"] == "parse_error"
    assert store.docs[(tid, pending_id)].metadata_json["ingestion_stage"] == "failed"

    # Failed v2 on an already-ready document must preserve status='ready'
    await worker_steps.mark_document_failed(
        tenant_id=tid,
        document_id=ready_id,
        failure_code="duplicate_content",
    )
    assert store.docs[(tid, ready_id)].status == "ready"
    assert store.docs[(tid, ready_id)].metadata_json["failure_code"] == "duplicate_content"
    assert len(store.audits) == 2


async def test_upload_supports_ooxml_html_and_pdf_ocr_toggle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Upload accepts valid DOCX/HTML, rejects macro DOCX, and stages do_ocr only for PDFs."""
    import zipfile
    from io import BytesIO

    settings = _test_settings(tmp_path)
    store = _FakeDbStore()
    authz = _FakeAuthorizer()
    trigger = _FakeTrigger()
    staging = EncryptedStagingStore(
        root_dir=settings.worker_staging_dir,
        master_key=base64.b64decode(settings.pii_vault_encryption_key.get_secret_value()),  # type: ignore[union-attr]
        key_version=1,
    )

    @asynccontextmanager
    async def _fake_session(
        tenant_id: UUID,
        session_factory: Any = None,
    ) -> AsyncIterator[_FakeSession]:
        _ = session_factory
        yield _FakeSession(store, tenant_id)

    monkeypatch.setattr(document_routes, "tenant_scoped_session", _fake_session)

    app = create_app(
        settings,
        authorizer=authz,  # type: ignore[arg-type]
        staging_store=staging,
        ingestion_trigger=trigger,
    )
    tid = uuid4()
    tok = _mint_jwt(settings, tenant_id=tid, user_id="alice@falcon.example", roles=("analyst",))

    def _zip(entries: dict[str, bytes]) -> bytes:
        buf = BytesIO()
        with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for k, v in entries.items():
                zf.writestr(k, v)
        return buf.getvalue()

    valid_docx = _zip(
        {
            "[Content_Types].xml": b'<?xml version="1.0"?><Types/>',
            "word/document.xml": b'<?xml version="1.0"?><w:document/>',
        }
    )
    macro_docx = _zip(
        {
            "[Content_Types].xml": b'<?xml version="1.0"?><Types/>',
            "word/document.xml": b'<?xml version="1.0"?><w:document/>',
            "word/vbaProject.bin": b"macro",
        }
    )

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Macro DOCX rejected
        r_bad = await client.post(
            "/api/v1/documents",
            headers={"Authorization": f"Bearer {tok}"},
            files={
                "file": (
                    "macro.docx",
                    macro_docx,
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                )
            },
        )
        assert r_bad.status_code == 422

        # Valid DOCX accepted; do_ocr=true ignored for non-PDF
        r_docx = await client.post(
            "/api/v1/documents",
            headers={"Authorization": f"Bearer {tok}"},
            files={
                "file": (
                    "report.docx",
                    valid_docx,
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                )
            },
            data={"do_ocr": "true"},
        )
        assert r_docx.status_code == 202
        docx_wf = trigger.inputs[-1]
        docx_env = json.loads(staging.load_bytes(docx_wf.request_ref).decode("utf-8"))
        assert "do_ocr" not in docx_env["metadata"]

        # Valid HTML accepted
        r_html = await client.post(
            "/api/v1/documents",
            headers={"Authorization": f"Bearer {tok}"},
            files={"file": ("notes.html", b"<h1>Hello</h1><p>World</p>", "text/html")},
        )
        assert r_html.status_code == 202

        # Valid PDF with do_ocr=true carries do_ocr in staged envelope
        r_pdf = await client.post(
            "/api/v1/documents",
            headers={"Authorization": f"Bearer {tok}"},
            files={"file": ("scan.pdf", b"%PDF-1.4\n%fake-scan\n", "application/pdf")},
            data={"do_ocr": "true"},
        )
        assert r_pdf.status_code == 202
        pdf_wf = trigger.inputs[-1]
        pdf_env = json.loads(staging.load_bytes(pdf_wf.request_ref).decode("utf-8"))
        assert pdf_env["metadata"]["do_ocr"] is True
