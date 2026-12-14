"""Tenant-isolated AES-256-GCM encrypted staging store keeping raw content out of Hatchet DB."""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import time
from pathlib import Path
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from backend.app.security.context import NIL_UUID
from worker.app.config import get_worker_settings, purge_staging_document_dir
from worker.app.pii.config import PiiVaultSettings, get_pii_vault_settings
from worker.app.pii.crypto import (
    AES_GCM_NONCE_BYTES,
    AES_GCM_TAG_BYTES,
    VaultIntegrityError,
    derive_tenant_key,
)
from worker.app.workflows.contracts import ArtifactKind, StagedArtifactRef

_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_KINDS: frozenset[str] = frozenset({"request", "parsed", "scrubbed"})
_HEADER_BYTES = 2 + AES_GCM_NONCE_BYTES  # 2-byte big-endian key_version + 12-byte GCM nonce


class StagingIntegrityError(VaultIntegrityError):
    """Raised when staged artifact path, header, tenant AAD, or AES-GCM tag verification fails."""


def build_staging_aad(
    *,
    tenant_id: UUID,
    document_id: UUID,
    run_id: UUID,
    raw_bytes_sha256: str,
    kind: ArtifactKind,
    key_version: int,
) -> bytes:
    """Bind ciphertext to exact (tenant_id, document_id, run_id, sha256, kind, key_version)."""
    payload = json.dumps(
        {
            "document_id": str(document_id),
            "key_version": key_version,
            "kind": kind,
            "raw_bytes_sha256": raw_bytes_sha256,
            "run_id": str(run_id),
            "tenant_id": str(tenant_id),
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    return payload.encode("utf-8")


class EncryptedStagingStore:
    """Atomic 0600 filesystem staging encrypted with per-tenant HKDF staging subkeys."""

    def __init__(
        self,
        root_dir: Path | None = None,
        *,
        pii_settings: PiiVaultSettings | None = None,
    ) -> None:
        worker_settings = get_worker_settings()
        active_pii = pii_settings or get_pii_vault_settings()
        base_dir = root_dir if root_dir is not None else worker_settings.staging_dir
        self._root = base_dir.expanduser().resolve()
        self._master_key = active_pii.master_key_bytes()
        self._key_version = active_pii.pii_vault_key_version

    @property
    def root_dir(self) -> Path:
        """Resolved root staging directory."""
        return self._root

    def _ensure_dir_0700(self, directory: Path) -> None:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(directory, 0o700)

    def _artifact_path(self, ref: StagedArtifactRef) -> Path:
        if NIL_UUID in (ref.tenant_id, ref.document_id, ref.run_id):
            raise StagingIntegrityError("Nil UUID is forbidden in staged artifact reference.")
        tenant_hex = ref.tenant_id.hex
        doc_hex = ref.document_id.hex
        run_hex = ref.run_id.hex
        if (
            _HEX32_RE.fullmatch(tenant_hex) is None
            or _HEX32_RE.fullmatch(doc_hex) is None
            or _HEX32_RE.fullmatch(run_hex) is None
        ):
            raise StagingIntegrityError("Malformed hex UUID in staged artifact reference.")
        if _HEX64_RE.fullmatch(ref.raw_bytes_sha256) is None:
            raise StagingIntegrityError("Malformed SHA-256 digest in staged artifact reference.")
        if ref.kind not in _ALLOWED_KINDS:
            raise StagingIntegrityError(f"Unsupported staged artifact kind: {ref.kind!r}.")

        filename = f"{ref.raw_bytes_sha256}.{ref.kind}.bin"
        target = (self._root / tenant_hex / doc_hex / run_hex / filename).resolve()
        if not target.is_relative_to(self._root):
            raise StagingIntegrityError("Resolved artifact path escaped staging root.")
        return target

    def stage_bytes(self, ref: StagedArtifactRef, payload: bytes) -> StagedArtifactRef:
        """Encrypt payload with tenant staging subkey + AAD and write atomically with mode 0600."""
        if not isinstance(payload, bytes) or not payload:
            raise ValueError("Staging payload must be non-empty bytes.")

        target_path = self._artifact_path(ref)
        self._ensure_dir_0700(self._root)
        self._ensure_dir_0700(target_path.parent.parent.parent)
        self._ensure_dir_0700(target_path.parent.parent)
        self._ensure_dir_0700(target_path.parent)

        staging_key = derive_tenant_key(
            self._master_key,
            tenant_id=ref.tenant_id,
            purpose="staging",
            key_version=self._key_version,
        )
        aad = build_staging_aad(
            tenant_id=ref.tenant_id,
            document_id=ref.document_id,
            run_id=ref.run_id,
            raw_bytes_sha256=ref.raw_bytes_sha256,
            kind=ref.kind,
            key_version=self._key_version,
        )
        nonce = os.urandom(AES_GCM_NONCE_BYTES)
        ciphertext = AESGCM(staging_key).encrypt(nonce, payload, aad)
        envelope = self._key_version.to_bytes(2, byteorder="big") + nonce + ciphertext

        tmp_path = target_path.parent / f".{target_path.name}.{uuid4().hex}.tmp"
        fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(envelope)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target_path)
            os.chmod(target_path, 0o600)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise

        return ref

    def load_bytes(self, ref: StagedArtifactRef) -> bytes:
        """Authenticate and decrypt staged artifact strictly under ref.tenant_id's subkey + AAD."""
        target_path = self._artifact_path(ref)
        if not target_path.is_file():
            msg = f"Staged artifact not found for ({ref.tenant_id}, {ref.document_id}, {ref.kind})."
            raise FileNotFoundError(msg)

        envelope = target_path.read_bytes()
        if len(envelope) <= _HEADER_BYTES + AES_GCM_TAG_BYTES:
            raise StagingIntegrityError("Staged artifact envelope is truncated.")

        stored_version = int.from_bytes(envelope[:2], byteorder="big")
        if stored_version != self._key_version:
            msg = (
                f"Staged artifact key_version ({stored_version}) does not match active "
                f"key_version ({self._key_version})."
            )
            raise StagingIntegrityError(msg)

        nonce = envelope[2:_HEADER_BYTES]
        ciphertext = envelope[_HEADER_BYTES:]
        staging_key = derive_tenant_key(
            self._master_key,
            tenant_id=ref.tenant_id,
            purpose="staging",
            key_version=stored_version,
        )
        aad = build_staging_aad(
            tenant_id=ref.tenant_id,
            document_id=ref.document_id,
            run_id=ref.run_id,
            raw_bytes_sha256=ref.raw_bytes_sha256,
            kind=ref.kind,
            key_version=stored_version,
        )
        try:
            return AESGCM(staging_key).decrypt(nonce, ciphertext, aad)
        except InvalidTag:
            raise StagingIntegrityError(
                "Staged artifact AES-256-GCM authentication failed "
                "(forged tenant_id, run_id, or tampered file)."
            ) from None

    def delete_artifact(self, ref: StagedArtifactRef) -> None:
        """Immediately unlink a single consumed artifact (e.g. request/parsed after PII scrub)."""
        target_path = self._artifact_path(ref)
        target_path.unlink(missing_ok=True)

    def delete_run_artifacts(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        run_id: UUID,
    ) -> None:
        """Delete staged artifacts strictly for one (tenant_id, document_id, run_id) execution."""
        if NIL_UUID in (tenant_id, document_id, run_id):
            return
        run_dir = (self._root / tenant_id.hex / document_id.hex / run_id.hex).resolve()
        if not run_dir.is_relative_to(self._root):
            raise StagingIntegrityError("Run directory escaped staging root.")
        if run_dir.exists():
            shutil.rmtree(run_dir, ignore_errors=True)
        for parent_dir in (run_dir.parent, run_dir.parent.parent):
            if (
                parent_dir != self._root
                and parent_dir.exists()
                and parent_dir.is_relative_to(self._root)
            ):
                with contextlib.suppress(OSError):
                    parent_dir.rmdir()

    def delete_document_artifacts(self, *, tenant_id: UUID, document_id: UUID) -> None:
        """Delete all staged runs for (tenant_id, document_id) upon deletion or GDPR erasure."""
        if tenant_id == NIL_UUID or document_id == NIL_UUID:
            return
        try:
            purge_staging_document_dir(
                tenant_id=tenant_id,
                document_id=document_id,
                root_dir=self._root,
            )
        except ValueError as exc:
            raise StagingIntegrityError(str(exc)) from exc

    def purge_stale(self, *, max_age_seconds: int | None = None) -> int:
        """Remove abandoned staged files older than max_age_seconds and prune empty directories."""
        if not self._root.exists():
            return 0
        age_limit = (
            max_age_seconds
            if max_age_seconds is not None
            else get_worker_settings().staging_max_age_seconds
        )
        cutoff = time.time() - age_limit
        removed = 0
        touched_dirs: set[Path] = set()
        subdirs: list[Path] = []

        for path_item in self._root.rglob("*"):
            if path_item.is_dir():
                subdirs.append(path_item)
                continue
            if not path_item.is_file():
                continue
            try:
                if path_item.stat().st_mtime < cutoff:
                    path_item.unlink(missing_ok=True)
                    removed += 1
                    cur = path_item.parent
                    while cur != self._root and cur.is_relative_to(self._root):
                        touched_dirs.add(cur)
                        cur = cur.parent
            except OSError:
                continue

        for directory in sorted(subdirs, key=lambda p: len(p.parts), reverse=True):
            if directory == self._root or not directory.is_relative_to(self._root):
                continue
            try:
                if directory in touched_dirs or directory.stat().st_mtime < cutoff:
                    directory.rmdir()
            except OSError:
                continue

        return removed
