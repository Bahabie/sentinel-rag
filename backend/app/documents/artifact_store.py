"""Per-tenant AES-256-GCM encrypted PDF artifact + PII redaction BBox store on local disk."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
import struct
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from backend.app.core.config import Settings
from backend.app.crypto.hkdf_aead import (
    AES_GCM_NONCE_BYTES,
    AES_GCM_TAG_BYTES,
    VaultIntegrityError,
    decode_and_validate_master_key,
    derive_tenant_key,
    require_non_nil_crypto_uuid,
    validate_crypto_key_version,
)
from backend.app.retrieval.expansion import (
    BBoxValidationError,
    ValidatedBBox,
    parse_and_validate_chunk_bboxes,
)
from backend.app.security.context import NIL_UUID

_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ENVELOPE_HEADER_BYTES = 2 + AES_GCM_NONCE_BYTES
_PAYLOAD_MAGIC = b"SPDF"
_PAYLOAD_FRAME_HEADER_BYTES = 8  # 4-byte magic + 4-byte big-endian metadata JSON byte length
DEFAULT_MAX_ENVELOPE_BYTES = 64 * 1024 * 1024  # 64 MiB strict encrypted envelope ceiling


class DocumentArtifactIntegrityError(VaultIntegrityError):
    """Raised when encrypted PDF artifact path, AAD, header, or AES-GCM tag verification fails."""


@dataclass(frozen=True, slots=True)
class DecryptedPdfArtifact:
    """Authenticated PDF bytes paired with their cryptographically bound PII redaction BBoxes."""

    pdf_bytes: bytes
    raw_bytes_sha256: str
    redaction_bboxes: tuple[ValidatedBBox, ...]


def _build_version_artifact_aad(
    *,
    tenant_id: UUID,
    document_id: UUID,
    version_id: UUID,
    key_version: int,
) -> bytes:
    payload = json.dumps(
        {
            "artifact": "source_pdf_bundle_v1",
            "document_id": str(document_id),
            "key_version": key_version,
            "tenant_id": str(tenant_id),
            "version_id": str(version_id),
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    return payload.encode("utf-8")


def _build_pending_run_aad(
    *,
    tenant_id: UUID,
    document_id: UUID,
    run_id: UUID,
    raw_bytes_sha256: str,
    key_version: int,
) -> bytes:
    payload = json.dumps(
        {
            "artifact": "pending_source_pdf_v1",
            "document_id": str(document_id),
            "key_version": key_version,
            "raw_bytes_sha256": raw_bytes_sha256,
            "run_id": str(run_id),
            "tenant_id": str(tenant_id),
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    return payload.encode("utf-8")


def _normalize_bbox_dicts(bboxes: Sequence[Any]) -> list[dict[str, Any]]:
    """Convert NormalizedBBox, ValidatedBBox, or JSON dicts into validated canonical dicts."""
    raw_dicts: list[dict[str, Any]] = []
    for item in bboxes:
        to_json = getattr(item, "to_json_dict", None)
        if callable(to_json):
            converted = to_json()
            if not isinstance(converted, dict):
                raise DocumentArtifactIntegrityError("Malformed NormalizedBBox.to_json_dict().")
            raw_dicts.append(converted)
        elif isinstance(item, ValidatedBBox):
            raw_dicts.append(
                {
                    "page_no": item.page_no,
                    "bbox": [item.bbox[0], item.bbox[1], item.bbox[2], item.bbox[3]],
                }
            )
        elif isinstance(item, dict):
            raw_dicts.append(item)
        else:
            raise DocumentArtifactIntegrityError(
                f"Unsupported redaction bbox item type: {type(item).__name__}."
            )
    validated = parse_and_validate_chunk_bboxes(raw_dicts)
    return [
        {
            "page_no": box.page_no,
            "bbox": [box.bbox[0], box.bbox[1], box.bbox[2], box.bbox[3]],
        }
        for box in validated
    ]


def _pack_pdf_bundle(
    *,
    pdf_bytes: bytes,
    raw_bytes_sha256: str,
    redaction_bboxes: Sequence[Any],
) -> bytes:
    if not isinstance(pdf_bytes, bytes) or not pdf_bytes:
        raise ValueError("PDF artifact bytes must be non-empty.")
    if b"%PDF-" not in pdf_bytes[:1024]:
        raise ValueError("PDF artifact payload is missing %PDF- header signature.")
    if not isinstance(raw_bytes_sha256, str) or _HEX64_RE.fullmatch(raw_bytes_sha256) is None:
        raise ValueError("raw_bytes_sha256 must be a 64-char lowercase hex SHA-256 digest.")

    meta_bytes = json.dumps(
        {
            "raw_bytes_sha256": raw_bytes_sha256,
            "redaction_bboxes": _normalize_bbox_dicts(redaction_bboxes),
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return _PAYLOAD_MAGIC + struct.pack(">I", len(meta_bytes)) + meta_bytes + pdf_bytes


def _unpack_pdf_bundle(plaintext: bytes) -> DecryptedPdfArtifact:
    if len(plaintext) <= _PAYLOAD_FRAME_HEADER_BYTES or plaintext[:4] != _PAYLOAD_MAGIC:
        raise DocumentArtifactIntegrityError("Decrypted PDF bundle header magic mismatch.")
    (meta_len,) = struct.unpack(">I", plaintext[4:8])
    meta_end = _PAYLOAD_FRAME_HEADER_BYTES + meta_len
    if meta_len == 0 or meta_end >= len(plaintext):
        raise DocumentArtifactIntegrityError("Decrypted PDF bundle frame length is corrupt.")
    try:
        meta = json.loads(plaintext[_PAYLOAD_FRAME_HEADER_BYTES:meta_end].decode("utf-8"))
        raw_sha = str(meta["raw_bytes_sha256"])
        bboxes = parse_and_validate_chunk_bboxes(meta.get("redaction_bboxes", []))
    except (KeyError, TypeError, ValueError, BBoxValidationError) as exc:
        raise DocumentArtifactIntegrityError("Decrypted PDF bundle metadata is invalid.") from exc
    if _HEX64_RE.fullmatch(raw_sha) is None:
        raise DocumentArtifactIntegrityError("Decrypted PDF bundle SHA-256 is invalid.")
    pdf_bytes = plaintext[meta_end:]
    if b"%PDF-" not in pdf_bytes[:1024]:
        raise DocumentArtifactIntegrityError("Decrypted PDF payload missing %PDF- header.")
    if hashlib.sha256(pdf_bytes).hexdigest() != raw_sha:
        raise DocumentArtifactIntegrityError(
            "Decrypted PDF payload SHA-256 does not match authenticated metadata digest."
        )
    return DecryptedPdfArtifact(
        pdf_bytes=pdf_bytes,
        raw_bytes_sha256=raw_sha,
        redaction_bboxes=bboxes,
    )


class EncryptedDocumentArtifactStore:
    """Atomic 0600 filesystem store sealing source PDFs + PII redaction BBoxes per tenant."""

    def __init__(
        self,
        *,
        root_dir: Path,
        master_key: bytes,
        key_version: int = 1,
        max_envelope_bytes: int = DEFAULT_MAX_ENVELOPE_BYTES,
    ) -> None:
        if not isinstance(master_key, bytes) or len(master_key) != 32:
            raise ValueError("master_key must be exactly 32 bytes.")
        if (
            isinstance(max_envelope_bytes, bool)
            or not isinstance(max_envelope_bytes, int)
            or max_envelope_bytes <= _ENVELOPE_HEADER_BYTES + AES_GCM_TAG_BYTES
        ):
            raise ValueError("max_envelope_bytes must be a positive integer above header size.")
        validate_crypto_key_version(key_version)
        self._root = root_dir.expanduser().resolve()
        self._master_key = master_key
        self._key_version = key_version
        self._max_envelope_bytes = max_envelope_bytes

    @classmethod
    def from_settings(cls, settings: Settings) -> EncryptedDocumentArtifactStore:
        """Construct EncryptedDocumentArtifactStore from explicit validated Settings."""
        if settings.pii_vault_encryption_key is None:
            raise ValueError(
                "PII_VAULT_ENCRYPTION_KEY is required to initialize EncryptedDocumentArtifactStore."
            )
        master_key = decode_and_validate_master_key(
            settings.pii_vault_encryption_key.get_secret_value()
        )
        return cls(
            root_dir=settings.document_artifact_dir,
            master_key=master_key,
            key_version=settings.pii_vault_key_version,
            max_envelope_bytes=settings.pdf_max_envelope_bytes,
        )

    @property
    def root_dir(self) -> Path:
        """Resolved root directory for encrypted document artifacts."""
        return self._root

    def _ensure_dir_0700(self, directory: Path) -> None:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(directory, 0o700)

    def _version_pdf_path(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        version_id: UUID,
    ) -> Path:
        checked_tid = require_non_nil_crypto_uuid(tenant_id, field_name="tenant_id")
        checked_did = require_non_nil_crypto_uuid(document_id, field_name="document_id")
        checked_vid = require_non_nil_crypto_uuid(version_id, field_name="version_id")
        if (
            _HEX32_RE.fullmatch(checked_tid.hex) is None
            or _HEX32_RE.fullmatch(checked_did.hex) is None
            or _HEX32_RE.fullmatch(checked_vid.hex) is None
        ):
            raise DocumentArtifactIntegrityError("Malformed hex UUID in artifact coordinates.")
        target = (
            self._root / checked_tid.hex / checked_did.hex / checked_vid.hex / "source.pdf.enc"
        ).resolve()
        if not target.is_relative_to(self._root):
            raise DocumentArtifactIntegrityError("Resolved PDF artifact path escaped root_dir.")
        return target

    def _pending_run_path(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        run_id: UUID,
    ) -> Path:
        checked_tid = require_non_nil_crypto_uuid(tenant_id, field_name="tenant_id")
        checked_did = require_non_nil_crypto_uuid(document_id, field_name="document_id")
        checked_rid = require_non_nil_crypto_uuid(run_id, field_name="run_id")
        target = (
            self._root
            / checked_tid.hex
            / checked_did.hex
            / ".pending"
            / f"{checked_rid.hex}.pdf.enc"
        ).resolve()
        if not target.is_relative_to(self._root):
            raise DocumentArtifactIntegrityError("Resolved pending PDF path escaped root_dir.")
        return target

    def _write_encrypted_atomic(
        self,
        *,
        target_path: Path,
        tenant_id: UUID,
        aad: bytes,
        plaintext: bytes,
    ) -> None:
        self._ensure_dir_0700(self._root)
        self._ensure_dir_0700(target_path.parent.parent.parent)
        self._ensure_dir_0700(target_path.parent.parent)
        self._ensure_dir_0700(target_path.parent)

        subkey = derive_tenant_key(
            self._master_key,
            tenant_id=tenant_id,
            purpose="doc_artifact",
            key_version=self._key_version,
        )
        nonce = os.urandom(AES_GCM_NONCE_BYTES)
        ciphertext = AESGCM(subkey).encrypt(nonce, plaintext, aad)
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

    def _read_and_decrypt(
        self,
        *,
        target_path: Path,
        tenant_id: UUID,
        aad_builder: Any,
    ) -> bytes:
        try:
            st = target_path.stat()
        except FileNotFoundError:
            raise FileNotFoundError("Encrypted PDF artifact not found.") from None
        if not stat.S_ISREG(st.st_mode):
            raise FileNotFoundError("Encrypted PDF artifact not found.")
        if st.st_size > self._max_envelope_bytes:
            msg = (
                f"Encrypted PDF artifact envelope ({st.st_size} bytes) exceeds maximum "
                f"allowed ceiling ({self._max_envelope_bytes} bytes)."
            )
            raise DocumentArtifactIntegrityError(msg)

        with target_path.open("rb") as handle:
            fd_stat = os.fstat(handle.fileno())
            if fd_stat.st_size > self._max_envelope_bytes:
                msg = (
                    f"Encrypted PDF artifact envelope ({fd_stat.st_size} bytes) exceeds maximum "
                    f"allowed ceiling ({self._max_envelope_bytes} bytes)."
                )
                raise DocumentArtifactIntegrityError(msg)
            envelope = handle.read(self._max_envelope_bytes + 1)

        if len(envelope) > self._max_envelope_bytes:
            raise DocumentArtifactIntegrityError(
                "Encrypted PDF artifact envelope grew beyond maximum allowed ceiling during read."
            )
        if len(envelope) <= _ENVELOPE_HEADER_BYTES + AES_GCM_TAG_BYTES:
            raise DocumentArtifactIntegrityError("Encrypted PDF artifact envelope is truncated.")
        stored_version = int.from_bytes(envelope[:2], byteorder="big")
        if stored_version != self._key_version:
            msg = (
                f"PDF artifact key_version ({stored_version}) does not match active "
                f"key_version ({self._key_version})."
            )
            raise DocumentArtifactIntegrityError(msg)
        nonce = envelope[2:_ENVELOPE_HEADER_BYTES]
        ciphertext = envelope[_ENVELOPE_HEADER_BYTES:]
        subkey = derive_tenant_key(
            self._master_key,
            tenant_id=tenant_id,
            purpose="doc_artifact",
            key_version=stored_version,
        )
        aad: bytes = aad_builder(stored_version)
        try:
            return AESGCM(subkey).decrypt(nonce, ciphertext, aad)
        except InvalidTag:
            raise DocumentArtifactIntegrityError(
                "PDF artifact AES-256-GCM authentication failed (mismatched tenant, AAD, or data)."
            ) from None

    def has_pdf_artifact(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        version_id: UUID,
    ) -> bool:
        """Return True if an encrypted source.pdf.enc exists for (tenant, document, version)."""
        return self._version_pdf_path(
            tenant_id=tenant_id,
            document_id=document_id,
            version_id=version_id,
        ).is_file()

    def save_pdf_artifact(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        version_id: UUID,
        raw_bytes_sha256: str,
        pdf_bytes: bytes,
        redaction_bboxes: Sequence[Any] = (),
    ) -> Path:
        """Seal PDF bytes + PII redaction BBoxes into <version_hex>/source.pdf.enc (mode 0600)."""
        target = self._version_pdf_path(
            tenant_id=tenant_id,
            document_id=document_id,
            version_id=version_id,
        )
        packed = _pack_pdf_bundle(
            pdf_bytes=pdf_bytes,
            raw_bytes_sha256=raw_bytes_sha256,
            redaction_bboxes=redaction_bboxes,
        )
        aad = _build_version_artifact_aad(
            tenant_id=tenant_id,
            document_id=document_id,
            version_id=version_id,
            key_version=self._key_version,
        )
        self._write_encrypted_atomic(
            target_path=target,
            tenant_id=tenant_id,
            aad=aad,
            plaintext=packed,
        )
        return target

    def load_pdf_artifact(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        version_id: UUID,
    ) -> DecryptedPdfArtifact:
        """Authenticate and decrypt <version_hex>/source.pdf.enc along with PII redaction BBoxes."""
        target = self._version_pdf_path(
            tenant_id=tenant_id,
            document_id=document_id,
            version_id=version_id,
        )
        plaintext = self._read_and_decrypt(
            target_path=target,
            tenant_id=tenant_id,
            aad_builder=lambda kv: _build_version_artifact_aad(
                tenant_id=tenant_id,
                document_id=document_id,
                version_id=version_id,
                key_version=kv,
            ),
        )
        return _unpack_pdf_bundle(plaintext)

    def stage_pending_run_pdf(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        run_id: UUID,
        raw_bytes_sha256: str,
        pdf_bytes: bytes,
        redaction_bboxes: Sequence[Any] = (),
    ) -> Path:
        """Stage encrypted PDF + PII BBoxes for a workflow run before version_id is assigned."""
        target = self._pending_run_path(
            tenant_id=tenant_id,
            document_id=document_id,
            run_id=run_id,
        )
        packed = _pack_pdf_bundle(
            pdf_bytes=pdf_bytes,
            raw_bytes_sha256=raw_bytes_sha256,
            redaction_bboxes=redaction_bboxes,
        )
        aad = _build_pending_run_aad(
            tenant_id=tenant_id,
            document_id=document_id,
            run_id=run_id,
            raw_bytes_sha256=raw_bytes_sha256,
            key_version=self._key_version,
        )
        self._write_encrypted_atomic(
            target_path=target,
            tenant_id=tenant_id,
            aad=aad,
            plaintext=packed,
        )
        return target

    def load_pending_run_pdf(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        run_id: UUID,
        raw_bytes_sha256: str,
    ) -> DecryptedPdfArtifact | None:
        """Load a run-staged PDF bundle if present, returning None when absent."""
        target = self._pending_run_path(
            tenant_id=tenant_id,
            document_id=document_id,
            run_id=run_id,
        )
        if not target.is_file():
            return None
        plaintext = self._read_and_decrypt(
            target_path=target,
            tenant_id=tenant_id,
            aad_builder=lambda kv: _build_pending_run_aad(
                tenant_id=tenant_id,
                document_id=document_id,
                run_id=run_id,
                raw_bytes_sha256=raw_bytes_sha256,
                key_version=kv,
            ),
        )
        return _unpack_pdf_bundle(plaintext)

    def delete_pending_run_pdf(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        run_id: UUID,
    ) -> None:
        """Unlink run-staged pending PDF artifact and prune empty .pending/parent directories."""
        if NIL_UUID in (tenant_id, document_id, run_id):
            return
        target = self._pending_run_path(
            tenant_id=tenant_id,
            document_id=document_id,
            run_id=run_id,
        )
        target.unlink(missing_ok=True)
        for directory in (target.parent, target.parent.parent, target.parent.parent.parent):
            if (
                directory != self._root
                and directory.exists()
                and directory.is_relative_to(self._root)
            ):
                with contextlib.suppress(OSError):
                    directory.rmdir()

    def delete_version_artifact(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        version_id: UUID,
    ) -> None:
        """Delete a single version directory (e.g., on uncommitted rollback)."""
        if NIL_UUID in (tenant_id, document_id, version_id):
            return
        version_dir = self._version_pdf_path(
            tenant_id=tenant_id,
            document_id=document_id,
            version_id=version_id,
        ).parent
        if version_dir.exists() and version_dir.is_relative_to(self._root):
            shutil.rmtree(version_dir, ignore_errors=True)
        for parent in (version_dir.parent, version_dir.parent.parent):
            if parent != self._root and parent.exists() and parent.is_relative_to(self._root):
                with contextlib.suppress(OSError):
                    parent.rmdir()

    def prune_superseded_versions(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        keep_version_id: UUID,
    ) -> int:
        """Remove superseded <version_hex>/ directories while preserving .pending and active ver."""
        if NIL_UUID in (tenant_id, document_id, keep_version_id):
            return 0
        doc_dir = (self._root / tenant_id.hex / document_id.hex).resolve()
        if not doc_dir.exists() or not doc_dir.is_relative_to(self._root):
            return 0
        removed = 0
        keep_hex = keep_version_id.hex
        for child in list(doc_dir.iterdir()):
            if not child.is_dir() or child.name in {keep_hex, ".pending"}:
                continue
            if _HEX32_RE.fullmatch(child.name) is not None and child.is_relative_to(self._root):
                shutil.rmtree(child, ignore_errors=True)
                removed += 1
        return removed

    def delete_document_artifacts(self, *, tenant_id: UUID, document_id: UUID) -> None:
        """Purge all encrypted PDF versions and pending files for (tenant_id, document_id)."""
        if tenant_id == NIL_UUID or document_id == NIL_UUID:
            return
        doc_dir = (self._root / tenant_id.hex / document_id.hex).resolve()
        if not doc_dir.is_relative_to(self._root):
            raise DocumentArtifactIntegrityError("Document directory escaped artifact root.")
        if doc_dir.exists():
            shutil.rmtree(doc_dir, ignore_errors=True)
        tenant_dir = doc_dir.parent
        if (
            tenant_dir != self._root
            and tenant_dir.exists()
            and tenant_dir.is_relative_to(self._root)
        ):
            with contextlib.suppress(OSError):
                tenant_dir.rmdir()
