"""Per-tenant HKDF-SHA256 subkey derivation, AES-256-GCM AEAD, and HMAC placeholder primitives."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import unicodedata
from typing import Literal
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from backend.app.security.context import NIL_UUID

KeyPurpose = Literal["enc", "hmac", "staging"]

AES_GCM_NONCE_BYTES = 12
AES_GCM_TAG_BYTES = 16
MAX_PII_PLAINTEXT_BYTES = 4096

_HKDF_SALT = b"sentinel-rag/pii-vault/v1"
_ALLOWED_PURPOSES: frozenset[str] = frozenset({"enc", "hmac", "staging"})
_ENTITY_TYPE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
PLACEHOLDER_TOKEN_RE = re.compile(r"\[([A-Z][A-Z0-9_]{1,63})_([0-9a-f]{16})\]")


class PiiCryptoError(RuntimeError):
    """Base error for PII cryptographic key derivation or envelope validation failures."""


class VaultIntegrityError(PiiCryptoError):
    """Raised when AES-256-GCM authentication, key_version, nonce, or AAD verification fails."""


def _require_non_nil_uuid(value: object, *, field_name: str) -> UUID:
    if not isinstance(value, UUID):
        msg = f"{field_name} must be a UUID instance, got {type(value).__name__}."
        raise PiiCryptoError(msg)
    if value == NIL_UUID:
        msg = f"Nil {field_name} is forbidden in PII cryptographic operations."
        raise PiiCryptoError(msg)
    return value


def _validate_key_version(key_version: int) -> int:
    if isinstance(key_version, bool) or not isinstance(key_version, int):
        msg = f"key_version must be an int, got {type(key_version).__name__}."
        raise PiiCryptoError(msg)
    if not (1 <= key_version <= 32767):
        msg = f"key_version must be in [1, 32767], got {key_version}."
        raise PiiCryptoError(msg)
    return key_version


def validate_entity_type(entity_type: str) -> str:
    """Validate canonical uppercase entity type identifier."""
    if not isinstance(entity_type, str) or _ENTITY_TYPE_RE.fullmatch(entity_type) is None:
        msg = f"Invalid PII entity_type identifier: {entity_type!r}."
        raise PiiCryptoError(msg)
    return entity_type


def derive_tenant_key(
    master_key: bytes,
    *,
    tenant_id: UUID,
    purpose: KeyPurpose,
    key_version: int = 1,
) -> bytes:
    """Derive a domain-separated 256-bit subkey strictly bound to (purpose, tenant_id, version)."""
    if not isinstance(master_key, bytes) or len(master_key) != 32:
        raise PiiCryptoError("master_key must be exactly 32 bytes.")
    checked_tenant = _require_non_nil_uuid(tenant_id, field_name="tenant_id")
    if purpose not in _ALLOWED_PURPOSES:
        msg = f"Unsupported HKDF subkey purpose: {purpose!r}."
        raise PiiCryptoError(msg)
    checked_version = _validate_key_version(key_version)

    info = b"|".join(
        (
            b"sentinel-rag:pii-subkey",
            purpose.encode("ascii"),
            checked_tenant.bytes,
            checked_version.to_bytes(2, byteorder="big"),
        )
    )
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_HKDF_SALT,
        info=info,
    ).derive(master_key)


def build_vault_aad(
    *,
    tenant_id: UUID,
    document_id: UUID,
    entity_type: str,
    placeholder_token: str,
    key_version: int,
) -> bytes:
    """Construct canonical AEAD Associated Data binding ciphertext to its exact tenant/doc/token."""
    checked_tenant = _require_non_nil_uuid(tenant_id, field_name="tenant_id")
    checked_doc = _require_non_nil_uuid(document_id, field_name="document_id")
    checked_entity = validate_entity_type(entity_type)
    checked_version = _validate_key_version(key_version)
    if PLACEHOLDER_TOKEN_RE.fullmatch(placeholder_token) is None:
        msg = f"Malformed placeholder_token for AAD binding: {placeholder_token!r}."
        raise PiiCryptoError(msg)

    payload = json.dumps(
        {
            "document_id": str(checked_doc),
            "entity_type": checked_entity,
            "key_version": checked_version,
            "placeholder_token": placeholder_token,
            "tenant_id": str(checked_tenant),
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    return payload.encode("utf-8")


def encrypt_pii_value(
    enc_key: bytes,
    *,
    plaintext: str,
    aad: bytes,
) -> tuple[bytes, bytes]:
    """Encrypt raw PII UTF-8 text under AES-256-GCM with a fresh 96-bit CSPRNG nonce."""
    if not isinstance(enc_key, bytes) or len(enc_key) != 32:
        raise PiiCryptoError("AES-256-GCM encryption subkey must be 32 bytes.")
    if not isinstance(plaintext, str) or not plaintext:
        raise PiiCryptoError("PII plaintext must be a non-empty string.")
    if not isinstance(aad, bytes) or not aad:
        raise PiiCryptoError("AEAD associated data (aad) must be non-empty bytes.")

    raw_bytes = plaintext.encode("utf-8")
    if len(raw_bytes) > MAX_PII_PLAINTEXT_BYTES:
        msg = (
            f"PII plaintext byte length ({len(raw_bytes)}) exceeds maximum "
            f"({MAX_PII_PLAINTEXT_BYTES})."
        )
        raise PiiCryptoError(msg)

    nonce = os.urandom(AES_GCM_NONCE_BYTES)
    ciphertext = AESGCM(enc_key).encrypt(nonce, raw_bytes, aad)
    return nonce, ciphertext


def decrypt_pii_value(
    enc_key: bytes,
    *,
    nonce: bytes,
    ciphertext: bytes,
    aad: bytes,
) -> str:
    """Authenticate and decrypt an AES-256-GCM PII vault entry or fail closed."""
    if not isinstance(enc_key, bytes) or len(enc_key) != 32:
        raise VaultIntegrityError("AES-256-GCM decryption subkey must be 32 bytes.")
    if not isinstance(nonce, bytes) or len(nonce) != AES_GCM_NONCE_BYTES:
        raise VaultIntegrityError("Vault entry nonce must be exactly 12 bytes.")
    if not isinstance(ciphertext, bytes) or len(ciphertext) <= AES_GCM_TAG_BYTES:
        raise VaultIntegrityError("Vault entry ciphertext is truncated below GCM tag size.")
    if not isinstance(aad, bytes) or not aad:
        raise VaultIntegrityError("AEAD associated data (aad) must be non-empty bytes.")

    try:
        plaintext_bytes = AESGCM(enc_key).decrypt(nonce, ciphertext, aad)
    except InvalidTag:
        raise VaultIntegrityError(
            "Vault entry AES-256-GCM authentication failed (mismatched tenant key, AAD, or data)."
        ) from None

    try:
        return plaintext_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise VaultIntegrityError("Decrypted vault payload is not valid UTF-8.") from None


def canonicalize_pii_value(raw_value: str) -> str:
    """Normalize PII value with NFC and outer-whitespace trimming for stable intra-tenant HMACs."""
    if not isinstance(raw_value, str):
        raise PiiCryptoError("PII value must be a string.")
    cleaned = unicodedata.normalize("NFC", raw_value.strip())
    if not cleaned:
        raise PiiCryptoError("Canonicalized PII value must be non-empty.")
    return cleaned


def compute_value_hmac(
    hmac_key: bytes,
    *,
    entity_type: str,
    raw_value: str,
) -> str:
    """Compute tenant-keyed HMAC-SHA256 hex digest preventing cross-tenant & rainbow-table leaks."""
    if not isinstance(hmac_key, bytes) or len(hmac_key) != 32:
        raise PiiCryptoError("HMAC subkey must be 32 bytes.")
    checked_entity = validate_entity_type(entity_type)
    canonical_val = canonicalize_pii_value(raw_value)
    message = f"{checked_entity}\x00{canonical_val}".encode()
    return hmac.new(hmac_key, message, hashlib.sha256).hexdigest()


def build_placeholder_token(entity_type: str, value_hmac_sha256: str) -> str:
    """Format deterministic chunker-safe placeholder token `[ENTITY_TYPE_<16-hex>]`."""
    checked_entity = validate_entity_type(entity_type)
    if not isinstance(value_hmac_sha256, str) or _HEX64_RE.fullmatch(value_hmac_sha256) is None:
        raise PiiCryptoError("value_hmac_sha256 must be a 64-character lowercase hex digest.")
    return f"[{checked_entity}_{value_hmac_sha256[:16]}]"
