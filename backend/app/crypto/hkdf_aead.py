"""Shared per-tenant HKDF-SHA256 key derivation, AES-256-GCM primitives, and PII role constants."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Literal
from uuid import UUID

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from backend.app.security.context import NIL_UUID

KeyPurpose = Literal["enc", "hmac", "staging", "doc_artifact"]

AES_GCM_NONCE_BYTES = 12
AES_GCM_TAG_BYTES = 16

PII_DETOKENIZE_ROLES: frozenset[str] = frozenset(
    {"pii_reader", "pii_officer", "compliance_admin", "admin"}
)
PII_ERASURE_ROLES: frozenset[str] = frozenset({"compliance_admin", "admin"})

FORBIDDEN_DECODED_PII_KEYS: frozenset[bytes] = frozenset(
    {
        b"local-dev-only-pii-vault-32bytes",
    }
)
FORBIDDEN_PLACEHOLDER_PII_KEYS: frozenset[str] = frozenset(
    {
        "bG9jYWwtZGV2LW9ubHktcGlpLXZhdWx0LTMyYnl0ZXM=",
        "changeme",
        "secret",
    }
)

_HKDF_SALT = b"sentinel-rag/pii-vault/v1"
_ALLOWED_PURPOSES: frozenset[str] = frozenset({"enc", "hmac", "staging", "doc_artifact"})
_B64_CHARS_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")


class PiiCryptoError(RuntimeError):
    """Base error for PII and artifact cryptographic key derivation or envelope failures."""


class VaultIntegrityError(PiiCryptoError):
    """Raised when AES-256-GCM authentication, key_version, nonce, or AAD verification fails."""


def require_non_nil_crypto_uuid(value: object, *, field_name: str) -> UUID:
    """Validate that value is a non-nil UUID instance."""
    if not isinstance(value, UUID):
        msg = f"{field_name} must be a UUID instance, got {type(value).__name__}."
        raise PiiCryptoError(msg)
    if value == NIL_UUID:
        msg = f"Nil {field_name} is forbidden in cryptographic operations."
        raise PiiCryptoError(msg)
    return value


def validate_crypto_key_version(key_version: int) -> int:
    """Validate that key_version is a 16-bit positive integer in [1, 32767]."""
    if isinstance(key_version, bool) or not isinstance(key_version, int):
        msg = f"key_version must be an int, got {type(key_version).__name__}."
        raise PiiCryptoError(msg)
    if not (1 <= key_version <= 32767):
        msg = f"key_version must be in [1, 32767], got {key_version}."
        raise PiiCryptoError(msg)
    return key_version


def decode_and_validate_master_key(raw_key: str) -> bytes:
    """Decode base64/base64url master key and enforce exact 256-bit non-trivial entropy."""
    normalized = raw_key.strip()
    if not normalized:
        raise ValueError("PII_VAULT_ENCRYPTION_KEY must be a non-empty base64-encoded 32-byte key.")
    if len(normalized) % 4 != 0 or _B64_CHARS_RE.fullmatch(normalized) is None:
        raise ValueError("PII_VAULT_ENCRYPTION_KEY is not valid base64 or urlsafe-base64.")

    altchars = b"-_" if ("-" in normalized or "_" in normalized) else None
    try:
        decoded = base64.b64decode(normalized, altchars=altchars, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("PII_VAULT_ENCRYPTION_KEY failed strict base64 decoding.") from exc

    if len(decoded) != 32:
        msg = (
            f"PII_VAULT_ENCRYPTION_KEY must decode to exactly 32 bytes (256 bits), "
            f"got {len(decoded)} bytes."
        )
        raise ValueError(msg)
    if len(set(decoded)) <= 1:
        raise ValueError("PII_VAULT_ENCRYPTION_KEY must not consist of a single repeated byte.")
    return decoded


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
    checked_tenant = require_non_nil_crypto_uuid(tenant_id, field_name="tenant_id")
    if purpose not in _ALLOWED_PURPOSES:
        msg = f"Unsupported HKDF subkey purpose: {purpose!r}."
        raise PiiCryptoError(msg)
    checked_version = validate_crypto_key_version(key_version)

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
