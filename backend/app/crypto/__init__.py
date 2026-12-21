"""Shared cryptographic key-derivation and AEAD primitives for Sentinel RAG."""

from backend.app.crypto.hkdf_aead import (
    AES_GCM_NONCE_BYTES,
    AES_GCM_TAG_BYTES,
    FORBIDDEN_DECODED_PII_KEYS,
    FORBIDDEN_PLACEHOLDER_PII_KEYS,
    PII_DETOKENIZE_ROLES,
    PII_ERASURE_ROLES,
    KeyPurpose,
    PiiCryptoError,
    VaultIntegrityError,
    decode_and_validate_master_key,
    derive_tenant_key,
    require_non_nil_crypto_uuid,
    validate_crypto_key_version,
)

__all__ = [
    "AES_GCM_NONCE_BYTES",
    "AES_GCM_TAG_BYTES",
    "FORBIDDEN_DECODED_PII_KEYS",
    "FORBIDDEN_PLACEHOLDER_PII_KEYS",
    "PII_DETOKENIZE_ROLES",
    "PII_ERASURE_ROLES",
    "KeyPurpose",
    "PiiCryptoError",
    "VaultIntegrityError",
    "decode_and_validate_master_key",
    "derive_tenant_key",
    "require_non_nil_crypto_uuid",
    "validate_crypto_key_version",
]
