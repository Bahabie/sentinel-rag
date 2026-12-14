"""Unit tests for Phase 2B per-tenant HKDF key derivation, AES-256-GCM AEAD, and key validation."""

from __future__ import annotations

import base64
import os
from uuid import uuid4

import pytest
from pydantic import SecretStr, ValidationError

from backend.app.security.context import NIL_UUID
from worker.app.pii.config import PiiVaultSettings, decode_and_validate_master_key
from worker.app.pii.crypto import (
    PiiCryptoError,
    VaultIntegrityError,
    build_placeholder_token,
    build_vault_aad,
    compute_value_hmac,
    decrypt_pii_value,
    derive_tenant_key,
    encrypt_pii_value,
)
from worker.app.workflows.worker_main import validate_worker_transport_security


def _random_master_key() -> bytes:
    return os.urandom(32)


def test_hkdf_subkey_domain_separation_across_tenant_purpose_and_version() -> None:
    """Derived subkeys must differ across tenant_id, purpose, and key_version."""
    master = _random_master_key()
    tenant_a = uuid4()
    tenant_b = uuid4()

    enc_a_v1 = derive_tenant_key(master, tenant_id=tenant_a, purpose="enc", key_version=1)
    enc_b_v1 = derive_tenant_key(master, tenant_id=tenant_b, purpose="enc", key_version=1)
    hmac_a_v1 = derive_tenant_key(master, tenant_id=tenant_a, purpose="hmac", key_version=1)
    stage_a_v1 = derive_tenant_key(master, tenant_id=tenant_a, purpose="staging", key_version=1)
    enc_a_v2 = derive_tenant_key(master, tenant_id=tenant_a, purpose="enc", key_version=2)

    assert len(enc_a_v1) == 32
    assert len({enc_a_v1, enc_b_v1, hmac_a_v1, stage_a_v1, enc_a_v2}) == 5

    # Deterministic repeatability for identical coordinates
    assert derive_tenant_key(master, tenant_id=tenant_a, purpose="enc", key_version=1) == enc_a_v1

    with pytest.raises(PiiCryptoError, match="Nil tenant_id"):
        derive_tenant_key(master, tenant_id=NIL_UUID, purpose="enc", key_version=1)


def test_aes_256_gcm_roundtrip_and_tamper_rejection() -> None:
    """Vault ciphertext authenticates tenant/doc/token AAD and fails closed on any tampering."""
    master = _random_master_key()
    tenant_a = uuid4()
    tenant_b = uuid4()
    doc_1 = uuid4()
    doc_2 = uuid4()

    enc_a = derive_tenant_key(master, tenant_id=tenant_a, purpose="enc", key_version=1)
    enc_b = derive_tenant_key(master, tenant_id=tenant_b, purpose="enc", key_version=1)
    hmac_a = derive_tenant_key(master, tenant_id=tenant_a, purpose="hmac", key_version=1)

    secret_ssn = "453-29-8174"
    digest = compute_value_hmac(hmac_a, entity_type="US_SSN", raw_value=secret_ssn)
    token = build_placeholder_token("US_SSN", digest)
    aad = build_vault_aad(
        tenant_id=tenant_a,
        document_id=doc_1,
        entity_type="US_SSN",
        placeholder_token=token,
        key_version=1,
    )

    nonce_1, ct_1 = encrypt_pii_value(enc_a, plaintext=secret_ssn, aad=aad)
    nonce_2, ct_2 = encrypt_pii_value(enc_a, plaintext=secret_ssn, aad=aad)

    # Fresh CSPRNG nonces make repeated encryptions of identical PII non-deterministic
    assert len(nonce_1) == 12
    assert nonce_1 != nonce_2
    assert ct_1 != ct_2
    assert secret_ssn.encode("utf-8") not in ct_1

    assert decrypt_pii_value(enc_a, nonce=nonce_1, ciphertext=ct_1, aad=aad) == secret_ssn

    # Wrong tenant subkey fails closed
    with pytest.raises(VaultIntegrityError):
        decrypt_pii_value(enc_b, nonce=nonce_1, ciphertext=ct_1, aad=aad)

    # Swapped document_id in AAD (intra-tenant row-swap attack) fails closed
    other_doc_aad = build_vault_aad(
        tenant_id=tenant_a,
        document_id=doc_2,
        entity_type="US_SSN",
        placeholder_token=token,
        key_version=1,
    )
    with pytest.raises(VaultIntegrityError):
        decrypt_pii_value(enc_a, nonce=nonce_1, ciphertext=ct_1, aad=other_doc_aad)

    # Bit-flipped ciphertext fails closed
    tampered_ct = bytes([ct_1[0] ^ 0xFF]) + ct_1[1:]
    with pytest.raises(VaultIntegrityError):
        decrypt_pii_value(enc_a, nonce=nonce_1, ciphertext=tampered_ct, aad=aad)

    # Bit-flipped nonce fails closed
    tampered_nonce = bytes([nonce_1[0] ^ 0x01]) + nonce_1[1:]
    with pytest.raises(VaultIntegrityError):
        decrypt_pii_value(enc_a, nonce=tampered_nonce, ciphertext=ct_1, aad=aad)


def test_master_key_validation_rejects_weak_malformed_and_production_placeholder_keys() -> None:
    """Startup PiiVaultSettings must reject short, non-base64, repeated-byte, or template keys."""
    valid_b64 = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    settings = PiiVaultSettings(
        environment="production",
        pii_vault_encryption_key=SecretStr(valid_b64),
        hatchet_client_tls_strategy="tls",
    )
    assert len(settings.master_key_bytes()) == 32
    assert valid_b64 not in repr(settings)

    short_b64 = base64.b64encode(os.urandom(16)).decode("ascii")
    with pytest.raises(ValueError, match="exactly 32 bytes"):
        decode_and_validate_master_key(short_b64)

    repeated_b64 = base64.b64encode(b"\xaa" * 32).decode("ascii")
    with pytest.raises(ValueError, match="single repeated byte"):
        decode_and_validate_master_key(repeated_b64)

    with pytest.raises(ValueError, match="not valid base64"):
        decode_and_validate_master_key("not-valid-base64!!!")

    # Committed .env.example placeholder is allowed in local/test but forbidden in production
    template_key = "bG9jYWwtZGV2LW9ubHktcGlpLXZhdWx0LTMyYnl0ZXM="
    local_settings = PiiVaultSettings(
        environment="local",
        pii_vault_encryption_key=SecretStr(template_key),
    )
    assert len(local_settings.master_key_bytes()) == 32

    with pytest.raises(ValidationError, match="Committed placeholder PII_VAULT_ENCRYPTION_KEY"):
        PiiVaultSettings(
            environment="production",
            pii_vault_encryption_key=SecretStr(template_key),
            hatchet_client_tls_strategy="tls",
        )

    # Non-canonical base64 padding bits ('N' vs 'M') decode to the identical 32-byte placeholder
    # and must still fail closed in production/staging via FORBIDDEN_DECODED_PII_KEYS.
    non_canonical_padding_key = "bG9jYWwtZGV2LW9ubHktcGlpLXZhdWx0LTMyYnl0ZXN="
    assert decode_and_validate_master_key(non_canonical_padding_key) == (
        b"local-dev-only-pii-vault-32bytes"
    )
    with pytest.raises(ValidationError, match="Committed placeholder PII_VAULT_ENCRYPTION_KEY"):
        PiiVaultSettings(
            environment="production",
            pii_vault_encryption_key=SecretStr(non_canonical_padding_key),
            hatchet_client_tls_strategy="tls",
        )

    # Plaintext HATCHET_CLIENT_TLS_STRATEGY=none must fail closed in production/staging.
    with pytest.raises(ValidationError, match="HATCHET_CLIENT_TLS_STRATEGY='none' is forbidden"):
        PiiVaultSettings(
            environment="production",
            pii_vault_encryption_key=SecretStr(valid_b64),
            hatchet_client_tls_strategy="none",
        )

    with pytest.raises(RuntimeError, match="HATCHET_CLIENT_TLS_STRATEGY='none'"):
        validate_worker_transport_security(environment="production", tls_strategy="none")
    with pytest.raises(RuntimeError, match="HATCHET_CLIENT_TLS_STRATEGY='none'"):
        validate_worker_transport_security(environment="staging", tls_strategy="NONE")
    validate_worker_transport_security(environment="local", tls_strategy="none")
