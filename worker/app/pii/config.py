"""Fail-closed configuration for the Phase 2B AES-256-GCM PII pseudonymization vault."""

from __future__ import annotations

import base64
import binascii
import re
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_B64_CHARS_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_POLICY_VERSION_RE = re.compile(r"^[A-Za-z0-9._-]{3,64}$")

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


class PiiVaultSettings(BaseSettings):
    """Startup-validated encryption settings for PII scrubbing, vaulting, and staging."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    environment: Literal["local", "test", "staging", "production"] = "local"
    pii_vault_encryption_key: SecretStr
    pii_vault_key_version: int = Field(default=1, ge=1, le=32767)
    pii_policy_version: str = "2026-12-presidio-v1"
    hatchet_client_tls_strategy: str | None = None

    @model_validator(mode="after")
    def validate_master_key_and_environment(self) -> PiiVaultSettings:
        """Verify decoded key strength, reject template keys, and forbid plaintext TLS in prod."""
        raw_secret = self.pii_vault_encryption_key.get_secret_value().strip()
        decoded_key = decode_and_validate_master_key(raw_secret)
        if self.environment not in {"local", "test"} and (
            decoded_key in FORBIDDEN_DECODED_PII_KEYS
            or raw_secret in FORBIDDEN_PLACEHOLDER_PII_KEYS
        ):
            msg = (
                "Committed placeholder PII_VAULT_ENCRYPTION_KEY is forbidden when "
                f"ENVIRONMENT={self.environment!r}."
            )
            raise ValueError(msg)
        if (
            self.environment in {"staging", "production"}
            and self.hatchet_client_tls_strategy is not None
            and self.hatchet_client_tls_strategy.strip().lower() == "none"
        ):
            msg = (
                "HATCHET_CLIENT_TLS_STRATEGY='none' is forbidden when "
                f"ENVIRONMENT={self.environment!r}."
            )
            raise ValueError(msg)
        if _POLICY_VERSION_RE.fullmatch(self.pii_policy_version) is None:
            raise ValueError("pii_policy_version must match ^[A-Za-z0-9._-]{3,64}$.")
        return self

    def master_key_bytes(self) -> bytes:
        """Return validated 32-byte master key material without leaking via repr()."""
        return decode_and_validate_master_key(self.pii_vault_encryption_key.get_secret_value())


@lru_cache(maxsize=1)
def get_pii_vault_settings() -> PiiVaultSettings:
    """Return cached validated PiiVaultSettings instance."""
    return PiiVaultSettings()
