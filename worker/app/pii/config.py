"""Fail-closed configuration for the Phase 2B AES-256-GCM PII pseudonymization vault."""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from backend.app.crypto.hkdf_aead import (
    FORBIDDEN_DECODED_PII_KEYS as FORBIDDEN_DECODED_PII_KEYS,
)
from backend.app.crypto.hkdf_aead import (
    FORBIDDEN_PLACEHOLDER_PII_KEYS as FORBIDDEN_PLACEHOLDER_PII_KEYS,
)
from backend.app.crypto.hkdf_aead import (
    decode_and_validate_master_key as decode_and_validate_master_key,
)

_POLICY_VERSION_RE = re.compile(r"^[A-Za-z0-9._-]{3,64}$")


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
