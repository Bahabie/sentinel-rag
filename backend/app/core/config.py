"""Typed application settings loaded strictly from environment boundaries."""

import re
from functools import lru_cache
from typing import Literal

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PG_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")

ALLOWED_JWT_ALGORITHMS: frozenset[str] = frozenset(
    {
        "HS256",
        "HS384",
        "HS512",
        "RS256",
        "RS384",
        "RS512",
        "ES256",
        "ES384",
        "ES512",
        "EdDSA",
    }
)

HMAC_MIN_KEY_BYTES: dict[str, int] = {
    "HS256": 32,
    "HS384": 48,
    "HS512": 64,
}

FORBIDDEN_PLACEHOLDER_SECRETS: frozenset[str] = frozenset(
    {
        "local-dev-only-hs256-signing-key-minimum-32-bytes-long",
        "changeme",
        "secret",
    }
)


def quote_pg_identifier(identifier: str) -> str:
    """Validate and double-quote a strict PostgreSQL role or object identifier."""
    if not PG_IDENTIFIER_PATTERN.fullmatch(identifier):
        msg = f"Invalid PostgreSQL identifier: {identifier!r}"
        raise ValueError(msg)
    return f'"{identifier}"'


class Settings(BaseSettings):
    """Runtime and migration configuration validated at startup."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    environment: Literal["local", "test", "staging", "production"] = "local"
    database_url: str
    migration_database_url: str
    expected_app_db_user: str = "app_user"

    jwt_secret_key: str
    jwt_algorithm: str = "HS256"
    jwt_issuer: str = "sentinel-rag"
    jwt_audience: str = "sentinel-api"
    public_paths: frozenset[str] = frozenset({"/healthz"})

    @field_validator("expected_app_db_user")
    @classmethod
    def validate_expected_app_db_user(cls, value: str) -> str:
        normalized = value.strip()
        if not PG_IDENTIFIER_PATTERN.fullmatch(normalized):
            msg = f"Invalid PostgreSQL role identifier for EXPECTED_APP_DB_USER: {value!r}"
            raise ValueError(msg)
        return normalized

    @field_validator("jwt_algorithm")
    @classmethod
    def validate_jwt_algorithm(cls, value: str) -> str:
        normalized = value.strip()
        if normalized not in ALLOWED_JWT_ALGORITHMS:
            msg = f"Unsupported or insecure JWT algorithm: {value!r}"
            raise ValueError(msg)
        return normalized

    @field_validator("jwt_issuer", "jwt_audience")
    @classmethod
    def validate_non_empty_jwt_claim_bound(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            msg = "JWT_ISSUER and JWT_AUDIENCE must be non-empty strings."
            raise ValueError(msg)
        return normalized

    @model_validator(mode="after")
    def validate_jwt_key_strength_and_environment(self) -> "Settings":
        min_bytes = HMAC_MIN_KEY_BYTES.get(self.jwt_algorithm, 32)
        if len(self.jwt_secret_key.encode("utf-8")) < min_bytes:
            msg = (
                f"JWT_SECRET_KEY must be at least {min_bytes} bytes long for {self.jwt_algorithm}."
            )
            raise ValueError(msg)
        if (
            self.environment not in {"local", "test"}
            and self.jwt_secret_key.strip() in FORBIDDEN_PLACEHOLDER_SECRETS
        ):
            msg = (
                "Committed placeholder JWT_SECRET_KEY is forbidden when "
                f"ENVIRONMENT={self.environment!r}."
            )
            raise ValueError(msg)
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached validated Settings instance."""
    return Settings()
