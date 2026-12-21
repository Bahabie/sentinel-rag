"""Typed application settings loaded strictly from environment boundaries."""

import re
from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qs, unquote, urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PG_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
COLLECTION_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,128}$")
OPENFGA_STORE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,64}$")
REDIS_KEY_PREFIX_PATTERN = re.compile(r"^[A-Za-z0-9:_-]{3,128}$")
PROMPT_VERSION_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
ULID_PATTERN = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")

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
        "local_qdrant_api_key_minimum_32_bytes_change_me",
        "local_openfga_preshared_token_minimum_32_bytes_change_me",
        "local_redis_pw_change_me",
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


def _normalize_optional_ulid(value: str | None, *, field_name: str) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if ULID_PATTERN.fullmatch(cleaned) is None:
        msg = f"{field_name} must be a 26-character uppercase ULID, got {value!r}."
        raise ValueError(msg)
    return cleaned


def _validate_http_url(value: str, *, field_name: str) -> str:
    cleaned = value.strip().rstrip("/")
    if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
        msg = f"{field_name} must start with http:// or https://, got {value!r}."
        raise ValueError(msg)
    return cleaned


def _enforce_tls_in_deployed_envs(*, url: str, environment: str, field_name: str) -> None:
    if environment in {"staging", "production"} and not url.startswith("https://"):
        msg = f"{field_name} must use https:// when ENVIRONMENT={environment!r}, got {url!r}."
        raise ValueError(msg)


def _validate_secret_strength(
    raw_secret: str,
    *,
    field_name: str,
    environment: str,
    min_bytes: int = 32,
) -> None:
    cleaned = raw_secret.strip()
    if environment not in {"local", "test"} and cleaned in FORBIDDEN_PLACEHOLDER_SECRETS:
        msg = f"Committed placeholder {field_name} is forbidden when ENVIRONMENT={environment!r}."
        raise ValueError(msg)
    raw_bytes = cleaned.encode("utf-8")
    if len(raw_bytes) < min_bytes:
        msg = f"{field_name} must be at least {min_bytes} bytes long."
        raise ValueError(msg)
    if len(set(raw_bytes)) < 4:
        msg = f"{field_name} lacks minimum byte entropy (requires >= 4 distinct byte values)."
        raise ValueError(msg)


def _enforce_airgap_onnx_in_deployed_envs(
    *,
    local_files_only: bool,
    environment: str,
) -> None:
    if environment in {"staging", "production"} and not local_files_only:
        msg = (
            "EMBEDDING_LOCAL_FILES_ONLY must be True when "
            f"ENVIRONMENT={environment!r} to prevent runtime model egress."
        )
        raise ValueError(msg)


def _enforce_pinned_openfga_ulids_in_deployed_envs(
    *,
    store_id: str | None,
    model_id: str | None,
    environment: str,
) -> None:
    if environment in {"staging", "production"} and (store_id is None or model_id is None):
        msg = (
            "OPENFGA_STORE_ID and OPENFGA_MODEL_ID are mandatory 26-char ULIDs when "
            f"ENVIRONMENT={environment!r}."
        )
        raise ValueError(msg)


def _validate_and_enforce_redis_url(
    *,
    raw_url: str,
    environment: str,
    field_name: str = "REDIS_URL",
) -> None:
    cleaned = raw_url.strip()
    if not (cleaned.startswith("redis://") or cleaned.startswith("rediss://")):
        msg = f"{field_name} must start with redis:// or rediss://."
        raise ValueError(msg)
    if environment in {"staging", "production"} and not cleaned.startswith("rediss://"):
        msg = f"{field_name} must use rediss:// TLS when ENVIRONMENT={environment!r}."
        raise ValueError(msg)

    parsed = urlsplit(cleaned)
    if not parsed.hostname:
        msg = f"{field_name} must include a valid hostname."
        raise ValueError(msg)

    if environment in {"staging", "production"}:
        query_params = parse_qs(parsed.query, keep_blank_values=True)
        for raw_val in query_params.get("ssl_cert_reqs", []):
            if raw_val.strip().lower() != "required":
                msg = f"{field_name} ssl_cert_reqs must be 'required' in {environment!r}."
                raise ValueError(msg)
        for raw_val in query_params.get("ssl_check_hostname", []):
            if raw_val.strip().lower() in {"false", "0", "no", ""}:
                msg = f"{field_name} must not disable ssl_check_hostname in {environment!r}."
                raise ValueError(msg)

    raw_password = unquote(parsed.password) if parsed.password is not None else ""
    if not raw_password:
        msg = f"{field_name} must embed a non-empty authentication password."
        raise ValueError(msg)

    min_bytes = 32 if environment in {"staging", "production"} else 16
    _validate_secret_strength(
        raw_password,
        field_name=f"{field_name} password",
        environment=environment,
        min_bytes=min_bytes,
    )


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

    # Phase 3A & 3B: Qdrant tiered vector engine, hybrid ONNX embeddings & Cross-Encoder reranker
    qdrant_url: str = "http://127.0.0.1:6333"
    qdrant_api_key: SecretStr | None = None
    qdrant_collection_name: str = "sentinel_chunks_bge_small_en_v1_5_v1"
    qdrant_timeout_seconds: float = Field(default=5.0, gt=0.0, le=60.0)
    embedding_dense_model: str = "BAAI/bge-small-en-v1.5"
    embedding_sparse_model: str = "Qdrant/bm25"
    embedding_cache_dir: Path = Path(".data/models/fastembed")
    embedding_local_files_only: bool = False
    reranker_model: str = "Xenova/ms-marco-MiniLM-L-6-v2"
    reranker_min_score: float = Field(default=0.05, ge=0.0, le=1.0)

    # Phase 3A: OpenFGA Zanzibar authorization engine
    openfga_api_url: str = "http://127.0.0.1:8080"
    openfga_api_token: SecretStr | None = None
    openfga_store_name: str = "sentinel-rag"
    openfga_store_id: str | None = None
    openfga_model_id: str | None = None
    openfga_timeout_seconds: float = Field(default=3.0, gt=0.0, le=30.0)

    # Phase 3B: Redis Stack ACL-scoped semantic cache
    redis_url: SecretStr | None = None
    redis_cache_index_name: str = "sentinel_semantic_cache_v1"
    redis_cache_key_prefix: str = "sentinel:semcache:v1:"
    redis_cache_ttl_seconds: int = Field(default=900, ge=10, le=86400)
    redis_cache_distance_threshold: float = Field(default=0.08, gt=0.0, le=0.30)
    redis_cache_timeout_seconds: float = Field(default=0.75, gt=0.0, le=10.0)
    redis_cache_max_acl_docs: int = Field(default=500, ge=1, le=950)
    cache_prompt_version: str = "phase3b-grounded-retrieval-v1"

    # Phase 3B.1: bounded ONNX CPU isolation and query concurrency gates
    onnx_intra_op_threads: int = Field(default=2, ge=1, le=16)
    query_max_concurrency: int = Field(default=8, ge=1, le=256)
    query_tenant_max_concurrency: int = Field(default=2, ge=1, le=64)
    query_acquire_timeout_seconds: float = Field(default=2.0, gt=0.0, le=30.0)

    def to_qdrant_settings(self) -> "QdrantSettings":
        """Derive QdrantSettings from this explicit Settings instance (no global getters)."""
        if self.qdrant_api_key is None:
            raise ValueError("QDRANT_API_KEY is required to initialize the vector store.")
        return QdrantSettings(
            environment=self.environment,
            qdrant_url=self.qdrant_url,
            qdrant_api_key=self.qdrant_api_key,
            qdrant_collection_name=self.qdrant_collection_name,
            qdrant_timeout_seconds=self.qdrant_timeout_seconds,
            embedding_dense_model=self.embedding_dense_model,
            embedding_sparse_model=self.embedding_sparse_model,
            embedding_cache_dir=self.embedding_cache_dir,
            embedding_local_files_only=self.embedding_local_files_only,
            onnx_intra_op_threads=self.onnx_intra_op_threads,
        )

    def to_openfga_settings(self) -> "OpenFgaSettings":
        """Derive OpenFgaSettings from this explicit Settings instance (no global getters)."""
        if self.openfga_api_token is None:
            raise ValueError("OPENFGA_API_TOKEN is required to initialize the authorizer.")
        return OpenFgaSettings(
            environment=self.environment,
            openfga_api_url=self.openfga_api_url,
            openfga_api_token=self.openfga_api_token,
            openfga_store_name=self.openfga_store_name,
            openfga_store_id=self.openfga_store_id,
            openfga_model_id=self.openfga_model_id,
            openfga_timeout_seconds=self.openfga_timeout_seconds,
        )

    def to_redis_settings(self) -> "RedisSettings":
        """Derive RedisSettings from this explicit Settings instance (no global getters)."""
        if self.redis_url is None:
            raise ValueError("REDIS_URL is required to initialize the semantic cache.")
        return RedisSettings(
            environment=self.environment,
            redis_url=self.redis_url,
            redis_cache_index_name=self.redis_cache_index_name,
            redis_cache_key_prefix=self.redis_cache_key_prefix,
            redis_cache_ttl_seconds=self.redis_cache_ttl_seconds,
            redis_cache_distance_threshold=self.redis_cache_distance_threshold,
            redis_cache_timeout_seconds=self.redis_cache_timeout_seconds,
            redis_cache_max_acl_docs=self.redis_cache_max_acl_docs,
            cache_prompt_version=self.cache_prompt_version,
        )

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

    @field_validator("qdrant_url")
    @classmethod
    def validate_qdrant_url(cls, value: str) -> str:
        return _validate_http_url(value, field_name="QDRANT_URL")

    @field_validator("openfga_api_url")
    @classmethod
    def validate_openfga_url(cls, value: str) -> str:
        return _validate_http_url(value, field_name="OPENFGA_API_URL")

    @field_validator("qdrant_collection_name")
    @classmethod
    def validate_collection_name(cls, value: str) -> str:
        normalized = value.strip()
        if COLLECTION_NAME_PATTERN.fullmatch(normalized) is None:
            msg = f"Invalid QDRANT_COLLECTION_NAME: {value!r}"
            raise ValueError(msg)
        return normalized

    @field_validator("embedding_dense_model", "embedding_sparse_model", "reranker_model")
    @classmethod
    def validate_embedding_model_identifier(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized or "\x00" in normalized:
            raise ValueError("Model identifiers must be non-empty strings without null bytes.")
        return normalized

    @field_validator("redis_cache_index_name")
    @classmethod
    def validate_redis_index_name(cls, value: str) -> str:
        normalized = value.strip()
        if COLLECTION_NAME_PATTERN.fullmatch(normalized) is None:
            msg = f"Invalid REDIS_CACHE_INDEX_NAME: {value!r}"
            raise ValueError(msg)
        return normalized

    @field_validator("redis_cache_key_prefix")
    @classmethod
    def validate_redis_key_prefix(cls, value: str) -> str:
        normalized = value.strip()
        if REDIS_KEY_PREFIX_PATTERN.fullmatch(normalized) is None:
            msg = f"Invalid REDIS_CACHE_KEY_PREFIX: {value!r}"
            raise ValueError(msg)
        return normalized

    @field_validator("cache_prompt_version")
    @classmethod
    def validate_cache_prompt_version(cls, value: str) -> str:
        normalized = value.strip()
        if PROMPT_VERSION_PATTERN.fullmatch(normalized) is None:
            msg = f"Invalid CACHE_PROMPT_VERSION: {value!r}"
            raise ValueError(msg)
        return normalized

    @field_validator("openfga_store_name")
    @classmethod
    def validate_store_name(cls, value: str) -> str:
        normalized = value.strip()
        if OPENFGA_STORE_NAME_PATTERN.fullmatch(normalized) is None:
            msg = f"Invalid OPENFGA_STORE_NAME: {value!r}"
            raise ValueError(msg)
        return normalized

    @field_validator("openfga_store_id")
    @classmethod
    def validate_store_id(cls, value: str | None) -> str | None:
        return _normalize_optional_ulid(value, field_name="OPENFGA_STORE_ID")

    @field_validator("openfga_model_id")
    @classmethod
    def validate_model_id(cls, value: str | None) -> str | None:
        return _normalize_optional_ulid(value, field_name="OPENFGA_MODEL_ID")

    @model_validator(mode="after")
    def validate_jwt_key_strength_and_environment(self) -> "Settings":
        min_bytes = HMAC_MIN_KEY_BYTES.get(self.jwt_algorithm, 32)
        _validate_secret_strength(
            self.jwt_secret_key,
            field_name=f"JWT_SECRET_KEY ({self.jwt_algorithm})",
            environment=self.environment,
            min_bytes=min_bytes,
        )
        _enforce_tls_in_deployed_envs(
            url=self.qdrant_url,
            environment=self.environment,
            field_name="QDRANT_URL",
        )
        _enforce_tls_in_deployed_envs(
            url=self.openfga_api_url,
            environment=self.environment,
            field_name="OPENFGA_API_URL",
        )
        _enforce_airgap_onnx_in_deployed_envs(
            local_files_only=self.embedding_local_files_only,
            environment=self.environment,
        )
        _enforce_pinned_openfga_ulids_in_deployed_envs(
            store_id=self.openfga_store_id,
            model_id=self.openfga_model_id,
            environment=self.environment,
        )

        if self.environment in {"staging", "production"} and self.qdrant_api_key is None:
            msg = f"QDRANT_API_KEY is mandatory when ENVIRONMENT={self.environment!r}."
            raise ValueError(msg)
        if self.qdrant_api_key is not None:
            _validate_secret_strength(
                self.qdrant_api_key.get_secret_value(),
                field_name="QDRANT_API_KEY",
                environment=self.environment,
                min_bytes=32,
            )

        if self.environment in {"staging", "production"} and self.openfga_api_token is None:
            msg = f"OPENFGA_API_TOKEN is mandatory when ENVIRONMENT={self.environment!r}."
            raise ValueError(msg)
        if self.openfga_api_token is not None:
            _validate_secret_strength(
                self.openfga_api_token.get_secret_value(),
                field_name="OPENFGA_API_TOKEN",
                environment=self.environment,
                min_bytes=32,
            )

        if self.environment in {"staging", "production"} and self.redis_url is None:
            msg = f"REDIS_URL is mandatory when ENVIRONMENT={self.environment!r}."
            raise ValueError(msg)
        if self.redis_url is not None:
            _validate_and_enforce_redis_url(
                raw_url=self.redis_url.get_secret_value(),
                environment=self.environment,
                field_name="REDIS_URL",
            )
        return self


class QdrantSettings(BaseSettings):
    """Fail-closed Qdrant & hybrid embedding configuration validated at vector client init."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    environment: Literal["local", "test", "staging", "production"] = "local"
    qdrant_url: str = "http://127.0.0.1:6333"
    qdrant_api_key: SecretStr
    qdrant_collection_name: str = "sentinel_chunks_bge_small_en_v1_5_v1"
    qdrant_timeout_seconds: float = Field(default=5.0, gt=0.0, le=60.0)
    embedding_dense_model: str = "BAAI/bge-small-en-v1.5"
    embedding_sparse_model: str = "Qdrant/bm25"
    embedding_cache_dir: Path = Path(".data/models/fastembed")
    embedding_local_files_only: bool = False
    onnx_intra_op_threads: int = Field(default=2, ge=1, le=16)

    @field_validator("qdrant_url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        return _validate_http_url(value, field_name="QDRANT_URL")

    @field_validator("qdrant_collection_name")
    @classmethod
    def validate_collection(cls, value: str) -> str:
        normalized = value.strip()
        if COLLECTION_NAME_PATTERN.fullmatch(normalized) is None:
            msg = f"Invalid QDRANT_COLLECTION_NAME: {value!r}"
            raise ValueError(msg)
        return normalized

    @field_validator("embedding_dense_model", "embedding_sparse_model")
    @classmethod
    def validate_model_identifier(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized or "\x00" in normalized:
            raise ValueError("Embedding model identifiers must be non-empty strings.")
        return normalized

    @model_validator(mode="after")
    def validate_api_key_strength(self) -> "QdrantSettings":
        _enforce_tls_in_deployed_envs(
            url=self.qdrant_url,
            environment=self.environment,
            field_name="QDRANT_URL",
        )
        _enforce_airgap_onnx_in_deployed_envs(
            local_files_only=self.embedding_local_files_only,
            environment=self.environment,
        )
        _validate_secret_strength(
            self.qdrant_api_key.get_secret_value(),
            field_name="QDRANT_API_KEY",
            environment=self.environment,
            min_bytes=32,
        )
        return self


class OpenFgaSettings(BaseSettings):
    """Fail-closed OpenFGA configuration enforcing ULID pinning in staging and production."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    environment: Literal["local", "test", "staging", "production"] = "local"
    openfga_api_url: str = "http://127.0.0.1:8080"
    openfga_api_token: SecretStr
    openfga_store_name: str = "sentinel-rag"
    openfga_store_id: str | None = None
    openfga_model_id: str | None = None
    openfga_timeout_seconds: float = Field(default=3.0, gt=0.0, le=30.0)

    @field_validator("openfga_api_url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        return _validate_http_url(value, field_name="OPENFGA_API_URL")

    @field_validator("openfga_store_name")
    @classmethod
    def validate_store_name(cls, value: str) -> str:
        normalized = value.strip()
        if OPENFGA_STORE_NAME_PATTERN.fullmatch(normalized) is None:
            msg = f"Invalid OPENFGA_STORE_NAME: {value!r}"
            raise ValueError(msg)
        return normalized

    @field_validator("openfga_store_id")
    @classmethod
    def validate_store_id(cls, value: str | None) -> str | None:
        return _normalize_optional_ulid(value, field_name="OPENFGA_STORE_ID")

    @field_validator("openfga_model_id")
    @classmethod
    def validate_model_id(cls, value: str | None) -> str | None:
        return _normalize_optional_ulid(value, field_name="OPENFGA_MODEL_ID")

    @model_validator(mode="after")
    def validate_token_and_pinned_ulids(self) -> "OpenFgaSettings":
        _enforce_tls_in_deployed_envs(
            url=self.openfga_api_url,
            environment=self.environment,
            field_name="OPENFGA_API_URL",
        )
        _validate_secret_strength(
            self.openfga_api_token.get_secret_value(),
            field_name="OPENFGA_API_TOKEN",
            environment=self.environment,
            min_bytes=32,
        )
        _enforce_pinned_openfga_ulids_in_deployed_envs(
            store_id=self.openfga_store_id,
            model_id=self.openfga_model_id,
            environment=self.environment,
        )
        return self


class RedisSettings(BaseSettings):
    """Fail-closed Redis Stack ACL-scoped semantic cache configuration."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    environment: Literal["local", "test", "staging", "production"] = "local"
    redis_url: SecretStr
    redis_cache_index_name: str = "sentinel_semantic_cache_v1"
    redis_cache_key_prefix: str = "sentinel:semcache:v1:"
    redis_cache_ttl_seconds: int = Field(default=900, ge=10, le=86400)
    redis_cache_distance_threshold: float = Field(default=0.08, gt=0.0, le=0.30)
    redis_cache_timeout_seconds: float = Field(default=0.75, gt=0.0, le=10.0)
    redis_cache_max_acl_docs: int = Field(default=500, ge=1, le=950)
    cache_prompt_version: str = "phase3b-grounded-retrieval-v1"

    @field_validator("redis_cache_index_name")
    @classmethod
    def validate_index_name(cls, value: str) -> str:
        normalized = value.strip()
        if COLLECTION_NAME_PATTERN.fullmatch(normalized) is None:
            msg = f"Invalid REDIS_CACHE_INDEX_NAME: {value!r}"
            raise ValueError(msg)
        return normalized

    @field_validator("redis_cache_key_prefix")
    @classmethod
    def validate_key_prefix(cls, value: str) -> str:
        normalized = value.strip()
        if REDIS_KEY_PREFIX_PATTERN.fullmatch(normalized) is None:
            msg = f"Invalid REDIS_CACHE_KEY_PREFIX: {value!r}"
            raise ValueError(msg)
        return normalized

    @field_validator("cache_prompt_version")
    @classmethod
    def validate_prompt_version(cls, value: str) -> str:
        normalized = value.strip()
        if PROMPT_VERSION_PATTERN.fullmatch(normalized) is None:
            msg = f"Invalid CACHE_PROMPT_VERSION: {value!r}"
            raise ValueError(msg)
        return normalized

    @model_validator(mode="after")
    def validate_redis_url_and_password_strength(self) -> "RedisSettings":
        _validate_and_enforce_redis_url(
            raw_url=self.redis_url.get_secret_value(),
            environment=self.environment,
            field_name="REDIS_URL",
        )
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached validated Settings instance."""
    return Settings()


@lru_cache(maxsize=1)
def get_qdrant_settings() -> QdrantSettings:
    """Return cached validated QdrantSettings instance."""
    return QdrantSettings()


@lru_cache(maxsize=1)
def get_openfga_settings() -> OpenFgaSettings:
    """Return cached validated OpenFgaSettings instance."""
    return OpenFgaSettings()


@lru_cache(maxsize=1)
def get_redis_settings() -> RedisSettings:
    """Return cached validated RedisSettings instance."""
    return RedisSettings()
