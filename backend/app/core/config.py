"""Typed application settings loaded strictly from environment boundaries."""

import ipaddress
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import parse_qs, unquote, urlsplit

from pydantic import AliasChoices, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from backend.app.crypto.hkdf_aead import (
    FORBIDDEN_DECODED_PII_KEYS,
    FORBIDDEN_PLACEHOLDER_PII_KEYS,
    decode_and_validate_master_key,
)

PG_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
COLLECTION_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,128}$")
OPENFGA_STORE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,64}$")
REDIS_KEY_PREFIX_PATTERN = re.compile(r"^[A-Za-z0-9:_-]{3,128}$")
PROMPT_VERSION_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
ULID_PATTERN = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")

ALLOWED_ASYMMETRIC_JWT_ALGORITHMS: frozenset[str] = frozenset(
    {
        "RS256",
        "RS384",
        "RS512",
        "ES256",
        "ES384",
        "ES512",
        "EdDSA",
    }
)

ALLOWED_JWT_ALGORITHMS: frozenset[str] = ALLOWED_ASYMMETRIC_JWT_ALGORITHMS | frozenset(
    {
        "HS256",
        "HS384",
        "HS512",
    }
)

_CLAIM_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
_CONFIG_ROLE_PATTERN = re.compile(r"^[A-Za-z0-9:_-]{1,64}$")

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


def _validate_cors_origin_item(raw_origin: str) -> str:
    cleaned = raw_origin.strip()
    if not cleaned:
        raise ValueError("CORS origin entries must be non-empty strings.")
    if cleaned == "*" or "*" in cleaned:
        raise ValueError("Wildcard '*' is forbidden in CORS_ALLOWED_ORIGINS.")
    parsed = urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"}:
        msg = f"CORS origin must start with http:// or https://, got {raw_origin!r}."
        raise ValueError(msg)
    if not parsed.hostname or not parsed.netloc:
        msg = f"CORS origin must include a valid hostname, got {raw_origin!r}."
        raise ValueError(msg)
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("CORS origin must not embed username or password credentials.")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        msg = f"CORS origin must not contain a path, query string, or fragment: {raw_origin!r}."
        raise ValueError(msg)
    return f"{parsed.scheme}://{parsed.netloc}"


def _parse_cors_origins_input(value: object) -> tuple[str, ...] | None:
    if value is None:
        return None
    raw_items: list[str]
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return ()
        if stripped.startswith("["):
            try:
                decoded = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError("Malformed JSON array in CORS_ALLOWED_ORIGINS.") from exc
            if not isinstance(decoded, list) or not all(isinstance(x, str) for x in decoded):
                raise ValueError("CORS_ALLOWED_ORIGINS JSON array must contain strings.")
            raw_items = [x.strip() for x in decoded if x.strip()]
        else:
            raw_items = [part.strip() for part in stripped.split(",") if part.strip()]
    elif isinstance(value, (list, tuple, set, frozenset)):
        if not all(isinstance(x, str) for x in value):
            raise ValueError("CORS_ALLOWED_ORIGINS sequence items must be strings.")
        raw_items = [x.strip() for x in value if x.strip()]
    else:
        raise ValueError("CORS_ALLOWED_ORIGINS must be a comma-separated string or sequence.")

    return tuple(dict.fromkeys(_validate_cors_origin_item(item) for item in raw_items))


def _validate_and_enforce_oidc_url(*, raw_url: str, environment: str, field_name: str) -> str:
    cleaned = _validate_http_url(raw_url, field_name=field_name)
    parsed = urlsplit(cleaned)
    if not parsed.hostname:
        msg = f"{field_name} must include a valid hostname."
        raise ValueError(msg)
    if parsed.username is not None or parsed.password is not None:
        msg = f"{field_name} must not embed username or password credentials."
        raise ValueError(msg)
    if parsed.query or parsed.fragment:
        msg = f"{field_name} must not contain query parameters or URL fragments."
        raise ValueError(msg)

    if environment in {"staging", "production"}:
        _enforce_tls_in_deployed_envs(
            url=cleaned,
            environment=environment,
            field_name=field_name,
        )
        host_lower = parsed.hostname.strip().lower()
        if host_lower in {"localhost", "metadata.google.internal"} or host_lower.endswith(
            ".localhost"
        ):
            msg = f"{field_name} host {parsed.hostname!r} is forbidden in {environment!r}."
            raise ValueError(msg)
        try:
            ip_obj = ipaddress.ip_address(host_lower)
        except ValueError:
            ip_obj = None
        if ip_obj is not None and (
            ip_obj.is_loopback
            or ip_obj.is_private
            or ip_obj.is_link_local
            or ip_obj.is_unspecified
            or ip_obj.is_multicast
            or ip_obj.is_reserved
        ):
            msg = (
                f"{field_name} non-public IP literal {parsed.hostname!r} is forbidden "
                f"when ENVIRONMENT={environment!r}."
            )
            raise ValueError(msg)

    return cleaned


def _parse_oidc_algorithms_input(value: object) -> tuple[str, ...]:
    raw_items: list[str]
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            raise ValueError("OIDC_ALLOWED_ALGORITHMS must contain at least one algorithm.")
        if stripped.startswith("["):
            try:
                decoded = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError("Malformed JSON array in OIDC_ALLOWED_ALGORITHMS.") from exc
            if not isinstance(decoded, list) or not all(isinstance(x, str) for x in decoded):
                raise ValueError("OIDC_ALLOWED_ALGORITHMS JSON array must contain strings.")
            raw_items = [x.strip() for x in decoded if x.strip()]
        else:
            raw_items = [part.strip() for part in stripped.split(",") if part.strip()]
    elif isinstance(value, (list, tuple, set, frozenset)):
        if not all(isinstance(x, str) for x in value):
            raise ValueError("OIDC_ALLOWED_ALGORITHMS sequence items must be strings.")
        raw_items = [x.strip() for x in value if x.strip()]
    else:
        raise ValueError("OIDC_ALLOWED_ALGORITHMS must be a comma-separated string or sequence.")

    if not raw_items:
        raise ValueError("OIDC_ALLOWED_ALGORITHMS must contain at least one algorithm.")
    normalized = tuple(dict.fromkeys(raw_items))
    invalid = [alg for alg in normalized if alg not in ALLOWED_ASYMMETRIC_JWT_ALGORITHMS]
    if invalid:
        msg = (
            "OIDC_ALLOWED_ALGORITHMS permits asymmetric algorithms only "
            f"{sorted(ALLOWED_ASYMMETRIC_JWT_ALGORITHMS)}; forbidden: {invalid}."
        )
        raise ValueError(msg)
    return normalized


def _parse_jwt_role_mapping_input(value: object) -> dict[str, str]:
    if value is None:
        return {}
    raw_dict: dict[object, object]
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return {}
        try:
            decoded = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError("Malformed JSON object in JWT_ROLE_MAPPING.") from exc
        if not isinstance(decoded, dict):
            raise ValueError("JWT_ROLE_MAPPING must be a JSON object.")
        raw_dict = decoded
    elif isinstance(value, dict):
        raw_dict = value
    else:
        raise ValueError("JWT_ROLE_MAPPING must be a JSON object string or dict.")

    result: dict[str, str] = {}
    for k, v in raw_dict.items():
        if not isinstance(k, str) or not k.strip() or "\x00" in k:
            raise ValueError("JWT_ROLE_MAPPING keys must be non-empty strings without nulls.")
        if not isinstance(v, str) or _CONFIG_ROLE_PATTERN.fullmatch(v.strip()) is None:
            msg = f"JWT_ROLE_MAPPING target role {v!r} does not match valid role pattern."
            raise ValueError(msg)
        result[k.strip()] = v.strip()
    return result


_FORBIDDEN_PRIVATE_ALLOWLIST_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00:ec2::254/128"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("ff00::/8"),
)
_FORBIDDEN_METADATA_HOSTNAMES: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)
_PRIVATE_HOST_LABEL_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _validate_private_host_entry(raw_entry: str) -> str:
    cleaned = raw_entry.strip().lower().rstrip(".")
    if not cleaned:
        raise ValueError("LLM_ALLOWED_PRIVATE_HOSTS entries must be non-empty.")
    if "*" in cleaned:
        raise ValueError("Wildcard '*' is forbidden in LLM_ALLOWED_PRIVATE_HOSTS.")
    if "://" in cleaned or "/" in cleaned:
        # Allow CIDR notation only when parsing strictly as an IPv4/IPv6 network.
        if "://" in cleaned:
            raise ValueError(
                f"LLM_ALLOWED_PRIVATE_HOSTS entry must not include a URL scheme: {raw_entry!r}."
            )
    if any(ch.isspace() for ch in cleaned) or "\x00" in cleaned:
        raise ValueError("LLM_ALLOWED_PRIVATE_HOSTS entries must not contain whitespace or nulls.")
    if "?" in cleaned or "#" in cleaned or "@" in cleaned:
        raise ValueError(
            f"LLM_ALLOWED_PRIVATE_HOSTS entry contains forbidden URL characters: {raw_entry!r}."
        )

    if "/" in cleaned:
        try:
            network = ipaddress.ip_network(cleaned, strict=False)
        except ValueError as exc:
            msg = f"Invalid CIDR entry in LLM_ALLOWED_PRIVATE_HOSTS: {raw_entry!r}."
            raise ValueError(msg) from exc
        if network.prefixlen == 0:
            raise ValueError("Global /0 CIDR is forbidden in LLM_ALLOWED_PRIVATE_HOSTS.")
        for forbidden in _FORBIDDEN_PRIVATE_ALLOWLIST_NETWORKS:
            if network.version == forbidden.version and network.overlaps(forbidden):
                msg = (
                    f"LLM_ALLOWED_PRIVATE_HOSTS CIDR {raw_entry!r} overlaps forbidden "
                    f"metadata/link-local/unspecified/multicast range {forbidden}."
                )
                raise ValueError(msg)
        return str(network)

    # Reject host:port syntax for non-IP hostnames (IPv6 literals contain colons).
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        for forbidden in _FORBIDDEN_PRIVATE_ALLOWLIST_NETWORKS:
            if ip_obj.version == forbidden.version and ip_obj in forbidden:
                msg = (
                    f"LLM_ALLOWED_PRIVATE_HOSTS IP {raw_entry!r} lies in forbidden "
                    f"metadata/link-local/unspecified/multicast range {forbidden}."
                )
                raise ValueError(msg)
        if ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_link_local:
            msg = f"LLM_ALLOWED_PRIVATE_HOSTS IP {raw_entry!r} is forbidden."
            raise ValueError(msg)
        return str(ip_obj)

    if ":" in cleaned:
        msg = f"LLM_ALLOWED_PRIVATE_HOSTS entry must not include a port: {raw_entry!r}."
        raise ValueError(msg)
    if cleaned in _FORBIDDEN_METADATA_HOSTNAMES:
        msg = f"Metadata hostname {raw_entry!r} is forbidden in LLM_ALLOWED_PRIVATE_HOSTS."
        raise ValueError(msg)
    if len(cleaned) > 253 or not all(
        _PRIVATE_HOST_LABEL_PATTERN.fullmatch(label) for label in cleaned.split(".")
    ):
        msg = f"Invalid hostname in LLM_ALLOWED_PRIVATE_HOSTS: {raw_entry!r}."
        raise ValueError(msg)
    return cleaned


def _parse_llm_allowed_private_hosts_input(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    raw_items: list[str]
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return ()
        if stripped.startswith("["):
            try:
                decoded = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError("Malformed JSON array in LLM_ALLOWED_PRIVATE_HOSTS.") from exc
            if not isinstance(decoded, list) or not all(isinstance(x, str) for x in decoded):
                raise ValueError("LLM_ALLOWED_PRIVATE_HOSTS JSON array must contain strings.")
            raw_items = [x.strip() for x in decoded if x.strip()]
        else:
            raw_items = [part.strip() for part in stripped.split(",") if part.strip()]
    elif isinstance(value, (list, tuple, set, frozenset)):
        if not all(isinstance(x, str) for x in value):
            raise ValueError("LLM_ALLOWED_PRIVATE_HOSTS sequence items must be strings.")
        raw_items = [x.strip() for x in value if x.strip()]
    else:
        raise ValueError(
            "LLM_ALLOWED_PRIVATE_HOSTS must be a comma-separated string, JSON array, or sequence."
        )
    return tuple(dict.fromkeys(_validate_private_host_entry(item) for item in raw_items))


def _is_host_in_private_allowlist(hostname: str, allowlist: tuple[str, ...]) -> bool:
    if not allowlist:
        return False
    host_lower = hostname.strip().lower().rstrip(".")
    try:
        ip_obj = ipaddress.ip_address(host_lower)
    except ValueError:
        ip_obj = None

    for entry in allowlist:
        if ip_obj is not None:
            if "/" in entry:
                try:
                    network = ipaddress.ip_network(entry, strict=False)
                except ValueError:
                    continue
                if ip_obj.version == network.version and ip_obj in network:
                    return True
            else:
                try:
                    entry_ip = ipaddress.ip_address(entry)
                except ValueError:
                    continue
                if ip_obj == entry_ip:
                    return True
        elif host_lower == entry:
            return True
    return False


def _validate_and_enforce_llm_base_url(
    *,
    raw_url: str,
    environment: str,
    allowed_private_hosts: tuple[str, ...] = (),
    allow_insecure_private_http: bool = False,
) -> str:
    cleaned = _validate_http_url(raw_url, field_name="LLM_API_BASE_URL")
    parsed = urlsplit(cleaned)
    if not parsed.hostname:
        raise ValueError("LLM_API_BASE_URL must include a valid hostname.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("LLM_API_BASE_URL must not embed username or password credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError("LLM_API_BASE_URL must not contain query parameters or URL fragments.")

    if environment in {"staging", "production"}:
        host_lower = parsed.hostname.strip().lower().rstrip(".")
        if host_lower in _FORBIDDEN_METADATA_HOSTNAMES:
            msg = f"LLM_API_BASE_URL host {parsed.hostname!r} is forbidden in {environment!r}."
            raise ValueError(msg)

        try:
            ip_obj = ipaddress.ip_address(host_lower)
        except ValueError:
            ip_obj = None

        if ip_obj is not None:
            if (
                ip_obj.is_link_local
                or ip_obj.is_unspecified
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or any(
                    ip_obj.version == forbidden.version and ip_obj in forbidden
                    for forbidden in _FORBIDDEN_PRIVATE_ALLOWLIST_NETWORKS
                )
            ):
                msg = (
                    f"LLM_API_BASE_URL forbidden IP literal {parsed.hostname!r} is blocked "
                    f"when ENVIRONMENT={environment!r}."
                )
                raise ValueError(msg)

        host_allowlisted = _is_host_in_private_allowlist(host_lower, allowed_private_hosts)
        if not host_allowlisted:
            _enforce_tls_in_deployed_envs(
                url=cleaned,
                environment=environment,
                field_name="LLM_API_BASE_URL",
            )
            if host_lower == "localhost" or host_lower.endswith(".localhost"):
                msg = f"LLM_API_BASE_URL host {parsed.hostname!r} is forbidden in {environment!r}."
                raise ValueError(msg)
            if ip_obj is not None and (ip_obj.is_loopback or ip_obj.is_private):
                msg = (
                    f"LLM_API_BASE_URL non-public IP literal {parsed.hostname!r} is forbidden "
                    f"when ENVIRONMENT={environment!r}."
                )
                raise ValueError(msg)
        elif not cleaned.startswith("https://") and not allow_insecure_private_http:
            msg = (
                "LLM_API_BASE_URL must use https:// in "
                f"{environment!r} unless LLM_ALLOW_INSECURE_PRIVATE_HTTP=true "
                "is explicitly set for an allowlisted private host."
            )
            raise ValueError(msg)

    return cleaned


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

    auth_mode: Literal["static", "oidc"] = "static"
    jwt_secret_key: str | None = None
    jwt_algorithm: str = "HS256"
    jwt_issuer: str = "sentinel-rag"
    jwt_audience: str = "sentinel-api"
    jwt_tenant_id_claim: str = "tenant_id"
    jwt_user_id_claim: str = "sub"
    jwt_roles_claim: str = "roles"
    jwt_role_mapping: Annotated[dict[str, str], NoDecode] = Field(default_factory=dict)

    oidc_issuer_url: str | None = None
    oidc_jwks_uri: str | None = None
    oidc_audience: str | None = None
    oidc_client_id: str | None = None
    oidc_scopes: str = "openid profile email"
    oidc_allowed_algorithms: Annotated[tuple[str, ...], NoDecode] = (
        "RS256",
        "ES256",
        "EdDSA",
    )
    oidc_jwks_cache_ttl_seconds: int = Field(default=300, ge=30, le=3600)
    oidc_jwks_min_refresh_interval_seconds: int = Field(default=30, ge=5, le=300)
    oidc_timeout_seconds: float = Field(default=5.0, gt=0.0, le=30.0)
    tenant_require_member_record: bool = False

    public_paths: frozenset[str] = frozenset({"/healthz", "/readyz", "/api/v1/auth/config"})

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

    # Phase 4A / Item #4: LLM-first Spotlighting answer synthesis, private host allowlist,
    # session memory, PDF rendering & CORS
    cors_allowed_origins: Annotated[tuple[str, ...] | None, NoDecode] = None
    synthesizer_backend: Literal["auto", "extractive", "openai_compatible"] = "auto"
    llm_api_base_url: str | None = None
    llm_api_key: SecretStr | None = None
    llm_model: str = "gpt-4o-mini"
    llm_timeout_seconds: float = Field(default=15.0, gt=0.0, le=60.0)
    llm_max_tokens: int = Field(default=512, ge=32, le=4096)
    llm_allowed_private_hosts: Annotated[tuple[str, ...], NoDecode] = ()
    llm_allow_insecure_private_http: bool = False

    redis_session_key_prefix: str = "sentinel:sessmem:v1:"
    redis_session_ttl_seconds: int = Field(default=1800, ge=60, le=86400)
    redis_session_max_turns: int = Field(default=6, ge=1, le=20)

    document_artifact_dir: Path = Path(".data/documents")
    pii_vault_encryption_key: SecretStr | None = None
    pii_vault_key_version: int = Field(default=1, ge=1, le=32767)
    pdf_max_envelope_bytes: int = Field(
        default=64 * 1024 * 1024,
        ge=1024,
        le=256 * 1024 * 1024,
    )
    pdf_render_default_dpi: int = Field(default=144, ge=72, le=216)
    pdf_render_max_dpi: int = Field(default=216, ge=72, le=300)
    pdf_render_max_concurrency: int = Field(default=4, ge=1, le=64)
    pdf_render_tenant_max_concurrency: int = Field(default=2, ge=1, le=32)
    pdf_render_timeout_seconds: float = Field(default=15.0, gt=0.0, le=60.0)

    enable_local_demo_routes: bool = False

    # Item #5: Structured JSON logging, Prometheus /metrics & OpenTelemetry tracing
    log_format: Literal["json", "text"] = "json"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    metrics_enabled: bool = True
    metrics_auth_token: SecretStr | None = None
    otel_enabled: bool = False
    otel_service_name: str = "sentinel-backend"
    otel_exporter_otlp_endpoint: str | None = None
    otel_traces_sampler_ratio: float = Field(default=1.0, ge=0.0, le=1.0)

    # Item #2: Document lifecycle upload, shared staging, tombstone retention & Hatchet trigger
    worker_staging_dir: Path = Field(
        default=Path(".data/staging"),
        validation_alias=AliasChoices("WORKER_STAGING_DIR", "STAGING_DIR"),
    )
    document_upload_max_bytes: int = Field(
        default=50 * 1024 * 1024,
        gt=0,
        le=100 * 1024 * 1024,
    )
    tombstone_purge_after_days: int = Field(
        default=30,
        ge=1,
        le=3650,
        validation_alias=AliasChoices(
            "TOMBSTONE_PURGE_AFTER_DAYS",
            "WORKER_TOMBSTONE_PURGE_AFTER_DAYS",
        ),
    )
    hatchet_client_token: SecretStr | None = None
    hatchet_token_file: Path | None = None
    hatchet_client_host_port: str = "127.0.0.1:7077"
    hatchet_client_server_url: str = "http://127.0.0.1:8888"
    hatchet_client_tls_strategy: Literal["none", "tls", "mtls"] = "none"

    @property
    def resolved_cors_origins(self) -> tuple[str, ...]:
        """Return explicit validated CORS origins, defaulting to localhost:3000 in local only."""
        if self.cors_allowed_origins is not None:
            return self.cors_allowed_origins
        if self.environment == "local":
            return ("http://localhost:3000",)
        return ()

    def require_jwt_secret_key(self) -> str:
        """Return validated static JWT signing key, failing closed if absent."""
        if self.jwt_secret_key is None or not self.jwt_secret_key.strip():
            raise ValueError("JWT_SECRET_KEY is required when AUTH_MODE='static'.")
        return self.jwt_secret_key

    @property
    def resolved_synthesizer_backend(self) -> Literal["extractive", "openai_compatible"]:
        """Resolve 'auto' to openai_compatible when LLM_API_BASE_URL is configured."""
        if self.synthesizer_backend == "auto":
            return "openai_compatible" if self.llm_api_base_url is not None else "extractive"
        return self.synthesizer_backend

    @property
    def effective_public_paths(self) -> frozenset[str]:
        """Public GET paths permitted by ZeroTrustJWTMiddleware."""
        if (
            self.environment == "local"
            and self.enable_local_demo_routes
            and self.auth_mode == "static"
        ):
            return self.public_paths | frozenset({"/api/v1/demo/bootstrap"})
        return self.public_paths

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
            redis_session_key_prefix=self.redis_session_key_prefix,
            redis_session_ttl_seconds=self.redis_session_ttl_seconds,
            redis_session_max_turns=self.redis_session_max_turns,
        )

    @field_validator("cors_allowed_origins", mode="before")
    @classmethod
    def validate_cors_origins_before(cls, value: object) -> tuple[str, ...] | None:
        return _parse_cors_origins_input(value)

    @field_validator("oidc_allowed_algorithms", mode="before")
    @classmethod
    def validate_oidc_allowed_algorithms_before(cls, value: object) -> tuple[str, ...]:
        return _parse_oidc_algorithms_input(value)

    @field_validator("jwt_role_mapping", mode="before")
    @classmethod
    def validate_jwt_role_mapping_before(cls, value: object) -> dict[str, str]:
        return _parse_jwt_role_mapping_input(value)

    @field_validator("jwt_secret_key", mode="before")
    @classmethod
    def normalize_optional_jwt_secret_key(cls, value: object) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("JWT_SECRET_KEY must be a string when provided.")
        cleaned = value.strip()
        return cleaned if cleaned else None

    @field_validator(
        "oidc_issuer_url", "oidc_jwks_uri", "oidc_audience", "oidc_client_id", mode="before"
    )
    @classmethod
    def normalize_optional_oidc_str(cls, value: object) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("OIDC string configuration values must be strings.")
        cleaned = value.strip()
        return cleaned if cleaned else None

    @field_validator("jwt_tenant_id_claim", "jwt_user_id_claim", "jwt_roles_claim")
    @classmethod
    def validate_claim_names(cls, value: str) -> str:
        normalized = value.strip()
        if _CLAIM_NAME_PATTERN.fullmatch(normalized) is None:
            msg = f"Invalid JWT claim path identifier: {value!r}"
            raise ValueError(msg)
        return normalized

    @field_validator("oidc_scopes")
    @classmethod
    def validate_oidc_scopes(cls, value: str) -> str:
        normalized = " ".join(value.split())
        if not normalized or "\x00" in normalized or len(normalized) > 256:
            raise ValueError("OIDC_SCOPES must be a non-empty space-delimited scope string.")
        return normalized

    @field_validator("oidc_client_id")
    @classmethod
    def validate_oidc_client_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if "\x00" in value or any(ch.isspace() for ch in value) or len(value) > 256:
            raise ValueError("OIDC_CLIENT_ID must not contain whitespace or null bytes.")
        return value

    @field_validator("llm_allowed_private_hosts", mode="before")
    @classmethod
    def validate_llm_allowed_private_hosts_before(cls, value: object) -> tuple[str, ...]:
        return _parse_llm_allowed_private_hosts_input(value)

    @field_validator("llm_api_base_url", mode="before")
    @classmethod
    def normalize_optional_llm_base_url(cls, value: object) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("LLM_API_BASE_URL must be a string when provided.")
        cleaned = value.strip()
        return cleaned if cleaned else None

    @field_validator("llm_api_key", mode="before")
    @classmethod
    def normalize_optional_llm_api_key(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("log_level", mode="before")
    @classmethod
    def normalize_log_level(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("metrics_auth_token", mode="before")
    @classmethod
    def normalize_optional_metrics_auth_token(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("otel_exporter_otlp_endpoint", mode="before")
    @classmethod
    def normalize_optional_otlp_endpoint(cls, value: object) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("OTEL_EXPORTER_OTLP_ENDPOINT must be a string when provided.")
        cleaned = value.strip()
        if not cleaned:
            return None
        validated = _validate_http_url(cleaned, field_name="OTEL_EXPORTER_OTLP_ENDPOINT")
        parsed = urlsplit(validated)
        if not parsed.hostname:
            raise ValueError("OTEL_EXPORTER_OTLP_ENDPOINT must include a valid hostname.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("OTEL_EXPORTER_OTLP_ENDPOINT must not embed credentials.")
        return validated

    @field_validator("otel_service_name")
    @classmethod
    def validate_otel_service_name(cls, value: str) -> str:
        normalized = value.strip()
        if (
            not normalized
            or "\x00" in normalized
            or any(ch.isspace() for ch in normalized)
            or len(normalized) > 128
        ):
            raise ValueError(
                "OTEL_SERVICE_NAME must be a non-empty identifier (<= 128 chars) without spaces."
            )
        return normalized

    @field_validator("hatchet_client_token", mode="before")
    @classmethod
    def normalize_optional_hatchet_token(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("hatchet_token_file", mode="before")
    @classmethod
    def normalize_optional_hatchet_token_file(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("hatchet_client_server_url")
    @classmethod
    def validate_hatchet_server_url(cls, value: str) -> str:
        return _validate_http_url(value, field_name="HATCHET_CLIENT_SERVER_URL")

    @field_validator("hatchet_client_host_port")
    @classmethod
    def validate_hatchet_host_port(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized or "\x00" in normalized or any(ch.isspace() for ch in normalized):
            raise ValueError("HATCHET_CLIENT_HOST_PORT must be a non-empty host:port string.")
        return normalized

    @field_validator("llm_model")
    @classmethod
    def validate_llm_model(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized or "\x00" in normalized or len(normalized) > 128:
            raise ValueError("LLM_MODEL must be a non-empty string (<= 128 chars) without nulls.")
        return normalized

    @field_validator("redis_session_key_prefix")
    @classmethod
    def validate_redis_session_key_prefix(cls, value: str) -> str:
        normalized = value.strip()
        if REDIS_KEY_PREFIX_PATTERN.fullmatch(normalized) is None:
            msg = f"Invalid REDIS_SESSION_KEY_PREFIX: {value!r}"
            raise ValueError(msg)
        return normalized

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
        if self.auth_mode == "static":
            if self.jwt_secret_key is None:
                raise ValueError("JWT_SECRET_KEY is mandatory when AUTH_MODE='static'.")
            min_bytes = HMAC_MIN_KEY_BYTES.get(self.jwt_algorithm, 32)
            _validate_secret_strength(
                self.jwt_secret_key,
                field_name=f"JWT_SECRET_KEY ({self.jwt_algorithm})",
                environment=self.environment,
                min_bytes=min_bytes,
            )
        else:
            if self.enable_local_demo_routes:
                raise ValueError(
                    "ENABLE_LOCAL_DEMO_ROUTES=true is forbidden when AUTH_MODE='oidc'."
                )
            if self.oidc_issuer_url is None:
                raise ValueError("OIDC_ISSUER_URL is mandatory when AUTH_MODE='oidc'.")
            _validate_and_enforce_oidc_url(
                raw_url=self.oidc_issuer_url,
                environment=self.environment,
                field_name="OIDC_ISSUER_URL",
            )
            if self.oidc_jwks_uri is not None:
                _validate_and_enforce_oidc_url(
                    raw_url=self.oidc_jwks_uri,
                    environment=self.environment,
                    field_name="OIDC_JWKS_URI",
                )
            if self.oidc_audience is not None and not self.oidc_audience.strip():
                raise ValueError("OIDC_AUDIENCE must be non-empty when provided.")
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

        if self.enable_local_demo_routes and self.environment != "local":
            msg = (
                "ENABLE_LOCAL_DEMO_ROUTES=true is strictly forbidden when "
                f"ENVIRONMENT={self.environment!r}."
            )
            raise ValueError(msg)

        if self.pdf_render_default_dpi > self.pdf_render_max_dpi:
            raise ValueError("PDF_RENDER_DEFAULT_DPI cannot exceed PDF_RENDER_MAX_DPI.")

        if self.cors_allowed_origins is not None and self.environment in {
            "staging",
            "production",
        }:
            for origin in self.cors_allowed_origins:
                _enforce_tls_in_deployed_envs(
                    url=origin,
                    environment=self.environment,
                    field_name="CORS_ALLOWED_ORIGINS",
                )

        if self.llm_api_base_url is not None:
            _validate_and_enforce_llm_base_url(
                raw_url=self.llm_api_base_url,
                environment=self.environment,
                allowed_private_hosts=self.llm_allowed_private_hosts,
                allow_insecure_private_http=self.llm_allow_insecure_private_http,
            )

        llm_host_allowlisted = False
        if self.llm_api_base_url is not None:
            parsed_llm = urlsplit(self.llm_api_base_url)
            if parsed_llm.hostname:
                llm_host_allowlisted = _is_host_in_private_allowlist(
                    parsed_llm.hostname,
                    self.llm_allowed_private_hosts,
                )

        if self.resolved_synthesizer_backend == "openai_compatible":
            if self.llm_api_base_url is None:
                raise ValueError(
                    "LLM_API_BASE_URL is required when SYNTHESIZER_BACKEND='openai_compatible'."
                )
            if self.environment in {"staging", "production"}:
                if self.llm_api_key is None:
                    if not llm_host_allowlisted:
                        msg = (
                            "LLM_API_KEY is mandatory for openai_compatible synthesizer when "
                            f"ENVIRONMENT={self.environment!r} unless the host is explicitly "
                            "allowlisted via LLM_ALLOWED_PRIVATE_HOSTS."
                        )
                        raise ValueError(msg)
                else:
                    _validate_secret_strength(
                        self.llm_api_key.get_secret_value(),
                        field_name="LLM_API_KEY",
                        environment=self.environment,
                        min_bytes=20,
                    )
        elif self.llm_api_key is not None and self.environment in {"staging", "production"}:
            _validate_secret_strength(
                self.llm_api_key.get_secret_value(),
                field_name="LLM_API_KEY",
                environment=self.environment,
                min_bytes=20,
            )

        if self.pii_vault_encryption_key is not None:
            raw_vault_key = self.pii_vault_encryption_key.get_secret_value().strip()
            if raw_vault_key:
                decoded_vault_key = decode_and_validate_master_key(raw_vault_key)
                if self.environment not in {"local", "test"} and (
                    decoded_vault_key in FORBIDDEN_DECODED_PII_KEYS
                    or raw_vault_key in FORBIDDEN_PLACEHOLDER_PII_KEYS
                ):
                    msg = (
                        "Committed placeholder PII_VAULT_ENCRYPTION_KEY is forbidden when "
                        f"ENVIRONMENT={self.environment!r}."
                    )
                    raise ValueError(msg)

        if self.metrics_auth_token is not None and self.environment in {"staging", "production"}:
            _validate_secret_strength(
                self.metrics_auth_token.get_secret_value(),
                field_name="METRICS_AUTH_TOKEN",
                environment=self.environment,
                min_bytes=32,
            )

        if self.otel_exporter_otlp_endpoint is not None:
            _enforce_tls_in_deployed_envs(
                url=self.otel_exporter_otlp_endpoint,
                environment=self.environment,
                field_name="OTEL_EXPORTER_OTLP_ENDPOINT",
            )

        if self.environment in {"staging", "production"} and (
            self.hatchet_client_token is not None or self.hatchet_token_file is not None
        ):
            if self.hatchet_client_tls_strategy == "none":
                msg = (
                    "HATCHET_CLIENT_TLS_STRATEGY='none' is forbidden when "
                    f"ENVIRONMENT={self.environment!r}."
                )
                raise ValueError(msg)
            _enforce_tls_in_deployed_envs(
                url=self.hatchet_client_server_url,
                environment=self.environment,
                field_name="HATCHET_CLIENT_SERVER_URL",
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
    redis_session_key_prefix: str = "sentinel:sessmem:v1:"
    redis_session_ttl_seconds: int = Field(default=1800, ge=60, le=86400)
    redis_session_max_turns: int = Field(default=6, ge=1, le=20)

    @field_validator("redis_session_key_prefix")
    @classmethod
    def validate_session_key_prefix(cls, value: str) -> str:
        normalized = value.strip()
        if REDIS_KEY_PREFIX_PATTERN.fullmatch(normalized) is None:
            msg = f"Invalid REDIS_SESSION_KEY_PREFIX: {value!r}"
            raise ValueError(msg)
        return normalized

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
