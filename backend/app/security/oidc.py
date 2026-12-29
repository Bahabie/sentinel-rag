"""Async OIDC discovery, JWKS caching/rotation verifier, and tenant claim extraction."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import httpx
import jwt
from jwt import InvalidTokenError, PyJWK, PyJWKSet

from backend.app.core.config import (
    ALLOWED_ASYMMETRIC_JWT_ALGORITHMS,
    Settings,
    _validate_and_enforce_oidc_url,
)
from backend.app.security.context import (
    NIL_UUID,
    ROLE_PATTERN,
    USER_ID_PATTERN,
    TenantContext,
    TenantContextError,
)

logger = logging.getLogger(__name__)


class AuthenticationError(Exception):
    """Raised when JWT authentication or claim validation fails."""


class OidcUnavailableError(RuntimeError):
    """Raised when OIDC discovery or JWKS retrieval fails due to transport/protocol errors."""


@dataclass(frozen=True, slots=True)
class OidcDiscoveryMetadata:
    """Validated subset of OpenID Provider discovery metadata."""

    issuer: str
    jwks_uri: str
    authorization_endpoint: str | None = None
    token_endpoint: str | None = None
    end_session_endpoint: str | None = None


def extract_claim_value(payload: Mapping[str, Any], claim_path: str) -> Any:
    """Extract a claim by exact key first (supports Auth0 dotted URIs), else dot-path."""
    if claim_path in payload:
        return payload[claim_path]
    if "." not in claim_path:
        return None
    current: Any = payload
    for segment in claim_path.split("."):
        if not isinstance(current, Mapping) or segment not in current:
            return None
        current = current[segment]
    return current


def extract_tenant_context_from_claims(
    payload: Mapping[str, Any],
    settings: Settings,
    *,
    allow_legacy_user_id_fallback: bool,
) -> TenantContext:
    """Extract and strictly validate TenantContext from verified JWT claims."""
    raw_tenant_id = extract_claim_value(payload, settings.jwt_tenant_id_claim)
    if not isinstance(raw_tenant_id, str):
        raise AuthenticationError("JWT tenant_id claim must be a UUID string.")
    try:
        tenant_id = UUID(raw_tenant_id)
    except ValueError as exc:
        raise AuthenticationError("JWT tenant_id claim is not a valid UUID.") from exc
    if tenant_id == NIL_UUID:
        raise AuthenticationError("Nil UUID tenant_id claim is forbidden.")

    resolved_user_id: str | None
    if allow_legacy_user_id_fallback and settings.jwt_user_id_claim == "sub":
        has_sub = "sub" in payload
        has_user_id = "user_id" in payload
        if not has_sub and not has_user_id:
            raise AuthenticationError("JWT must contain a sub or user_id claim.")
        raw_sub = payload.get("sub")
        raw_user_id_claim = payload.get("user_id")
        if has_sub and not isinstance(raw_sub, str):
            raise AuthenticationError("JWT sub claim must be a string.")
        if has_user_id and not isinstance(raw_user_id_claim, str):
            raise AuthenticationError("JWT user_id claim must be a string.")
        if has_sub and has_user_id and raw_sub != raw_user_id_claim:
            raise AuthenticationError("Conflicting JWT sub and user_id claims are forbidden.")
        resolved_user_id = (
            raw_sub
            if isinstance(raw_sub, str)
            else (raw_user_id_claim if isinstance(raw_user_id_claim, str) else None)
        )
    else:
        raw_principal = extract_claim_value(payload, settings.jwt_user_id_claim)
        if not isinstance(raw_principal, str):
            raise AuthenticationError("JWT principal claim must be a string.")
        resolved_user_id = raw_principal

    if not isinstance(resolved_user_id, str) or USER_ID_PATTERN.fullmatch(resolved_user_id) is None:
        raise AuthenticationError(
            "JWT principal claim must match ^[A-Za-z0-9._@-]{1,128}$ without Zanzibar wildcards."
        )

    raw_roles = extract_claim_value(payload, settings.jwt_roles_claim)
    if not isinstance(raw_roles, list) or not raw_roles:
        raise AuthenticationError("JWT roles claim must be a non-empty list of role strings.")

    role_mapping = settings.jwt_role_mapping
    mapped_roles: list[str] = []
    seen_roles: set[str] = set()
    for raw_role in raw_roles:
        if not isinstance(raw_role, str):
            raise AuthenticationError("JWT roles claim entries must be strings.")
        candidate = role_mapping.get(raw_role, raw_role)
        if ROLE_PATTERN.fullmatch(candidate) is None:
            raise AuthenticationError("JWT roles claim contains an invalid role identifier.")
        if candidate not in seen_roles:
            seen_roles.add(candidate)
            mapped_roles.append(candidate)

    if not mapped_roles:
        raise AuthenticationError("JWT roles claim resolved to an empty role set.")

    try:
        return TenantContext(
            tenant_id=tenant_id,
            user_id=resolved_user_id,
            roles=tuple(mapped_roles),
        )
    except TenantContextError as exc:
        raise AuthenticationError("Invalid tenant context claims.") from exc


class OidcTokenVerifier:
    """Async OIDC discovery + TTL-cached JWKS verifier enforcing asymmetric algorithms only."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if settings.auth_mode != "oidc" or settings.oidc_issuer_url is None:
            raise ValueError("OidcTokenVerifier requires AUTH_MODE='oidc' and OIDC_ISSUER_URL.")
        self._settings = settings
        self._issuer_url = settings.oidc_issuer_url
        self._expected_audience = settings.oidc_audience or settings.jwt_audience
        self._allowed_algorithms = tuple(
            alg
            for alg in settings.oidc_allowed_algorithms
            if alg in ALLOWED_ASYMMETRIC_JWT_ALGORITHMS
        )
        if not self._allowed_algorithms:
            raise ValueError("No permitted asymmetric OIDC signing algorithms configured.")

        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        self._client_lock = asyncio.Lock()

        self._discovery_lock = asyncio.Lock()
        self._discovery: OidcDiscoveryMetadata | None = None
        self._discovery_expires_at: float = 0.0

        self._jwks_lock = asyncio.Lock()
        self._jwk_set: PyJWKSet | None = None
        self._jwks_expires_at: float = 0.0
        self._jwks_last_refresh_at: float = 0.0

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is not None:
            return self._client
        async with self._client_lock:
            if self._client is None:
                self._client = httpx.AsyncClient(
                    timeout=self._settings.oidc_timeout_seconds,
                    verify=True,
                    follow_redirects=False,
                    trust_env=False,
                    transport=self._transport,
                )
            return self._client

    def _validate_endpoint(self, raw_url: object, *, field_name: str) -> str:
        if not isinstance(raw_url, str) or not raw_url.strip():
            raise OidcUnavailableError(f"OIDC discovery response missing valid {field_name}.")
        try:
            return _validate_and_enforce_oidc_url(
                raw_url=raw_url,
                environment=self._settings.environment,
                field_name=field_name,
            )
        except ValueError as exc:
            raise OidcUnavailableError(f"OIDC discovery returned invalid {field_name}.") from exc

    def _validate_optional_endpoint(self, raw_url: object, *, field_name: str) -> str | None:
        if raw_url is None:
            return None
        if not isinstance(raw_url, str) or not raw_url.strip():
            return None
        return self._validate_endpoint(raw_url, field_name=field_name)

    async def get_discovery_metadata(self, *, force_refresh: bool = False) -> OidcDiscoveryMetadata:
        """Fetch and cache validated OpenID Provider discovery metadata."""
        now = time.monotonic()
        if not force_refresh and self._discovery is not None and now < self._discovery_expires_at:
            return self._discovery

        async with self._discovery_lock:
            now = time.monotonic()
            if (
                not force_refresh
                and self._discovery is not None
                and now < self._discovery_expires_at
            ):
                return self._discovery

            discovery_url = f"{self._issuer_url.rstrip('/')}/.well-known/openid-configuration"
            client = await self._get_client()
            try:
                response = await client.get(discovery_url, headers={"Accept": "application/json"})
                if response.status_code != 200:
                    raise OidcUnavailableError(
                        f"OIDC discovery returned HTTP {response.status_code}."
                    )
                payload = response.json()
            except OidcUnavailableError:
                raise
            except Exception as exc:
                logger.warning("OIDC discovery request failed (%s).", type(exc).__name__)
                raise OidcUnavailableError("OIDC discovery endpoint is unavailable.") from exc

            if not isinstance(payload, dict):
                raise OidcUnavailableError("OIDC discovery response must be a JSON object.")

            raw_issuer = payload.get("issuer")
            if not isinstance(raw_issuer, str) or not raw_issuer.strip():
                raise OidcUnavailableError("OIDC discovery response missing issuer.")
            discovered_issuer = raw_issuer.strip()
            if discovered_issuer.rstrip("/") != self._issuer_url.rstrip("/"):
                raise OidcUnavailableError("OIDC discovery issuer mismatch.")

            jwks_uri = (
                self._settings.oidc_jwks_uri
                if self._settings.oidc_jwks_uri is not None
                else self._validate_endpoint(payload.get("jwks_uri"), field_name="jwks_uri")
            )
            metadata = OidcDiscoveryMetadata(
                issuer=discovered_issuer,
                jwks_uri=jwks_uri,
                authorization_endpoint=self._validate_optional_endpoint(
                    payload.get("authorization_endpoint"),
                    field_name="authorization_endpoint",
                ),
                token_endpoint=self._validate_optional_endpoint(
                    payload.get("token_endpoint"),
                    field_name="token_endpoint",
                ),
                end_session_endpoint=self._validate_optional_endpoint(
                    payload.get("end_session_endpoint"),
                    field_name="end_session_endpoint",
                ),
            )
            self._discovery = metadata
            self._discovery_expires_at = (
                time.monotonic() + self._settings.oidc_jwks_cache_ttl_seconds
            )
            return metadata

    async def _resolve_jwks_uri(self) -> str:
        if self._settings.oidc_jwks_uri is not None:
            return self._settings.oidc_jwks_uri
        metadata = await self.get_discovery_metadata()
        return metadata.jwks_uri

    async def _fetch_jwk_set(self) -> PyJWKSet:
        jwks_uri = await self._resolve_jwks_uri()
        client = await self._get_client()
        try:
            response = await client.get(jwks_uri, headers={"Accept": "application/json"})
            if response.status_code != 200:
                raise OidcUnavailableError(
                    f"OIDC JWKS endpoint returned HTTP {response.status_code}."
                )
            payload = response.json()
        except OidcUnavailableError:
            raise
        except Exception as exc:
            logger.warning("OIDC JWKS fetch failed (%s).", type(exc).__name__)
            raise OidcUnavailableError("OIDC JWKS endpoint is unavailable.") from exc

        if not isinstance(payload, dict) or not isinstance(payload.get("keys"), list):
            raise OidcUnavailableError("OIDC JWKS response missing 'keys' array.")
        try:
            return PyJWKSet.from_dict(payload)
        except Exception as exc:
            logger.warning("OIDC JWKS parse failed (%s).", type(exc).__name__)
            raise OidcUnavailableError("OIDC JWKS document could not be parsed.") from exc

    async def _load_jwk_set(self, *, force_refresh: bool) -> tuple[PyJWKSet, bool]:
        """Return (jwk_set, refreshed_now), throttling forced refreshes."""
        now = time.monotonic()
        if not force_refresh and self._jwk_set is not None and now < self._jwks_expires_at:
            return self._jwk_set, False

        async with self._jwks_lock:
            now = time.monotonic()
            if not force_refresh and self._jwk_set is not None and now < self._jwks_expires_at:
                return self._jwk_set, False

            if (
                force_refresh
                and self._jwk_set is not None
                and (now - self._jwks_last_refresh_at)
                < self._settings.oidc_jwks_min_refresh_interval_seconds
            ):
                return self._jwk_set, False

            fetched = await self._fetch_jwk_set()
            refreshed_at = time.monotonic()
            self._jwk_set = fetched
            self._jwks_last_refresh_at = refreshed_at
            self._jwks_expires_at = refreshed_at + self._settings.oidc_jwks_cache_ttl_seconds
            return fetched, True

    def _select_jwk(self, jwk_set: PyJWKSet, kid: str | None) -> PyJWK | None:
        keys = list(jwk_set.keys)
        if kid is not None:
            for key in keys:
                if key.key_id == kid:
                    return key
            return None
        if len(keys) == 1:
            return keys[0]
        return None

    async def _get_signing_key(self, kid: str | None) -> PyJWK:
        try:
            jwk_set, refreshed = await self._load_jwk_set(force_refresh=False)
        except OidcUnavailableError as exc:
            raise AuthenticationError("Unable to retrieve OIDC signing keys.") from exc

        matched = self._select_jwk(jwk_set, kid)
        if matched is not None:
            return matched

        if not refreshed:
            try:
                jwk_set, _ = await self._load_jwk_set(force_refresh=True)
            except OidcUnavailableError as exc:
                raise AuthenticationError("Unable to refresh OIDC signing keys.") from exc
            matched = self._select_jwk(jwk_set, kid)
            if matched is not None:
                return matched

        raise AuthenticationError("No matching OIDC signing key found for token.")

    async def verify_token(self, token: str) -> TenantContext:
        """Verify asymmetric OIDC JWT signature and extract validated TenantContext."""
        try:
            header = jwt.get_unverified_header(token)
        except InvalidTokenError as exc:
            raise AuthenticationError("Malformed JWT header.") from exc

        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in self._allowed_algorithms:
            raise AuthenticationError("JWT signing algorithm is not permitted in OIDC mode.")

        raw_kid = header.get("kid")
        if raw_kid is not None and not isinstance(raw_kid, str):
            raise AuthenticationError("Malformed JWT kid header.")

        signing_key = await self._get_signing_key(raw_kid)
        # Allow Auth0 trailing-slash issuer parity by checking exact normalized issuer below.
        try:
            payload: dict[str, Any] = jwt.decode(
                token,
                key=signing_key.key,
                algorithms=list(self._allowed_algorithms),
                audience=self._expected_audience,
                options={
                    "require": ["exp", "iat", "iss", "aud"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_iat": True,
                    "verify_iss": False,
                    "verify_aud": True,
                    "strict_aud": True,
                },
            )
        except InvalidTokenError as exc:
            raise AuthenticationError("OIDC JWT signature or claim verification failed.") from exc

        raw_iss = payload.get("iss")
        if not isinstance(raw_iss, str) or raw_iss.rstrip("/") != self._issuer_url.rstrip("/"):
            raise AuthenticationError("OIDC JWT issuer does not match configured issuer.")

        return extract_tenant_context_from_claims(
            payload,
            self._settings,
            allow_legacy_user_id_fallback=False,
        )

    async def aclose(self) -> None:
        """Close underlying async HTTP client pool."""
        async with self._client_lock:
            if self._client is not None:
                await self._client.aclose()
                self._client = None
