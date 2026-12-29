"""Offline unit tests for OIDC discovery, JWKS caching/rotation, claim mapping, and auth config."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from httpx import ASGITransport, AsyncClient
from jwt.algorithms import ECAlgorithm, RSAAlgorithm
from pydantic import ValidationError

from backend.app.core.config import Settings
from backend.app.main import create_app
from backend.app.security.oidc import (
    AuthenticationError,
    OidcTokenVerifier,
    OidcUnavailableError,
    extract_claim_value,
)


def _generate_rsa_jwk(kid: str) -> tuple[Any, dict[str, Any]]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict: dict[str, Any] = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = kid
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"
    return private_key, jwk_dict


def _generate_ec_jwk(kid: str) -> tuple[Any, dict[str, Any]]:
    private_key = ec.generate_private_key(ec.SECP256R1())
    jwk_dict: dict[str, Any] = json.loads(ECAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = kid
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "ES256"
    return private_key, jwk_dict


def _make_oidc_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "environment": "local",
        "auth_mode": "oidc",
        "database_url": "postgresql+asyncpg://app_user:secretpw@127.0.0.1:6432/sentinel",
        "migration_database_url": "postgresql+asyncpg://migration_owner:secretpw@127.0.0.1:5432/sentinel",
        "oidc_issuer_url": "https://idp.example.com/realms/sentinel",
        "oidc_audience": "sentinel-api",
        "oidc_client_id": "sentinel-web",
        "oidc_scopes": "openid profile email",
        "oidc_jwks_cache_ttl_seconds": 300,
        "oidc_jwks_min_refresh_interval_seconds": 30,
        "enable_local_demo_routes": False,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _mint_asym_jwt(
    *,
    private_key: Any,
    alg: str,
    kid: str | None,
    issuer: str = "https://idp.example.com/realms/sentinel",
    audience: str = "sentinel-api",
    extra_claims: dict[str, Any] | None = None,
    expires_delta: timedelta = timedelta(minutes=15),
) -> str:
    now = datetime.now(tz=UTC)
    payload: dict[str, Any] = {
        "iat": int(now.timestamp()),
        "exp": int((now + expires_delta).timestamp()),
        "iss": issuer,
        "aud": audience,
    }
    if extra_claims:
        payload.update(extra_claims)
    headers = {"kid": kid} if kid is not None else None
    return jwt.encode(payload, private_key, algorithm=alg, headers=headers)


class _FakeIdP:
    def __init__(self, *, issuer: str, jwks: list[dict[str, Any]]) -> None:
        self.issuer = issuer
        self.jwks = list(jwks)
        self.discovery_hits = 0
        self.jwks_hits = 0
        self.discovery_issuer_override: str | None = None

    def transport(self) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/.well-known/openid-configuration"):
                self.discovery_hits += 1
                base = self.issuer.rstrip("/")
                return httpx.Response(
                    200,
                    json={
                        "issuer": self.discovery_issuer_override or self.issuer,
                        "jwks_uri": f"{base}/protocol/openid-connect/certs",
                        "authorization_endpoint": f"{base}/protocol/openid-connect/auth",
                        "token_endpoint": f"{base}/protocol/openid-connect/token",
                        "end_session_endpoint": f"{base}/protocol/openid-connect/logout",
                    },
                )
            if request.url.path.endswith("/protocol/openid-connect/certs"):
                self.jwks_hits += 1
                return httpx.Response(200, json={"keys": self.jwks})
            return httpx.Response(404, json={"error": "not_found"})

        return httpx.MockTransport(handler)


def test_oidc_config_validation_rejects_hs_demo_and_ssrf() -> None:
    # HS256 forbidden in OIDC_ALLOWED_ALGORITHMS
    with pytest.raises(ValidationError):
        _make_oidc_settings(oidc_allowed_algorithms=("RS256", "HS256"))

    # Demo routes forbidden under AUTH_MODE='oidc'
    with pytest.raises(ValidationError):
        _make_oidc_settings(enable_local_demo_routes=True)

    # Missing issuer forbidden under AUTH_MODE='oidc'
    with pytest.raises(ValidationError):
        _make_oidc_settings(oidc_issuer_url=None)

    # Deployed env enforces HTTPS and rejects private/loopback IP SSRF
    prod_base: dict[str, Any] = {
        "environment": "production",
        "qdrant_url": "https://qdrant.example.com",
        "qdrant_api_key": "q" * 40 + "abcd",
        "openfga_api_url": "https://openfga.example.com",
        "openfga_api_token": "f" * 40 + "abcd",
        "openfga_store_id": "01J00000000000000000000001",
        "openfga_model_id": "01J00000000000000000000002",
        "redis_url": "rediss://:redis-prod-secret-key-with-entropy-0123@redis.example.com:6379/0",
        "embedding_local_files_only": True,
    }
    with pytest.raises(ValidationError):
        _make_oidc_settings(**prod_base, oidc_issuer_url="http://idp.example.com")
    with pytest.raises(ValidationError):
        _make_oidc_settings(**prod_base, oidc_issuer_url="https://127.0.0.1/realm")
    with pytest.raises(ValidationError):
        _make_oidc_settings(**prod_base, oidc_issuer_url="https://10.0.0.5/realm")


def test_extract_claim_value_supports_exact_dotted_and_nested_paths() -> None:
    payload = {
        "https://sentinel.example/tenant_id": "11111111-1111-1111-1111-111111111111",
        "realm_access": {"roles": ["tenant_admin", "analyst"]},
    }
    assert (
        extract_claim_value(payload, "https://sentinel.example/tenant_id")
        == "11111111-1111-1111-1111-111111111111"
    )
    assert extract_claim_value(payload, "realm_access.roles") == ["tenant_admin", "analyst"]
    assert extract_claim_value(payload, "realm_access.missing") is None


async def test_oidc_verifier_supports_rs256_es256_and_claim_mapping() -> None:
    rsa_priv, rsa_jwk = _generate_rsa_jwk("rsa-1")
    ec_priv, ec_jwk = _generate_ec_jwk("ec-1")
    idp = _FakeIdP(issuer="https://idp.example.com/realms/sentinel", jwks=[rsa_jwk, ec_jwk])

    settings = _make_oidc_settings(
        jwt_tenant_id_claim="https://sentinel.example/tenant_id",
        jwt_user_id_claim="preferred_username",
        jwt_roles_claim="realm_access.roles",
        jwt_role_mapping={"sentinel-admin": "admin"},
    )
    verifier = OidcTokenVerifier(settings, transport=idp.transport())
    tid = uuid4()
    try:
        rsa_token = _mint_asym_jwt(
            private_key=rsa_priv,
            alg="RS256",
            kid="rsa-1",
            extra_claims={
                "https://sentinel.example/tenant_id": str(tid),
                "preferred_username": "alice@falcon.example",
                "realm_access": {"roles": ["sentinel-admin", "analyst", "sentinel-admin"]},
            },
        )
        ctx = await verifier.verify_token(rsa_token)
        assert ctx.tenant_id == tid
        assert ctx.user_id == "alice@falcon.example"
        assert ctx.roles == ("admin", "analyst")

        ec_token = _mint_asym_jwt(
            private_key=ec_priv,
            alg="ES256",
            kid="ec-1",
            extra_claims={
                "https://sentinel.example/tenant_id": str(tid),
                "preferred_username": "bob@orion.example",
                "realm_access": {"roles": ["analyst"]},
            },
        )
        ec_ctx = await verifier.verify_token(ec_token)
        assert ec_ctx.tenant_id == tid
        assert ec_ctx.user_id == "bob@orion.example"
        assert ec_ctx.roles == ("analyst",)

        # Discovery and JWKS fetched once and served from cache for both tokens
        assert idp.discovery_hits == 1
        assert idp.jwks_hits == 1
    finally:
        await verifier.aclose()


async def test_oidc_verifier_rotates_kid_and_throttles_unknown_kid() -> None:
    priv_1, jwk_1 = _generate_rsa_jwk("kid-1")
    priv_2, jwk_2 = _generate_rsa_jwk("kid-2")
    idp = _FakeIdP(issuer="https://idp.example.com/realms/sentinel", jwks=[jwk_1])
    settings = _make_oidc_settings(oidc_jwks_min_refresh_interval_seconds=60)
    verifier = OidcTokenVerifier(settings, transport=idp.transport())
    tid = str(uuid4())
    try:
        tok_1 = _mint_asym_jwt(
            private_key=priv_1,
            alg="RS256",
            kid="kid-1",
            extra_claims={"tenant_id": tid, "sub": "user-1", "roles": ["analyst"]},
        )
        await verifier.verify_token(tok_1)
        assert idp.jwks_hits == 1

        # Unknown kid within throttle window MUST NOT trigger JWKS refetch
        tok_unknown = _mint_asym_jwt(
            private_key=priv_2,
            alg="RS256",
            kid="kid-unknown",
            extra_claims={"tenant_id": tid, "sub": "user-1", "roles": ["analyst"]},
        )
        with pytest.raises(AuthenticationError):
            await verifier.verify_token(tok_unknown)
        assert idp.jwks_hits == 1

        # Rotate IdP JWKS and move last_refresh clock back beyond throttle window
        idp.jwks = [jwk_1, jwk_2]
        verifier._jwks_last_refresh_at = time.monotonic() - 120.0
        tok_2 = _mint_asym_jwt(
            private_key=priv_2,
            alg="RS256",
            kid="kid-2",
            extra_claims={"tenant_id": tid, "sub": "user-2", "roles": ["admin"]},
        )
        ctx_2 = await verifier.verify_token(tok_2)
        assert ctx_2.user_id == "user-2"
        assert idp.jwks_hits == 2
    finally:
        await verifier.aclose()


async def test_oidc_verifier_rejects_hs256_none_and_issuer_mismatch() -> None:
    rsa_priv, rsa_jwk = _generate_rsa_jwk("kid-1")
    idp = _FakeIdP(issuer="https://idp.example.com/realms/sentinel", jwks=[rsa_jwk])
    settings = _make_oidc_settings()
    verifier = OidcTokenVerifier(settings, transport=idp.transport())
    tid = str(uuid4())
    try:
        hs_tok = jwt.encode(
            {
                "iat": int(datetime.now(tz=UTC).timestamp()),
                "exp": int((datetime.now(tz=UTC) + timedelta(minutes=10)).timestamp()),
                "iss": "https://idp.example.com/realms/sentinel",
                "aud": "sentinel-api",
                "tenant_id": tid,
                "sub": "attacker",
                "roles": ["admin"],
            },
            "a-secret-that-is-longer-than-32-bytes-for-hs256",
            algorithm="HS256",
        )
        with pytest.raises(AuthenticationError):
            await verifier.verify_token(hs_tok)

        none_tok = jwt.encode(
            {
                "iat": int(datetime.now(tz=UTC).timestamp()),
                "exp": int((datetime.now(tz=UTC) + timedelta(minutes=10)).timestamp()),
                "iss": "https://idp.example.com/realms/sentinel",
                "aud": "sentinel-api",
                "tenant_id": tid,
                "sub": "attacker",
                "roles": ["admin"],
            },
            "",
            algorithm="none",
        )
        with pytest.raises(AuthenticationError):
            await verifier.verify_token(none_tok)

        # Auth0-style trailing slash issuer accepted when normalized host/path matches
        trailing_slash_tok = _mint_asym_jwt(
            private_key=rsa_priv,
            alg="RS256",
            kid="kid-1",
            issuer="https://idp.example.com/realms/sentinel/",
            extra_claims={"tenant_id": tid, "sub": "alice", "roles": ["analyst"]},
        )
        assert (await verifier.verify_token(trailing_slash_tok)).user_id == "alice"

        # Different issuer rejected
        wrong_iss_tok = _mint_asym_jwt(
            private_key=rsa_priv,
            alg="RS256",
            kid="kid-1",
            issuer="https://evil.example.com/realms/sentinel",
            extra_claims={"tenant_id": tid, "sub": "alice", "roles": ["analyst"]},
        )
        with pytest.raises(AuthenticationError):
            await verifier.verify_token(wrong_iss_tok)
    finally:
        await verifier.aclose()


async def test_oidc_discovery_rejects_issuer_mismatch() -> None:
    _, rsa_jwk = _generate_rsa_jwk("kid-1")
    idp = _FakeIdP(issuer="https://idp.example.com/realms/sentinel", jwks=[rsa_jwk])
    idp.discovery_issuer_override = "https://other.example.com/realms/sentinel"
    verifier = OidcTokenVerifier(_make_oidc_settings(), transport=idp.transport())
    try:
        with pytest.raises(OidcUnavailableError):
            await verifier.get_discovery_metadata()
    finally:
        await verifier.aclose()


async def test_auth_config_endpoint_and_middleware_in_oidc_and_static_modes() -> None:
    rsa_priv, rsa_jwk = _generate_rsa_jwk("kid-1")
    idp = _FakeIdP(issuer="https://idp.example.com/realms/sentinel", jwks=[rsa_jwk])
    oidc_settings = _make_oidc_settings()
    verifier = OidcTokenVerifier(oidc_settings, transport=idp.transport())
    app = create_app(oidc_settings, oidc_verifier=verifier)
    tid = uuid4()
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            cfg = await client.get("/api/v1/auth/config")
            assert cfg.status_code == 200
            body = cfg.json()
            assert body["auth_mode"] == "oidc"
            assert body["demo_mode_enabled"] is False
            assert body["oidc"]["client_id"] == "sentinel-web"
            assert body["oidc"]["authorization_endpoint"].endswith("/auth")
            assert body["oidc"]["token_endpoint"].endswith("/token")

            # Protected route rejects missing token
            assert (await client.get("/api/v1/context")).status_code == 401

            # Protected route accepts valid OIDC RS256 token
            tok = _mint_asym_jwt(
                private_key=rsa_priv,
                alg="RS256",
                kid="kid-1",
                extra_claims={"tenant_id": str(tid), "sub": "oidc-user", "roles": ["analyst"]},
            )
            ctx_resp = await client.get(
                "/api/v1/context",
                headers={"Authorization": f"Bearer {tok}"},
            )
            assert ctx_resp.status_code == 200
            assert ctx_resp.json() == {
                "tenant_id": str(tid),
                "user_id": "oidc-user",
                "roles": ["analyst"],
            }
    finally:
        await verifier.aclose()

    static_settings = Settings(
        environment="local",
        auth_mode="static",
        database_url="postgresql+asyncpg://app_user:secretpw@127.0.0.1:6432/sentinel",
        migration_database_url="postgresql+asyncpg://migration_owner:secretpw@127.0.0.1:5432/sentinel",
        jwt_secret_key="test-only-hs256-signing-key-minimum-32-bytes-long",
        enable_local_demo_routes=True,
    )
    static_app = create_app(static_settings)
    async with AsyncClient(
        transport=ASGITransport(app=static_app),
        base_url="http://127.0.0.1",
    ) as client:
        static_cfg = await client.get("/api/v1/auth/config")
        assert static_cfg.status_code == 200
        assert static_cfg.json() == {
            "auth_mode": "static",
            "demo_mode_enabled": True,
            "oidc": None,
        }
