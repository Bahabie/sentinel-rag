"""Zero-trust JWT verification and pure-ASGI authentication middleware."""

import hmac
import json
from collections.abc import Callable, Iterable
from typing import Any

import jwt
from jwt import InvalidTokenError
from starlette.types import ASGIApp, Receive, Scope, Send

from backend.app.core.config import ALLOWED_JWT_ALGORITHMS, Settings, get_settings
from backend.app.security.context import (
    TenantContext,
    reset_tenant_context,
    set_tenant_context,
)
from backend.app.security.oidc import (
    AuthenticationError,
    OidcTokenVerifier,
    extract_tenant_context_from_claims,
)

__all__ = [
    "AuthenticationError",
    "ZeroTrustJWTMiddleware",
    "extract_bearer_token",
    "verify_access_token",
]


def extract_bearer_token(headers: Iterable[tuple[bytes, bytes]]) -> str:
    """Extract a single Bearer token from raw ASGI request headers."""
    auth_values: list[bytes] = [
        raw_value for raw_name, raw_value in headers if raw_name.lower() == b"authorization"
    ]
    if not auth_values:
        raise AuthenticationError("Missing Authorization header.")
    if len(auth_values) > 1:
        raise AuthenticationError("Multiple Authorization headers are forbidden.")

    try:
        decoded = auth_values[0].decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise AuthenticationError("Malformed Authorization header encoding.") from exc

    scheme, separator, token = decoded.partition(" ")
    if not separator or scheme.lower() != "bearer":
        raise AuthenticationError("Authorization scheme must be Bearer.")

    cleaned_token = token.strip()
    if not cleaned_token or any(ch.isspace() for ch in cleaned_token):
        raise AuthenticationError("Malformed Bearer token.")
    return cleaned_token


def verify_access_token(token: str, settings: Settings) -> TenantContext:
    """Verify static JWT signature and extract tenant_id, user_id, and roles from claims."""
    if settings.jwt_algorithm not in ALLOWED_JWT_ALGORITHMS:
        raise AuthenticationError("Configured JWT algorithm is not permitted.")

    try:
        signing_key = settings.require_jwt_secret_key()
    except ValueError as exc:
        raise AuthenticationError("Static JWT signing key is not configured.") from exc

    try:
        payload: dict[str, Any] = jwt.decode(
            token,
            key=signing_key,
            algorithms=[settings.jwt_algorithm],
            issuer=settings.jwt_issuer,
            audience=settings.jwt_audience,
            options={
                "require": ["exp", "iat", "iss", "aud", settings.jwt_tenant_id_claim],
                "verify_signature": True,
                "verify_exp": True,
                "verify_iat": True,
                "verify_iss": True,
                "verify_aud": True,
                "strict_aud": True,
                "enforce_minimum_key_length": True,
            },
        )
    except InvalidTokenError as exc:
        raise AuthenticationError("JWT signature or standard claim verification failed.") from exc

    return extract_tenant_context_from_claims(
        payload,
        settings,
        allow_legacy_user_id_fallback=True,
    )


class ZeroTrustJWTMiddleware:
    """Pure ASGI middleware binding verified JWT claims to request-scoped ContextVar.

    Never reads tenant_id from query strings, custom headers, cookies, or request bodies.
    """

    def __init__(
        self,
        app: ASGIApp,
        settings_provider: Callable[[], Settings] = get_settings,
        oidc_verifier: OidcTokenVerifier | None = None,
    ) -> None:
        self._app = app
        self._settings_provider = settings_provider
        self._oidc_verifier = oidc_verifier

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        scope_type = scope.get("type")
        if scope_type == "lifespan":
            await self._app(scope, receive, send)
            return

        if scope_type != "http":
            await self._reject_non_http(scope_type, send)
            return

        settings = self._settings_provider()
        method = scope.get("method", "")
        path = scope.get("path", "")
        if method == "GET" and path in settings.effective_public_paths:
            await self._app(scope, receive, send)
            return

        headers: Iterable[tuple[bytes, bytes]] = scope.get("headers", ())
        if method == "GET" and path == "/metrics" and settings.metrics_enabled:
            if settings.metrics_auth_token is None and settings.environment in {"local", "test"}:
                await self._app(scope, receive, send)
                return
            if settings.metrics_auth_token is not None:
                expected_tok = settings.metrics_auth_token.get_secret_value()
                try:
                    presented_tok = extract_bearer_token(headers)
                except AuthenticationError:
                    presented_tok = ""
                if presented_tok and hmac.compare_digest(
                    presented_tok.encode("utf-8"),
                    expected_tok.encode("utf-8"),
                ):
                    state = scope.setdefault("state", {})
                    state["metrics_token_authenticated"] = True
                    await self._app(scope, receive, send)
                    return

        try:
            raw_token = extract_bearer_token(headers)
            if settings.auth_mode == "oidc":
                verifier = self._oidc_verifier
                if verifier is None:
                    app_obj = scope.get("app")
                    state = getattr(app_obj, "state", None)
                    verifier = getattr(state, "oidc_verifier", None)
                if verifier is None:
                    raise AuthenticationError("OIDC verifier is not initialized.")
                tenant_context = await verifier.verify_token(raw_token)
            else:
                tenant_context = verify_access_token(raw_token, settings)
        except AuthenticationError:
            await self._send_unauthorized(send)
            return

        ctx_token = set_tenant_context(tenant_context)
        try:
            await self._app(scope, receive, send)
        finally:
            reset_tenant_context(ctx_token)

    @staticmethod
    async def _send_unauthorized(send: Send) -> None:
        body = json.dumps({"detail": "Invalid or missing authentication credentials."}).encode(
            "utf-8"
        )
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"www-authenticate", b"Bearer"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body, "more_body": False})

    @staticmethod
    async def _reject_non_http(scope_type: Any, send: Send) -> None:
        if scope_type == "websocket":
            await send({"type": "websocket.close", "code": 4401})
