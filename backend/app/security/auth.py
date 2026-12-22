"""Zero-trust JWT verification and pure-ASGI authentication middleware."""

import json
from collections.abc import Callable, Iterable
from typing import Any
from uuid import UUID

import jwt
from jwt import InvalidTokenError
from starlette.types import ASGIApp, Receive, Scope, Send

from backend.app.core.config import ALLOWED_JWT_ALGORITHMS, Settings, get_settings
from backend.app.security.context import (
    NIL_UUID,
    ROLE_PATTERN,
    USER_ID_PATTERN,
    TenantContext,
    TenantContextError,
    reset_tenant_context,
    set_tenant_context,
)


class AuthenticationError(Exception):
    """Raised when JWT authentication or claim validation fails."""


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
    """Verify JWT signature and extract tenant_id, user_id, and roles strictly from claims."""
    if settings.jwt_algorithm not in ALLOWED_JWT_ALGORITHMS:
        raise AuthenticationError("Configured JWT algorithm is not permitted.")

    try:
        payload: dict[str, Any] = jwt.decode(
            token,
            key=settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
            issuer=settings.jwt_issuer,
            audience=settings.jwt_audience,
            options={
                "require": ["exp", "iat", "iss", "aud", "tenant_id"],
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

    raw_tenant_id = payload.get("tenant_id")
    if not isinstance(raw_tenant_id, str):
        raise AuthenticationError("JWT tenant_id claim must be a UUID string.")
    try:
        tenant_id = UUID(raw_tenant_id)
    except ValueError as exc:
        raise AuthenticationError("JWT tenant_id claim is not a valid UUID.") from exc
    if tenant_id == NIL_UUID:
        raise AuthenticationError("Nil UUID tenant_id claim is forbidden.")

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

    resolved_user_id = raw_sub if isinstance(raw_sub, str) else raw_user_id_claim
    if not isinstance(resolved_user_id, str) or USER_ID_PATTERN.fullmatch(resolved_user_id) is None:
        raise AuthenticationError(
            "JWT principal claim must match ^[A-Za-z0-9._@-]{1,128}$ without Zanzibar wildcards."
        )

    raw_roles = payload.get("roles")
    if (
        not isinstance(raw_roles, list)
        or not raw_roles
        or not all(
            isinstance(role, str) and ROLE_PATTERN.fullmatch(role) is not None for role in raw_roles
        )
    ):
        raise AuthenticationError(
            "JWT roles claim must be a non-empty list of valid role identifiers."
        )

    try:
        return TenantContext(
            tenant_id=tenant_id,
            user_id=resolved_user_id,
            roles=tuple(raw_roles),
        )
    except TenantContextError as exc:
        raise AuthenticationError("Invalid tenant context claims.") from exc


class ZeroTrustJWTMiddleware:
    """Pure ASGI middleware binding verified JWT claims to request-scoped ContextVar.

    Never reads tenant_id from query strings, custom headers, cookies, or request bodies.
    """

    def __init__(
        self,
        app: ASGIApp,
        settings_provider: Callable[[], Settings] = get_settings,
    ) -> None:
        self._app = app
        self._settings_provider = settings_provider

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
        try:
            raw_token = extract_bearer_token(headers)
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
