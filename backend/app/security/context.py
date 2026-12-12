"""Request-scoped immutable tenant context backed by Python ContextVar."""

import re
from contextvars import ContextVar, Token
from dataclasses import dataclass
from uuid import UUID

NIL_UUID = UUID(int=0)
USER_ID_PATTERN = re.compile(r"^[A-Za-z0-9._@-]{1,128}$")
ROLE_PATTERN = re.compile(r"^[A-Za-z0-9:_-]{1,64}$")


class TenantContextError(RuntimeError):
    """Raised when tenant context is missing or violates zero-trust invariants."""


@dataclass(frozen=True, slots=True)
class TenantContext:
    """Verified caller identity extracted exclusively from signed JWT claims."""

    tenant_id: UUID
    user_id: str
    roles: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.tenant_id == NIL_UUID:
            raise TenantContextError("Nil UUID is forbidden as tenant_id.")
        if not self.user_id or USER_ID_PATTERN.fullmatch(self.user_id) is None:
            raise TenantContextError(
                "user_id must match ^[A-Za-z0-9._@-]{1,128}$ (Zanzibar special chars forbidden)."
            )
        if not self.roles or not all(
            ROLE_PATTERN.fullmatch(role) is not None for role in self.roles
        ):
            raise TenantContextError(
                "roles must be a non-empty tuple of identifiers matching ^[A-Za-z0-9:_-]{1,64}$."
            )


_tenant_context_var: ContextVar[TenantContext | None] = ContextVar(
    "sentinel_tenant_context",
    default=None,
)


def set_tenant_context(context: TenantContext) -> Token[TenantContext | None]:
    """Bind verified TenantContext to the active async execution frame."""
    return _tenant_context_var.set(context)


def reset_tenant_context(token: Token[TenantContext | None]) -> None:
    """Reset ContextVar to its prior state on request exit."""
    _tenant_context_var.reset(token)


def get_tenant_context() -> TenantContext:
    """Return the active TenantContext or fail closed if unset."""
    context = _tenant_context_var.get()
    if context is None:
        raise TenantContextError("No verified tenant context bound to active request.")
    return context
