"""Strictly local-only, default-disabled demo persona bootstrap & 0-ms OpenFGA toggle routes."""

from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID, uuid4, uuid5

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from backend.app.api.query_routes import get_openfga_authorizer, get_query_runtime
from backend.app.authz.service import OpenFgaAuthorizer
from backend.app.db.models import AuditLog, Document
from backend.app.db.session import tenant_scoped_session
from backend.app.security.context import NIL_UUID, TenantContext, get_tenant_context

SENTINEL_DEMO_NAMESPACE = UUID("d4c91b2a-65f1-48e9-a103-77c4e821b90f")

DEMO_TENANT_FALCON_ID = uuid5(SENTINEL_DEMO_NAMESPACE, "tenant:project-falcon")
DEMO_TENANT_ORION_ID = uuid5(SENTINEL_DEMO_NAMESPACE, "tenant:project-orion")

DEMO_DOC_FALCON_ARCH_ID = uuid5(SENTINEL_DEMO_NAMESPACE, "doc:falcon:orbital-safety-v2")
DEMO_DOC_FALCON_RESTRICTED_MA_ID = uuid5(SENTINEL_DEMO_NAMESPACE, "doc:falcon:restricted-ma-memo")
DEMO_DOC_FALCON_VENDOR_INJECTION_ID = uuid5(
    SENTINEL_DEMO_NAMESPACE,
    "doc:falcon:untrusted-vendor-appendix",
)
DEMO_DOC_ORION_PROPULSION_ID = uuid5(SENTINEL_DEMO_NAMESPACE, "doc:orion:cryogenic-telemetry")


@dataclass(frozen=True, slots=True)
class DemoPersonaSpec:
    """Fixed deterministic demo persona entry shared with scripts/seed_demo.py."""

    persona_key: str
    display_name: str
    tenant_id: UUID
    tenant_name: str
    user_id: str
    roles: tuple[str, ...]


DEMO_PERSONAS: tuple[DemoPersonaSpec, ...] = (
    DemoPersonaSpec(
        persona_key="falcon_admin_alice",
        display_name="Alice Chen (PROJECT-FALCON Admin & Lead Analyst)",
        tenant_id=DEMO_TENANT_FALCON_ID,
        tenant_name="PROJECT-FALCON",
        user_id="alice@falcon.example",
        roles=("admin", "analyst", "pii_officer"),
    ),
    DemoPersonaSpec(
        persona_key="falcon_partner_alex",
        display_name="Alex Mercer (External Partner Analyst — Revocable ACL)",
        tenant_id=DEMO_TENANT_FALCON_ID,
        tenant_name="PROJECT-FALCON",
        user_id="alex.mercer@partner.example",
        roles=("analyst",),
    ),
    DemoPersonaSpec(
        persona_key="orion_analyst_bob",
        display_name="Bob Vance (PROJECT-ORION Propulsion Analyst)",
        tenant_id=DEMO_TENANT_ORION_ID,
        tenant_name="PROJECT-ORION",
        user_id="bob@orion.example",
        roles=("analyst",),
    ),
)

_ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost", "testclient"})
_ALLOWED_RFC1918_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_REQUIRED_DEMO_HEADER = "X-Sentinel-Demo"

logger = logging.getLogger(__name__)

demo_router = APIRouter()


def _is_allowed_local_demo_client_host(client_host: str) -> bool:
    """Allow loopback hosts and strict RFC1918 Docker bridge IPv4 peers in local demo mode."""
    normalized = client_host.strip().lower()
    if not normalized:
        return False
    if normalized in _ALLOWED_LOOPBACK_HOSTS:
        return True
    try:
        addr = ipaddress.ip_address(normalized)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_loopback:
        return True
    if addr.is_unspecified or addr.is_link_local:
        return False
    return isinstance(addr, ipaddress.IPv4Address) and any(
        addr in network for network in _ALLOWED_RFC1918_IPV4_NETWORKS
    )


def require_local_demo_guard(request: Request) -> None:
    """Double-verify ENVIRONMENT=local, opt-in flag, and loopback/RFC1918 client host (else 404)."""
    runtime = get_query_runtime(request)
    settings = runtime.settings
    if settings.environment != "local" or not settings.enable_local_demo_routes:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")

    client_host = request.client.host if request.client is not None else ""
    if not _is_allowed_local_demo_client_host(client_host):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")


class DemoPersonaBootstrapItem(BaseModel):
    """Minted short-lived JWT and metadata for a hardcoded demo persona."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    persona_key: str
    display_name: str
    tenant_id: UUID
    tenant_name: str
    user_id: str
    roles: list[str]
    access_token: str
    expires_in_seconds: int


class DemoBootstrapResponse(BaseModel):
    """Bootstrap payload for Phase 4B local persona switcher & live revocation demo."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    personas: list[DemoPersonaBootstrapItem]
    revocable_document_id: UUID
    revocable_target_user_id: str
    partner_viewer_granted: bool


class DemoAclToggleRequest(BaseModel):
    """Zero-trust local ACL toggle payload (tenant_id comes strictly from verified admin JWT)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    document_id: UUID
    target_user_id: str = Field(..., min_length=3, max_length=128)
    grant: bool


class DemoAclToggleResponse(BaseModel):
    """Result of toggling an OpenFGA viewer tuple in local demo mode."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: UUID
    document_id: UUID
    target_user_id: str
    relation: str
    granted: bool


@demo_router.get(
    "/api/v1/demo/bootstrap",
    response_model=DemoBootstrapResponse,
    dependencies=[Depends(require_local_demo_guard)],
)
async def bootstrap_local_demo(
    request: Request,
    authorizer: Annotated[OpenFgaAuthorizer, Depends(get_openfga_authorizer)],
) -> DemoBootstrapResponse:
    """Mint 15-minute JWTs strictly for the 3 hardcoded demo personas (local opt-in only)."""
    if (request.headers.get(_REQUIRED_DEMO_HEADER) or "").strip() != "1":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing or invalid X-Sentinel-Demo header.",
        )

    settings = get_query_runtime(request).settings
    now = datetime.now(tz=UTC)
    ttl_seconds = 900
    exp_ts = int((now + timedelta(seconds=ttl_seconds)).timestamp())
    iat_ts = int(now.timestamp())

    personas_out: list[DemoPersonaBootstrapItem] = []
    for spec in DEMO_PERSONAS:
        token = jwt.encode(
            {
                "iat": iat_ts,
                "exp": exp_ts,
                "iss": settings.jwt_issuer,
                "aud": settings.jwt_audience,
                "tenant_id": str(spec.tenant_id),
                "user_id": spec.user_id,
                "roles": list(spec.roles),
            },
            settings.require_jwt_secret_key(),
            algorithm=settings.jwt_algorithm,
        )
        personas_out.append(
            DemoPersonaBootstrapItem(
                persona_key=spec.persona_key,
                display_name=spec.display_name,
                tenant_id=spec.tenant_id,
                tenant_name=spec.tenant_name,
                user_id=spec.user_id,
                roles=list(spec.roles),
                access_token=token,
                expires_in_seconds=ttl_seconds,
            )
        )

    partner_granted = await authorizer.check_document_access(
        tenant_id=DEMO_TENANT_FALCON_ID,
        document_id=DEMO_DOC_FALCON_RESTRICTED_MA_ID,
        user_id="alex.mercer@partner.example",
        relation="viewer",
    )
    return DemoBootstrapResponse(
        personas=personas_out,
        revocable_document_id=DEMO_DOC_FALCON_RESTRICTED_MA_ID,
        revocable_target_user_id="alex.mercer@partner.example",
        partner_viewer_granted=partner_granted,
    )


@demo_router.post(
    "/api/v1/demo/acl/toggle",
    response_model=DemoAclToggleResponse,
    dependencies=[Depends(require_local_demo_guard)],
)
async def toggle_local_demo_acl(
    payload: DemoAclToggleRequest,
    authorizer: Annotated[OpenFgaAuthorizer, Depends(get_openfga_authorizer)],
) -> DemoAclToggleResponse:
    """Grant or revoke a live OpenFGA viewer tuple within the caller's JWT-bound tenant."""
    actor: TenantContext = get_tenant_context()
    if "admin" not in actor.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin role is required to toggle demo OpenFGA tuples.",
        )
    if payload.document_id == NIL_UUID:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Nil document_id is forbidden.",
        )

    allowed_tenant_users = {
        spec.user_id for spec in DEMO_PERSONAS if spec.tenant_id == actor.tenant_id
    }
    if payload.target_user_id not in allowed_tenant_users:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Target user is not an allowlisted demo persona in the active tenant.",
        )

    action = "demo.acl.grant" if payload.grant else "demo.acl.revoke"
    fga_mutated = False
    was_granted = False

    try:
        async with tenant_scoped_session(tenant_id=actor.tenant_id) as session:
            doc_exists = await session.scalar(
                select(Document.id).where(
                    Document.tenant_id == actor.tenant_id,
                    Document.id == payload.document_id,
                    Document.status == "ready",
                )
            )
            if doc_exists is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Target document does not exist in active tenant.",
                )

            # Flush AuditLog before mutating OpenFGA; revert OpenFGA if commit fails.
            session.add(
                AuditLog(
                    tenant_id=actor.tenant_id,
                    id=uuid4(),
                    actor_id=actor.user_id,
                    action=action,
                    document_id=doc_exists,
                    details_json={
                        "decision": "allow",
                        "granted": payload.grant,
                        "relation": "viewer",
                        "target_user_id": payload.target_user_id,
                    },
                )
            )
            await session.flush()

            was_granted = await authorizer.check_document_access(
                tenant_id=actor.tenant_id,
                document_id=payload.document_id,
                user_id=payload.target_user_id,
                relation="viewer",
            )
            if payload.grant:
                await authorizer.grant_document_user_relation(
                    tenant_id=actor.tenant_id,
                    document_id=payload.document_id,
                    user_id=payload.target_user_id,
                    relation="viewer",
                )
                fga_mutated = not was_granted
            else:
                await authorizer.revoke_document_user_relation(
                    tenant_id=actor.tenant_id,
                    document_id=payload.document_id,
                    user_id=payload.target_user_id,
                    relation="viewer",
                )
                fga_mutated = was_granted
    except BaseException:
        if fga_mutated:
            try:
                if was_granted:
                    await authorizer.grant_document_user_relation(
                        tenant_id=actor.tenant_id,
                        document_id=payload.document_id,
                        user_id=payload.target_user_id,
                        relation="viewer",
                    )
                else:
                    await authorizer.revoke_document_user_relation(
                        tenant_id=actor.tenant_id,
                        document_id=payload.document_id,
                        user_id=payload.target_user_id,
                        relation="viewer",
                    )
            except Exception as revert_exc:
                logger.error(
                    "Failed to revert demo OpenFGA tuple after audit commit error (%s).",
                    type(revert_exc).__name__,
                )
        raise

    return DemoAclToggleResponse(
        tenant_id=actor.tenant_id,
        document_id=payload.document_id,
        target_user_id=payload.target_user_id,
        relation="viewer",
        granted=payload.grant,
    )
