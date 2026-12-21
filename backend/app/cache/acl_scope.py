"""Live OpenFGA ListObjects + PostgreSQL FORCE RLS @acl_scope_hash derivation.

Computes a deterministic SHA-256 fingerprint over the caller's live effective document permissions
intersected with ready, non-tombstoned active document versions under FORCE RLS so:
1. Two principals in the same tenant with different OpenFGA permissions never share cache entries.
2. Any OpenFGA revocation, document version cutover, or DOCUMENT_DELETED tombstone shifts the
   fingerprint immediately with zero invalidation race window.
3. Callers with 0 accessible documents or >= max_acl_docs (strictly < OpenFGA's 1000 ListObjects
   truncation ceiling) bypass semantic caching cleanly without suppressing authz audit logs.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Protocol
from uuid import UUID

from sqlalchemy import exists, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.authz.bootstrap import OpenFgaStoreBinding
from backend.app.authz.service import AccessibleDocumentsOutcome
from backend.app.db.models import Document, DocumentTombstone
from backend.app.db.session import tenant_scoped_session
from backend.app.security.context import NIL_UUID, TenantContext

DEFAULT_MAX_CACHEABLE_ACL_DOCS = 500
OPENFGA_LIST_OBJECTS_SAFE_CEILING = 950


@dataclass(frozen=True, slots=True)
class AclScopeSnapshot:
    """Resolved per-request authorization and live document-version scope for semantic caching."""

    tenant_id: UUID
    cache_eligible: bool
    acl_scope_hash: str | None
    effective_document_versions: tuple[tuple[UUID, UUID], ...]
    ineligible_reason: str | None = None

    @property
    def acl_scope_hash_prefix(self) -> str | None:
        """Safe 12-character hex correlation prefix for observability responses."""
        if self.acl_scope_hash is None:
            return None
        return self.acl_scope_hash[:12]

    @property
    def effective_version_map(self) -> Mapping[UUID, UUID]:
        """Immutable {document_id: active_version_id} map verified under FORCE RLS."""
        return MappingProxyType(dict(self.effective_document_versions))

    def contains_document_version(self, *, document_id: UUID, version_id: UUID) -> bool:
        """Return True iff (document_id, version_id) is live and authorized in this snapshot."""
        return (document_id, version_id) in self.effective_document_versions


class AccessibleDocumentLister(Protocol):
    """Protocol satisfied by OpenFgaAuthorizer for ListObjects scope enumeration."""

    @property
    def binding(self) -> OpenFgaStoreBinding: ...

    async def list_accessible_documents(
        self,
        *,
        tenant_id: UUID,
        user_id: str,
        relation: str = "viewer",
    ) -> AccessibleDocumentsOutcome: ...


class AclScopeResolver:
    """Derives @acl_scope_hash from OpenFGA ListObjects intersected with Postgres FORCE RLS."""

    def __init__(
        self,
        *,
        authorizer: AccessibleDocumentLister,
        max_acl_docs: int = DEFAULT_MAX_CACHEABLE_ACL_DOCS,
        relation: str = "viewer",
        session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> None:
        if (
            isinstance(max_acl_docs, bool)
            or not isinstance(max_acl_docs, int)
            or not (1 <= max_acl_docs <= OPENFGA_LIST_OBJECTS_SAFE_CEILING)
        ):
            msg = (
                f"max_acl_docs must be an integer between 1 and "
                f"{OPENFGA_LIST_OBJECTS_SAFE_CEILING} (strictly below OpenFGA's 1000 ceiling), "
                f"got {max_acl_docs!r}."
            )
            raise ValueError(msg)
        self._authorizer = authorizer
        self._max_acl_docs = max_acl_docs
        self._relation = relation
        self._session_factory = session_factory

    @property
    def max_acl_docs(self) -> int:
        """Configured truncation-safe maximum accessible documents eligible for caching."""
        return self._max_acl_docs

    async def resolve_scope(self, *, actor: TenantContext) -> AclScopeSnapshot:
        """Resolve caller's live effective authorization + active document-version scope."""
        if not isinstance(actor, TenantContext):
            raise TypeError("actor must be a verified TenantContext instance.")

        listed = await self._authorizer.list_accessible_documents(
            tenant_id=actor.tenant_id,
            user_id=actor.user_id,
            relation=self._relation,
        )
        if not listed.ok:
            return AclScopeSnapshot(
                tenant_id=actor.tenant_id,
                cache_eligible=False,
                acl_scope_hash=None,
                effective_document_versions=(),
                ineligible_reason=listed.error_reason or "openfga_error",
            )

        doc_count = len(listed.document_ids)
        if doc_count == 0:
            return AclScopeSnapshot(
                tenant_id=actor.tenant_id,
                cache_eligible=False,
                acl_scope_hash=None,
                effective_document_versions=(),
                ineligible_reason="zero_accessible_documents",
            )
        # Strict >= guard detects potential OpenFGA 1000-object ListObjects truncation
        if doc_count >= self._max_acl_docs:
            return AclScopeSnapshot(
                tenant_id=actor.tenant_id,
                cache_eligible=False,
                acl_scope_hash=None,
                effective_document_versions=(),
                ineligible_reason="acl_doc_cap_reached",
            )

        tombstone_exists = exists(
            select(1).where(
                DocumentTombstone.tenant_id == Document.tenant_id,
                DocumentTombstone.document_id == Document.id,
            )
        )
        stmt = select(Document.id, Document.active_version_id).where(
            Document.tenant_id == actor.tenant_id,
            Document.id.in_(listed.document_ids),
            Document.status == "ready",
            Document.active_version_id.is_not(None),
            ~tombstone_exists,
        )

        async with tenant_scoped_session(
            tenant_id=actor.tenant_id,
            session_factory=self._session_factory,
        ) as session:
            db_rows = (await session.execute(stmt)).all()

        live_pairs: list[tuple[UUID, UUID]] = []
        for raw_did, raw_vid in db_rows:
            if (
                isinstance(raw_did, UUID)
                and isinstance(raw_vid, UUID)
                and raw_did != NIL_UUID
                and raw_vid != NIL_UUID
            ):
                live_pairs.append((raw_did, raw_vid))

        if not live_pairs:
            return AclScopeSnapshot(
                tenant_id=actor.tenant_id,
                cache_eligible=False,
                acl_scope_hash=None,
                effective_document_versions=(),
                ineligible_reason="zero_live_ready_documents",
            )

        live_pairs.sort(key=lambda pair: (str(pair[0]), str(pair[1])))
        ordered_pairs = tuple(live_pairs)

        canonical = json.dumps(
            {
                "effective_documents": [f"{did}:{vid}" for did, vid in ordered_pairs],
                "openfga_model_id": self._authorizer.binding.authorization_model_id,
                "openfga_store_id": self._authorizer.binding.store_id,
                "relation": self._relation,
                "schema": "sentinel_acl_scope_v1",
                "tenant_id": str(actor.tenant_id),
            },
            separators=(",", ":"),
            sort_keys=True,
        )
        scope_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

        return AclScopeSnapshot(
            tenant_id=actor.tenant_id,
            cache_eligible=True,
            acl_scope_hash=scope_hash,
            effective_document_versions=ordered_pairs,
            ineligible_reason=None,
        )
