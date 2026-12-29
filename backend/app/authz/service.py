"""High-level fail-closed OpenFGA document authorization, BatchCheck filter, and tuple service."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Literal
from uuid import UUID

from backend.app.authz.bootstrap import OpenFgaStoreBinding, ensure_openfga_store_and_model
from backend.app.authz.identifiers import (
    AuthzIdentifierError,
    format_document_object,
    format_folder_object,
    format_group_memberset,
    format_group_object,
    format_tenant_object,
    format_user_principal,
    parse_document_object,
    parse_principal_for_tenant,
    require_non_nil_uuid,
    validate_relation_name,
)
from backend.app.authz.openfga import (
    BatchCheckQuery,
    FgaTupleKey,
    OpenFgaClient,
    OpenFgaError,
    OpenFgaUnavailableError,
)
from backend.app.core.config import OpenFgaSettings, get_openfga_settings

logger = logging.getLogger(__name__)

DocumentAuthorizerCallback = Callable[[UUID, UUID, str], Awaitable[bool]]

ShareRelation = Literal["owner", "editor", "viewer"]
SharePrincipalType = Literal["user", "group"]
ALLOWED_SHARE_RELATIONS: frozenset[str] = frozenset({"owner", "editor", "viewer"})


@dataclass(frozen=True, slots=True)
class DocumentShareTuple:
    """Tenant-verified direct user or group share tuple on a document."""

    principal_type: SharePrincipalType
    principal_id: str
    relation: ShareRelation


@dataclass(frozen=True, slots=True)
class DocumentBatchAuthzOutcome:
    """Result of evaluating BatchCheck over deduplicated candidate document_ids."""

    allowed_document_ids: frozenset[UUID]
    denied_document_ids: tuple[UUID, ...]
    deny_reason: str | None = None


@dataclass(frozen=True, slots=True)
class AccessibleDocumentsOutcome:
    """Fail-closed outcome of enumerating accessible document_ids via OpenFGA ListObjects."""

    document_ids: tuple[UUID, ...]
    ok: bool
    error_reason: str | None = None


class OpenFgaAuthorizer:
    """Tenant-bound OpenFGA authorization and document tuple lifecycle coordinator."""

    def __init__(
        self,
        *,
        client: OpenFgaClient,
        binding: OpenFgaStoreBinding,
    ) -> None:
        self._client = client
        self._binding = binding

    @property
    def binding(self) -> OpenFgaStoreBinding:
        """Active pinned (store_id, authorization_model_id) binding."""
        return self._binding

    async def check_document_access(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        user_id: str,
        relation: str = "viewer",
    ) -> bool:
        """Fail-closed single-document access check returning False on denial or OpenFGA error."""
        try:
            checked_rel = validate_relation_name(relation)
            tk = FgaTupleKey(
                user=format_user_principal(tenant_id, user_id),
                relation=checked_rel,
                object=format_document_object(tenant_id, document_id),
            )
            return await self._client.check(
                store_id=self._binding.store_id,
                authorization_model_id=self._binding.authorization_model_id,
                tuple_key=tk,
            )
        except (AuthzIdentifierError, OpenFgaError):
            return False

    async def filter_authorized_documents(
        self,
        *,
        tenant_id: UUID,
        user_id: str,
        document_ids: Sequence[UUID],
        relation: str = "viewer",
    ) -> DocumentBatchAuthzOutcome:
        """Execute deduplicated BatchCheck and fail closed on per-item or transport errors."""
        checked_tid = require_non_nil_uuid(tenant_id, field_name="tenant_id")
        user_principal = format_user_principal(checked_tid, user_id)
        checked_rel = validate_relation_name(relation)

        deduped_ids: list[UUID] = []
        malformed_ids: list[UUID] = []
        seen: set[UUID] = set()
        for raw_doc_id in document_ids:
            try:
                valid_did = require_non_nil_uuid(raw_doc_id, field_name="document_id")
            except AuthzIdentifierError:
                malformed_ids.append(raw_doc_id if isinstance(raw_doc_id, UUID) else UUID(int=0))
                continue
            if valid_did not in seen:
                seen.add(valid_did)
                deduped_ids.append(valid_did)

        if not deduped_ids:
            return DocumentBatchAuthzOutcome(
                allowed_document_ids=frozenset(),
                denied_document_ids=tuple(malformed_ids),
                deny_reason="invalid_document_id" if malformed_ids else None,
            )

        queries = [
            BatchCheckQuery(
                tuple_key=FgaTupleKey(
                    user=user_principal,
                    relation=checked_rel,
                    object=format_document_object(checked_tid, did),
                ),
                correlation_id=did.hex,
            )
            for did in deduped_ids
        ]

        try:
            outcomes = await self._client.batch_check(
                store_id=self._binding.store_id,
                authorization_model_id=self._binding.authorization_model_id,
                checks=queries,
            )
        except (OpenFgaUnavailableError, OpenFgaError):
            return DocumentBatchAuthzOutcome(
                allowed_document_ids=frozenset(),
                denied_document_ids=tuple(deduped_ids),
                deny_reason="openfga_unavailable",
            )

        allowed: set[UUID] = set()
        denied: list[UUID] = []
        had_item_error = False

        for did in deduped_ids:
            item = outcomes.get(did.hex)
            if item is not None and item.allowed and item.error_message is None:
                allowed.add(did)
            else:
                denied.append(did)
                if item is None or item.error_message is not None:
                    had_item_error = True

        reason: str | None = None
        if denied:
            reason = "openfga_item_error" if had_item_error else "openfga_denied"
        if malformed_ids and reason is None:
            reason = "invalid_document_id"

        return DocumentBatchAuthzOutcome(
            allowed_document_ids=frozenset(allowed),
            denied_document_ids=(*malformed_ids, *denied),
            deny_reason=reason,
        )

    async def list_accessible_documents(
        self,
        *,
        tenant_id: UUID,
        user_id: str,
        relation: str = "viewer",
    ) -> AccessibleDocumentsOutcome:
        """Enumerate accessible document UUIDs via OpenFGA ListObjects, failing closed on error."""
        try:
            checked_tid = require_non_nil_uuid(tenant_id, field_name="tenant_id")
            user_principal = format_user_principal(checked_tid, user_id)
            checked_rel = validate_relation_name(relation)
            raw_objects = await self._client.list_objects(
                store_id=self._binding.store_id,
                authorization_model_id=self._binding.authorization_model_id,
                user=user_principal,
                relation=checked_rel,
                object_type="document",
            )
            parsed_ids: set[UUID] = set()
            for raw_obj in raw_objects:
                doc_uuid = parse_document_object(raw_obj, expected_tenant_id=checked_tid)
                parsed_ids.add(doc_uuid)
        except AuthzIdentifierError:
            logger.warning(
                "OpenFGA ListObjects returned malformed or cross-tenant object identifier."
            )
            return AccessibleDocumentsOutcome(
                document_ids=(),
                ok=False,
                error_reason="invalid_identifier",
            )
        except (OpenFgaUnavailableError, OpenFgaError):
            return AccessibleDocumentsOutcome(
                document_ids=(),
                ok=False,
                error_reason="openfga_unavailable",
            )

        ordered = tuple(sorted(parsed_ids, key=str))
        return AccessibleDocumentsOutcome(
            document_ids=ordered,
            ok=True,
            error_reason=None,
        )

    async def grant_document_user_relation(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        user_id: str,
        relation: str = "viewer",
        bind_tenant: bool = True,
    ) -> None:
        """Grant user:<tid>:<uid> relation (viewer/editor/owner) on document:<tid>:<did>."""
        checked_rel = validate_relation_name(relation)
        doc_obj = format_document_object(tenant_id, document_id)
        tuples = [
            FgaTupleKey(
                user=format_user_principal(tenant_id, user_id),
                relation=checked_rel,
                object=doc_obj,
            )
        ]
        if bind_tenant:
            tuples.append(
                FgaTupleKey(
                    user=format_tenant_object(tenant_id),
                    relation="tenant",
                    object=doc_obj,
                )
            )
        await self._client.write_tuples(
            store_id=self._binding.store_id,
            authorization_model_id=self._binding.authorization_model_id,
            writes=tuples,
        )

    async def revoke_document_user_relation(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        user_id: str,
        relation: str = "viewer",
    ) -> None:
        """Revoke user:<tid>:<uid> relation on document:<tid>:<did> idempotently."""
        checked_rel = validate_relation_name(relation)
        await self._client.write_tuples(
            store_id=self._binding.store_id,
            authorization_model_id=self._binding.authorization_model_id,
            deletes=[
                FgaTupleKey(
                    user=format_user_principal(tenant_id, user_id),
                    relation=checked_rel,
                    object=format_document_object(tenant_id, document_id),
                )
            ],
        )

    async def grant_group_member(
        self,
        *,
        tenant_id: UUID,
        group_id: str,
        member_user_id: str | None = None,
        nested_group_id: str | None = None,
    ) -> None:
        """Add a direct user or nested group#member to group:<tid>:<gid>."""
        if (member_user_id is None) == (nested_group_id is None):
            raise ValueError("Provide exactly one of member_user_id or nested_group_id.")
        group_obj = format_group_object(tenant_id, group_id)
        subject = (
            format_user_principal(tenant_id, member_user_id)
            if member_user_id is not None
            else format_group_memberset(tenant_id, nested_group_id or "")
        )
        await self._client.write_tuples(
            store_id=self._binding.store_id,
            authorization_model_id=self._binding.authorization_model_id,
            writes=[
                FgaTupleKey(
                    user=format_tenant_object(tenant_id),
                    relation="tenant",
                    object=group_obj,
                ),
                FgaTupleKey(user=subject, relation="member", object=group_obj),
            ],
        )

    async def grant_document_group_relation(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        group_id: str,
        relation: str = "viewer",
    ) -> None:
        """Grant group:<tid>:<gid>#member relation on document:<tid>:<did>."""
        checked_rel = validate_relation_name(relation)
        doc_obj = format_document_object(tenant_id, document_id)
        await self._client.write_tuples(
            store_id=self._binding.store_id,
            authorization_model_id=self._binding.authorization_model_id,
            writes=[
                FgaTupleKey(
                    user=format_tenant_object(tenant_id),
                    relation="tenant",
                    object=doc_obj,
                ),
                FgaTupleKey(
                    user=format_group_memberset(tenant_id, group_id),
                    relation=checked_rel,
                    object=doc_obj,
                ),
            ],
        )

    async def revoke_document_group_relation(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        group_id: str,
        relation: str = "viewer",
    ) -> None:
        """Revoke group:<tid>/<gid>#member relation on document:<tid>/<did> idempotently."""
        checked_rel = validate_relation_name(relation)
        await self._client.write_tuples(
            store_id=self._binding.store_id,
            authorization_model_id=self._binding.authorization_model_id,
            deletes=[
                FgaTupleKey(
                    user=format_group_memberset(tenant_id, group_id),
                    relation=checked_rel,
                    object=format_document_object(tenant_id, document_id),
                )
            ],
        )

    async def list_document_shares(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
    ) -> tuple[DocumentShareTuple, ...]:
        """List direct same-tenant user/group shares on document:<tid>/<did>."""
        checked_tid = require_non_nil_uuid(tenant_id, field_name="tenant_id")
        checked_did = require_non_nil_uuid(document_id, field_name="document_id")
        doc_obj = format_document_object(checked_tid, checked_did)
        tuples = await self._client.read_tuples(
            store_id=self._binding.store_id,
            tuple_key_filter={"object": doc_obj},
        )
        shares: dict[tuple[str, str, str], DocumentShareTuple] = {}
        for tk in tuples:
            if tk.relation not in ALLOWED_SHARE_RELATIONS:
                continue
            parsed = parse_principal_for_tenant(tk.user, expected_tenant_id=checked_tid)
            if parsed is None:
                continue
            principal_type, principal_id = parsed
            rel: ShareRelation = (
                "owner"
                if tk.relation == "owner"
                else ("editor" if tk.relation == "editor" else "viewer")
            )
            key = (principal_type, principal_id, rel)
            shares[key] = DocumentShareTuple(
                principal_type=principal_type,
                principal_id=principal_id,
                relation=rel,
            )
        rel_rank = {"owner": 0, "editor": 1, "viewer": 2}
        return tuple(
            sorted(
                shares.values(),
                key=lambda s: (rel_rank[s.relation], s.principal_type, s.principal_id),
            )
        )

    async def bind_document_parent_folder(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        folder_id: UUID,
    ) -> None:
        """Bind folder:<tid>:<fid> as parent of document:<tid>:<did>."""
        folder_obj = format_folder_object(tenant_id, folder_id)
        doc_obj = format_document_object(tenant_id, document_id)
        await self._client.write_tuples(
            store_id=self._binding.store_id,
            authorization_model_id=self._binding.authorization_model_id,
            writes=[
                FgaTupleKey(
                    user=format_tenant_object(tenant_id),
                    relation="tenant",
                    object=folder_obj,
                ),
                FgaTupleKey(
                    user=format_tenant_object(tenant_id),
                    relation="tenant",
                    object=doc_obj,
                ),
                FgaTupleKey(user=folder_obj, relation="parent", object=doc_obj),
            ],
        )

    async def delete_document_tuples(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
    ) -> int:
        """Purge all OpenFGA tuples referencing document:<tid>:<did> as object or parent user."""
        return await self._client.delete_document_tuples(
            store_id=self._binding.store_id,
            authorization_model_id=self._binding.authorization_model_id,
            tenant_id=tenant_id,
            document_id=document_id,
        )

    async def grant_tenant_user_relation(
        self,
        *,
        tenant_id: UUID,
        user_id: str,
        relation: Literal["admin", "member"],
    ) -> None:
        """Grant user:<tid>/<uid> tenant admin or member relation on tenant:<tid>."""
        if relation not in {"admin", "member"}:
            msg = f"Unsupported tenant relation: {relation!r}."
            raise AuthzIdentifierError(msg)
        await self._client.write_tuples(
            store_id=self._binding.store_id,
            authorization_model_id=self._binding.authorization_model_id,
            writes=[
                FgaTupleKey(
                    user=format_user_principal(tenant_id, user_id),
                    relation=relation,
                    object=format_tenant_object(tenant_id),
                )
            ],
        )

    async def revoke_tenant_user_relation(
        self,
        *,
        tenant_id: UUID,
        user_id: str,
        relation: Literal["admin", "member"],
    ) -> None:
        """Revoke user:<tid>/<uid> tenant admin or member relation idempotently."""
        if relation not in {"admin", "member"}:
            msg = f"Unsupported tenant relation: {relation!r}."
            raise AuthzIdentifierError(msg)
        await self._client.write_tuples(
            store_id=self._binding.store_id,
            authorization_model_id=self._binding.authorization_model_id,
            deletes=[
                FgaTupleKey(
                    user=format_user_principal(tenant_id, user_id),
                    relation=relation,
                    object=format_tenant_object(tenant_id),
                )
            ],
        )

    async def revoke_group_member(
        self,
        *,
        tenant_id: UUID,
        group_id: str,
        member_user_id: str,
    ) -> None:
        """Remove a direct user from group:<tid>/<gid> idempotently."""
        await self._client.write_tuples(
            store_id=self._binding.store_id,
            authorization_model_id=self._binding.authorization_model_id,
            deletes=[
                FgaTupleKey(
                    user=format_user_principal(tenant_id, member_user_id),
                    relation="member",
                    object=format_group_object(tenant_id, group_id),
                )
            ],
        )

    async def delete_group_tuples(
        self,
        *,
        tenant_id: UUID,
        group_id: str,
    ) -> int:
        """Purge all OpenFGA membership and share tuples referencing group:<tid>/<gid>."""
        group_obj = format_group_object(tenant_id, group_id)
        group_memberset = format_group_memberset(tenant_id, group_id)

        object_tuples = await self._client.read_tuples(
            store_id=self._binding.store_id,
            tuple_key_filter={"object": group_obj},
        )
        doc_share_tuples = await self._client.read_tuples(
            store_id=self._binding.store_id,
            tuple_key_filter={"user": group_memberset, "object": "document:"},
        )
        folder_share_tuples = await self._client.read_tuples(
            store_id=self._binding.store_id,
            tuple_key_filter={"user": group_memberset, "object": "folder:"},
        )
        nested_group_tuples = await self._client.read_tuples(
            store_id=self._binding.store_id,
            tuple_key_filter={"user": group_memberset, "object": "group:"},
        )

        to_delete = list(
            dict.fromkeys(
                [
                    *object_tuples,
                    *doc_share_tuples,
                    *folder_share_tuples,
                    *nested_group_tuples,
                ]
            )
        )
        if not to_delete:
            return 0
        await self._client.write_tuples(
            store_id=self._binding.store_id,
            authorization_model_id=self._binding.authorization_model_id,
            deletes=to_delete,
        )
        return len(to_delete)

    async def revoke_user_tenant_and_group_tuples(
        self,
        *,
        tenant_id: UUID,
        user_id: str,
        group_ids: Sequence[str] = (),
    ) -> None:
        """Revoke tenant admin/member and specified group member tuples for a removed user."""
        user_principal = format_user_principal(tenant_id, user_id)
        tenant_obj = format_tenant_object(tenant_id)
        deletes: list[FgaTupleKey] = [
            FgaTupleKey(user=user_principal, relation="admin", object=tenant_obj),
            FgaTupleKey(user=user_principal, relation="member", object=tenant_obj),
        ]
        for gid in dict.fromkeys(group_ids):
            deletes.append(
                FgaTupleKey(
                    user=user_principal,
                    relation="member",
                    object=format_group_object(tenant_id, gid),
                )
            )
        await self._client.write_tuples(
            store_id=self._binding.store_id,
            authorization_model_id=self._binding.authorization_model_id,
            deletes=deletes,
        )


def build_openfga_document_authorizer(
    authorizer: OpenFgaAuthorizer,
    *,
    relation: str = "viewer",
) -> DocumentAuthorizerCallback:
    """Adapt an existing OpenFgaAuthorizer into worker/app/pii/vault.py's DocumentAuthorizer."""
    checked_rel = validate_relation_name(relation)

    async def _callback(tenant_id: UUID, document_id: UUID, user_id: str) -> bool:
        return await authorizer.check_document_access(
            tenant_id=tenant_id,
            document_id=document_id,
            user_id=user_id,
            relation=checked_rel,
        )

    return _callback


def build_ephemeral_openfga_document_authorizer(
    *,
    settings: OpenFgaSettings | None = None,
    relation: str = "viewer",
) -> DocumentAuthorizerCallback:
    """Event-loop-safe default DocumentAuthorizer opening/closing OpenFgaClient via async with."""
    checked_rel = validate_relation_name(relation)

    async def _callback(tenant_id: UUID, document_id: UUID, user_id: str) -> bool:
        try:
            active_settings = settings or get_openfga_settings()
            async with OpenFgaClient.from_settings(active_settings) as client:
                binding = await ensure_openfga_store_and_model(
                    client,
                    settings=active_settings,
                )
                authorizer = OpenFgaAuthorizer(client=client, binding=binding)
                return await authorizer.check_document_access(
                    tenant_id=tenant_id,
                    document_id=document_id,
                    user_id=user_id,
                    relation=checked_rel,
                )
        except Exception:
            return False

    return _callback


async def purge_document_tuples_ephemeral(
    *,
    tenant_id: UUID,
    document_id: UUID,
    settings: OpenFgaSettings | None = None,
) -> int:
    """Open and close a short-lived OpenFgaClient to delete all tuples for a deleted document."""
    active_settings = settings or get_openfga_settings()
    async with OpenFgaClient.from_settings(active_settings) as client:
        binding = await ensure_openfga_store_and_model(client, settings=active_settings)
        return await client.delete_document_tuples(
            store_id=binding.store_id,
            authorization_model_id=binding.authorization_model_id,
            tenant_id=tenant_id,
            document_id=document_id,
        )
