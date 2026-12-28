"""Fail-closed tenant-scoped Zanzibar object and principal identifier constructors."""

from __future__ import annotations

import re
from typing import Literal
from uuid import UUID

from backend.app.security.context import NIL_UUID, USER_ID_PATTERN

GROUP_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
RELATION_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_]{1,63}$")


class AuthzIdentifierError(ValueError):
    """Raised when an OpenFGA object, principal, or relation violates zero-trust formatting."""


def require_non_nil_uuid(value: object, *, field_name: str) -> UUID:
    """Validate that value is a non-nil UUID instance."""
    if not isinstance(value, UUID):
        msg = f"{field_name} must be a UUID instance, got {type(value).__name__}."
        raise AuthzIdentifierError(msg)
    if value == NIL_UUID:
        msg = f"Nil UUID is forbidden for {field_name}."
        raise AuthzIdentifierError(msg)
    return value


def validate_actor_id(actor_id: object, *, field_name: str = "actor_id") -> str:
    """Validate principal ID forbidding Zanzibar wildcards (*, #, :) and whitespace."""
    if not isinstance(actor_id, str) or USER_ID_PATTERN.fullmatch(actor_id) is None:
        msg = (
            f"{field_name} must match ^[A-Za-z0-9._@-]{{1,128}}$ without Zanzibar wildcards, "
            f"got {actor_id!r}."
        )
        raise AuthzIdentifierError(msg)
    return actor_id


def validate_group_id(group_id: object, *, field_name: str = "group_id") -> str:
    """Validate intra-tenant group identifier forbidding Zanzibar special characters."""
    if not isinstance(group_id, str) or GROUP_ID_PATTERN.fullmatch(group_id) is None:
        msg = f"{field_name} must match ^[A-Za-z0-9._-]{{1,128}}$, got {group_id!r}."
        raise AuthzIdentifierError(msg)
    return group_id


def validate_relation_name(relation: object, *, field_name: str = "relation") -> str:
    """Validate OpenFGA relation identifier."""
    if not isinstance(relation, str) or RELATION_NAME_PATTERN.fullmatch(relation) is None:
        msg = f"{field_name} must match ^[a-z][a-z0-9_]{{1,63}}$, got {relation!r}."
        raise AuthzIdentifierError(msg)
    return relation


def format_tenant_object(tenant_id: UUID) -> str:
    """Format canonical tenant object identifier: tenant:<tenant_uuid>."""
    checked_tid = require_non_nil_uuid(tenant_id, field_name="tenant_id")
    return f"tenant:{checked_tid}"


def format_user_principal(tenant_id: UUID, actor_id: str) -> str:
    """Format tenant-scoped user principal: user:<tenant_uuid>/<actor_id>."""
    checked_tid = require_non_nil_uuid(tenant_id, field_name="tenant_id")
    checked_actor = validate_actor_id(actor_id)
    return f"user:{checked_tid}/{checked_actor}"


def format_group_object(tenant_id: UUID, group_id: str) -> str:
    """Format tenant-scoped group object: group:<tenant_uuid>/<group_id>."""
    checked_tid = require_non_nil_uuid(tenant_id, field_name="tenant_id")
    checked_gid = validate_group_id(group_id)
    return f"group:{checked_tid}/{checked_gid}"


def format_group_memberset(tenant_id: UUID, group_id: str) -> str:
    """Format tenant-scoped group userset: group:<tenant_uuid>/<group_id>#member."""
    return f"{format_group_object(tenant_id, group_id)}#member"


def format_folder_object(tenant_id: UUID, folder_id: UUID) -> str:
    """Format tenant-scoped folder object: folder:<tenant_uuid>/<folder_uuid>."""
    checked_tid = require_non_nil_uuid(tenant_id, field_name="tenant_id")
    checked_fid = require_non_nil_uuid(folder_id, field_name="folder_id")
    return f"folder:{checked_tid}/{checked_fid}"


def format_document_object(tenant_id: UUID, document_id: UUID) -> str:
    """Format tenant-scoped document object: document:<tenant_uuid>/<doc_uuid>."""
    checked_tid = require_non_nil_uuid(tenant_id, field_name="tenant_id")
    checked_did = require_non_nil_uuid(document_id, field_name="document_id")
    return f"document:{checked_tid}/{checked_did}"


def parse_document_object(raw_object: str, *, expected_tenant_id: UUID) -> UUID:
    """Parse document:<tenant_uuid>/<doc_uuid> and enforce exact tenant binding."""
    checked_expected = require_non_nil_uuid(expected_tenant_id, field_name="expected_tenant_id")
    if not isinstance(raw_object, str):
        raise AuthzIdentifierError("Document object identifier must be a string.")
    type_prefix, sep, inner_id = raw_object.partition(":")
    if not sep or type_prefix != "document" or ":" in inner_id:
        msg = f"Malformed OpenFGA document identifier: {raw_object!r}."
        raise AuthzIdentifierError(msg)
    id_parts = inner_id.split("/")
    if len(id_parts) != 2:
        msg = f"Malformed OpenFGA document identifier: {raw_object!r}."
        raise AuthzIdentifierError(msg)
    try:
        parsed_tid = UUID(id_parts[0])
        parsed_did = UUID(id_parts[1])
    except ValueError as exc:
        msg = f"Invalid UUID segment in OpenFGA document identifier: {raw_object!r}."
        raise AuthzIdentifierError(msg) from exc

    if parsed_tid == NIL_UUID or parsed_did == NIL_UUID:
        raise AuthzIdentifierError("Nil UUID segment in OpenFGA document identifier.")
    if parsed_tid != checked_expected:
        msg = (
            f"Cross-tenant document object mismatch: expected tenant {checked_expected}, "
            f"got {parsed_tid}."
        )
        raise AuthzIdentifierError(msg)
    return parsed_did


def parse_principal_for_tenant(
    raw_principal: str,
    *,
    expected_tenant_id: UUID,
) -> tuple[Literal["user", "group"], str] | None:
    """Parse user:<tid>/<uid> or group:<tid>/<gid>#member strictly within expected_tenant_id.

    Returns None for non-share principals (e.g., tenant: bindings), malformed strings,
    or cross-tenant principals so callers fail closed without leaking foreign identifiers.
    """
    if not isinstance(raw_principal, str):
        return None
    checked_expected = require_non_nil_uuid(expected_tenant_id, field_name="expected_tenant_id")
    type_prefix, sep, rest = raw_principal.partition(":")
    if not sep or ":" in rest:
        return None

    if type_prefix == "user":
        if "#" in rest:
            return None
        tid_str, slash, actor_id = rest.partition("/")
        if not slash or "/" in actor_id:
            return None
        try:
            parsed_tid = UUID(tid_str)
        except ValueError:
            return None
        if parsed_tid == NIL_UUID or parsed_tid != checked_expected:
            return None
        if USER_ID_PATTERN.fullmatch(actor_id) is None:
            return None
        return ("user", actor_id)

    if type_prefix == "group":
        group_part, hash_sep, relation_part = rest.partition("#")
        if not hash_sep or relation_part != "member":
            return None
        tid_str, slash, group_id = group_part.partition("/")
        if not slash or "/" in group_id:
            return None
        try:
            parsed_tid = UUID(tid_str)
        except ValueError:
            return None
        if parsed_tid == NIL_UUID or parsed_tid != checked_expected:
            return None
        if GROUP_ID_PATTERN.fullmatch(group_id) is None:
            return None
        return ("group", group_id)

    return None
