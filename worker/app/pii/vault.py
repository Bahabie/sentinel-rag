"""RLS-enforced PII vault persistence, audited detokenization, and GDPR/KVKK erasure."""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID, uuid4, uuid5

from sqlalchemy import exists, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.authz.service import build_ephemeral_openfga_document_authorizer
from backend.app.crypto.hkdf_aead import (
    PII_DETOKENIZE_ROLES as PII_DETOKENIZE_ROLES,
)
from backend.app.crypto.hkdf_aead import (
    PII_ERASURE_ROLES as PII_ERASURE_ROLES,
)
from backend.app.db.models import AuditLog, Document, DocumentTombstone, PiiVaultEntry
from backend.app.db.session import tenant_scoped_session
from backend.app.security.context import NIL_UUID, TenantContext
from worker.app.config import purge_document_artifact_dir, purge_staging_document_dir
from worker.app.pii.config import PiiVaultSettings, get_pii_vault_settings
from worker.app.pii.crypto import (
    PLACEHOLDER_TOKEN_RE,
    VaultIntegrityError,
    build_vault_aad,
    compute_value_hmac,
    decrypt_pii_value,
    derive_tenant_key,
)
from worker.app.pii.scrubber import PendingVaultEntry

SENTINEL_VAULT_NAMESPACE = UUID("3e91a5d2-74c0-4a1e-8c53-91b0f47e6218")

MAX_DETOKENIZE_TOKENS = 256
_PURPOSE_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{2,63}$")

# Async document-level authorization hook: (tenant_id, document_id, user_id) -> bool
DocumentAuthorizer = Callable[[UUID, UUID, str], Awaitable[bool]]


def get_default_document_authorizer() -> DocumentAuthorizer:
    """Return event-loop-safe fail-closed OpenFGA DocumentAuthorizer (opens/closes client)."""
    return build_ephemeral_openfga_document_authorizer(relation="viewer")


class PiiAccessDeniedError(PermissionError):
    """Raised when an actor lacks required RBAC roles for vault detokenization or erasure."""


@dataclass(frozen=True, slots=True)
class DetokenizationResult:
    """Outcome of an audited tenant-scoped placeholder detokenization call."""

    tenant_id: UUID
    text: str
    resolved_tokens: tuple[str, ...]
    unresolved_tokens: tuple[str, ...]
    audit_log_id: UUID


def compute_deterministic_vault_entry_id(
    *,
    tenant_id: UUID,
    document_id: UUID,
    value_hmac_sha256: str,
) -> UUID:
    """Derive deterministic intra-tenant vault row UUIDv5 for retry-safe inserts."""
    if tenant_id == NIL_UUID or document_id == NIL_UUID:
        raise ValueError("Nil UUIDs are forbidden for vault entry IDs.")
    payload = json.dumps(
        {
            "document_id": str(document_id),
            "tenant_id": str(tenant_id),
            "value_hmac_sha256": value_hmac_sha256,
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    return uuid5(SENTINEL_VAULT_NAMESPACE, payload)


async def persist_vault_entries(
    session: AsyncSession,
    *,
    tenant_id: UUID,
    document_id: UUID,
    version_num: int,
    entries: Sequence[PendingVaultEntry],
) -> int:
    """Append encrypted PII mappings idempotently inside an active FORCE RLS transaction."""
    if not entries:
        return 0

    rows = [
        {
            "tenant_id": tenant_id,
            "id": compute_deterministic_vault_entry_id(
                tenant_id=tenant_id,
                document_id=document_id,
                value_hmac_sha256=entry.value_hmac_sha256,
            ),
            "document_id": document_id,
            "first_seen_version_num": version_num,
            "entity_type": entry.entity_type,
            "placeholder_token": entry.placeholder_token,
            "ciphertext": entry.ciphertext,
            "nonce": entry.nonce,
            "key_version": entry.key_version,
            "value_hmac_sha256": entry.value_hmac_sha256,
        }
        for entry in entries
    ]
    stmt = (
        pg_insert(PiiVaultEntry)
        .values(rows)
        .on_conflict_do_nothing(index_elements=["tenant_id", "document_id", "value_hmac_sha256"])
    )
    await session.execute(stmt)
    return len(rows)


def _validate_purpose_code(purpose: str, *, field_name: str = "purpose") -> str:
    if not isinstance(purpose, str) or _PURPOSE_CODE_RE.fullmatch(purpose) is None:
        msg = f"{field_name} must match ^[a-z][a-z0-9_]{{2,63}}$, got {purpose!r}."
        raise ValueError(msg)
    return purpose


async def _resolve_audit_document_id(
    session: AsyncSession,
    *,
    tenant_id: UUID,
    document_id: UUID | None,
) -> UUID | None:
    if document_id is None:
        return None
    exists_row = await session.scalar(
        select(Document.id).where(
            Document.tenant_id == tenant_id,
            Document.id == document_id,
        )
    )
    return exists_row


async def detokenize_for_authorized_actor(
    *,
    actor: TenantContext,
    text_with_placeholders: str,
    purpose: str,
    document_id: UUID,
    document_authorizer: DocumentAuthorizer | None = None,
    ip_address: str | None = None,
    settings: PiiVaultSettings | None = None,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> DetokenizationResult:
    """Decrypt placeholders strictly within an authorized live document after auditing."""
    if not isinstance(actor, TenantContext):
        raise TypeError("actor must be a verified TenantContext instance.")
    if not isinstance(text_with_placeholders, str):
        raise TypeError("text_with_placeholders must be a str.")
    if not isinstance(document_id, UUID) or document_id == NIL_UUID:
        raise ValueError("document_id is mandatory and must be a non-nil UUID.")
    checked_purpose = _validate_purpose_code(purpose)

    active_settings = settings or get_pii_vault_settings()
    master_key = active_settings.master_key_bytes()

    if not PII_DETOKENIZE_ROLES.intersection(actor.roles):
        async with tenant_scoped_session(
            tenant_id=actor.tenant_id,
            session_factory=session_factory,
        ) as deny_session:
            audit_doc = await _resolve_audit_document_id(
                deny_session,
                tenant_id=actor.tenant_id,
                document_id=document_id,
            )
            deny_session.add(
                AuditLog(
                    tenant_id=actor.tenant_id,
                    id=uuid4(),
                    actor_id=actor.user_id,
                    action="pii.vault.detokenize",
                    document_id=audit_doc,
                    ip_address=ip_address,
                    details_json={
                        "decision": "deny",
                        "purpose": checked_purpose,
                        "reason": "insufficient_role",
                        "requested_document_id": str(document_id),
                    },
                )
            )
        raise PiiAccessDeniedError(
            f"Actor {actor.user_id!r} lacks required PII detokenization role."
        )

    active_authorizer = (
        document_authorizer
        if document_authorizer is not None
        else get_default_document_authorizer()
    )
    try:
        is_authorized = bool(await active_authorizer(actor.tenant_id, document_id, actor.user_id))
    except Exception:
        is_authorized = False

    if not is_authorized:
        async with tenant_scoped_session(
            tenant_id=actor.tenant_id,
            session_factory=session_factory,
        ) as deny_doc_session:
            audit_doc = await _resolve_audit_document_id(
                deny_doc_session,
                tenant_id=actor.tenant_id,
                document_id=document_id,
            )
            deny_doc_session.add(
                AuditLog(
                    tenant_id=actor.tenant_id,
                    id=uuid4(),
                    actor_id=actor.user_id,
                    action="pii.vault.detokenize",
                    document_id=audit_doc,
                    ip_address=ip_address,
                    details_json={
                        "decision": "deny",
                        "purpose": checked_purpose,
                        "reason": "document_unauthorized",
                        "requested_document_id": str(document_id),
                    },
                )
            )
        raise PiiAccessDeniedError(
            f"Actor {actor.user_id!r} is not authorized to detokenize document {document_id}."
        )

    ordered_tokens = list(
        dict.fromkeys(m.group(0) for m in PLACEHOLDER_TOKEN_RE.finditer(text_with_placeholders))
    )
    if len(ordered_tokens) > MAX_DETOKENIZE_TOKENS:
        msg = (
            f"Detokenization request contains {len(ordered_tokens)} unique placeholders, "
            f"exceeding maximum ({MAX_DETOKENIZE_TOKENS})."
        )
        raise ValueError(msg)

    resolved_map: dict[str, str] = {}
    resolved_entity_types: set[str] = set()
    resolved_document_ids: set[str] = set()
    audit_id = uuid4()

    async with tenant_scoped_session(
        tenant_id=actor.tenant_id,
        session_factory=session_factory,
    ) as session:
        if ordered_tokens:
            tombstone_exists = exists(
                select(1).where(
                    DocumentTombstone.tenant_id == PiiVaultEntry.tenant_id,
                    DocumentTombstone.document_id == PiiVaultEntry.document_id,
                )
            )
            stmt = (
                select(PiiVaultEntry)
                .join(
                    Document,
                    (Document.tenant_id == PiiVaultEntry.tenant_id)
                    & (Document.id == PiiVaultEntry.document_id),
                )
                .where(
                    PiiVaultEntry.tenant_id == actor.tenant_id,
                    PiiVaultEntry.document_id == document_id,
                    Document.status == "ready",
                    ~tombstone_exists,
                    PiiVaultEntry.placeholder_token.in_(ordered_tokens),
                )
                .order_by(PiiVaultEntry.created_at.asc(), PiiVaultEntry.id.asc())
            )

            vault_rows = list((await session.scalars(stmt)).all())
            enc_key_cache: dict[int, bytes] = {}

            for row in vault_rows:
                if row.placeholder_token in resolved_map:
                    continue
                if row.key_version != active_settings.pii_vault_key_version:
                    raise VaultIntegrityError(
                        f"Vault entry key_version ({row.key_version}) does not match active "
                        f"key_version ({active_settings.pii_vault_key_version})."
                    )
                enc_key = enc_key_cache.get(row.key_version)
                if enc_key is None:
                    enc_key = derive_tenant_key(
                        master_key,
                        tenant_id=actor.tenant_id,
                        purpose="enc",
                        key_version=row.key_version,
                    )
                    enc_key_cache[row.key_version] = enc_key

                aad = build_vault_aad(
                    tenant_id=row.tenant_id,
                    document_id=row.document_id,
                    entity_type=row.entity_type,
                    placeholder_token=row.placeholder_token,
                    key_version=row.key_version,
                )
                plaintext = decrypt_pii_value(
                    enc_key,
                    nonce=row.nonce,
                    ciphertext=row.ciphertext,
                    aad=aad,
                )
                resolved_map[row.placeholder_token] = plaintext
                resolved_entity_types.add(row.entity_type)
                resolved_document_ids.add(str(row.document_id))

        unresolved_tokens = tuple(tok for tok in ordered_tokens if tok not in resolved_map)
        resolved_tokens = tuple(tok for tok in ordered_tokens if tok in resolved_map)

        audit_doc = await _resolve_audit_document_id(
            session,
            tenant_id=actor.tenant_id,
            document_id=document_id,
        )
        session.add(
            AuditLog(
                tenant_id=actor.tenant_id,
                id=audit_id,
                actor_id=actor.user_id,
                action="pii.vault.detokenize",
                document_id=audit_doc,
                ip_address=ip_address,
                details_json={
                    "decision": "allow",
                    "entity_types": sorted(resolved_entity_types),
                    "purpose": checked_purpose,
                    "requested_document_id": str(document_id),
                    "requested_token_count": len(ordered_tokens),
                    "resolved_document_ids": sorted(resolved_document_ids),
                    "resolved_token_count": len(resolved_tokens),
                    "unresolved_token_count": len(unresolved_tokens),
                },
            )
        )
        await session.flush()

    # Plaintext substitution happens strictly AFTER tenant_scoped_session commits audit_logs
    def _replace_match(match: re.Match[str]) -> str:
        tok = match.group(0)
        return resolved_map.get(tok, tok)

    restored_text = (
        PLACEHOLDER_TOKEN_RE.sub(_replace_match, text_with_placeholders)
        if resolved_map
        else text_with_placeholders
    )
    return DetokenizationResult(
        tenant_id=actor.tenant_id,
        text=restored_text,
        resolved_tokens=resolved_tokens,
        unresolved_tokens=unresolved_tokens,
        audit_log_id=audit_id,
    )


async def erase_pii_for_document(
    *,
    actor: TenantContext,
    document_id: UUID,
    reason: str = "gdpr_erasure",
    staging_dir: Path | None = None,
    document_artifact_dir: Path | None = None,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> int:
    """Purge all PII vault entries and staged/PDF artifacts for a document via audited erasure."""
    if not isinstance(actor, TenantContext):
        raise TypeError("actor must be a verified TenantContext instance.")
    if not isinstance(document_id, UUID) or document_id == NIL_UUID:
        raise ValueError("document_id must be a non-nil UUID.")
    checked_reason = _validate_purpose_code(reason, field_name="reason")

    if not PII_ERASURE_ROLES.intersection(actor.roles):
        async with tenant_scoped_session(
            tenant_id=actor.tenant_id,
            session_factory=session_factory,
        ) as deny_session:
            audit_doc = await _resolve_audit_document_id(
                deny_session,
                tenant_id=actor.tenant_id,
                document_id=document_id,
            )
            deny_session.add(
                AuditLog(
                    tenant_id=actor.tenant_id,
                    id=uuid4(),
                    actor_id=actor.user_id,
                    action="pii.vault.erase",
                    document_id=audit_doc,
                    details_json={
                        "decision": "deny",
                        "reason": "insufficient_role",
                        "requested_document_id": str(document_id),
                    },
                )
            )
        raise PiiAccessDeniedError(f"Actor {actor.user_id!r} lacks required PII erasure role.")

    async with tenant_scoped_session(
        tenant_id=actor.tenant_id,
        session_factory=session_factory,
    ) as session:
        deleted_count = int(
            (
                await session.execute(
                    text(
                        "SELECT public.erase_pii_vault_entries(:doc_id, NULL, :actor_id, :reason)"
                    ),
                    {
                        "doc_id": document_id,
                        "actor_id": actor.user_id,
                        "reason": checked_reason,
                    },
                )
            ).scalar_one()
        )
    purge_staging_document_dir(
        tenant_id=actor.tenant_id,
        document_id=document_id,
        root_dir=staging_dir,
    )
    purge_document_artifact_dir(
        tenant_id=actor.tenant_id,
        document_id=document_id,
        root_dir=document_artifact_dir,
    )
    return deleted_count


async def erase_pii_for_subject(
    *,
    actor: TenantContext,
    entity_type: str,
    raw_value: str,
    reason: str = "gdpr_subject_erasure",
    document_id: UUID | None = None,
    settings: PiiVaultSettings | None = None,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> int:
    """Compute subject HMAC locally (zero raw PII sent to DB) and purge matching vault entries."""
    if not isinstance(actor, TenantContext):
        raise TypeError("actor must be a verified TenantContext instance.")
    if document_id is not None and (not isinstance(document_id, UUID) or document_id == NIL_UUID):
        raise ValueError("document_id must be a non-nil UUID when provided.")
    checked_reason = _validate_purpose_code(reason, field_name="reason")

    if not PII_ERASURE_ROLES.intersection(actor.roles):
        async with tenant_scoped_session(
            tenant_id=actor.tenant_id,
            session_factory=session_factory,
        ) as deny_session:
            audit_doc = await _resolve_audit_document_id(
                deny_session,
                tenant_id=actor.tenant_id,
                document_id=document_id,
            )
            deny_session.add(
                AuditLog(
                    tenant_id=actor.tenant_id,
                    id=uuid4(),
                    actor_id=actor.user_id,
                    action="pii.vault.erase",
                    document_id=audit_doc,
                    details_json={
                        "decision": "deny",
                        "reason": "insufficient_role",
                        "scope": "subject",
                    },
                )
            )
        raise PiiAccessDeniedError(f"Actor {actor.user_id!r} lacks required PII erasure role.")

    active_settings = settings or get_pii_vault_settings()
    master_key = active_settings.master_key_bytes()
    # Validate entity_type and raw_value before opening DB transaction
    default_hmac_key = derive_tenant_key(
        master_key,
        tenant_id=actor.tenant_id,
        purpose="hmac",
        key_version=active_settings.pii_vault_key_version,
    )
    default_hmac = compute_value_hmac(
        default_hmac_key,
        entity_type=entity_type,
        raw_value=raw_value,
    )

    async with tenant_scoped_session(
        tenant_id=actor.tenant_id,
        session_factory=session_factory,
    ) as session:
        versions_stmt = (
            select(PiiVaultEntry.key_version)
            .where(PiiVaultEntry.tenant_id == actor.tenant_id)
            .distinct()
        )
        if document_id is not None:
            versions_stmt = versions_stmt.where(PiiVaultEntry.document_id == document_id)
        present_versions = sorted(
            {int(ver) for ver in (await session.scalars(versions_stmt)).all()}
        )

        if not present_versions:
            target_hmacs = [default_hmac]
        else:
            target_hmacs = []
            for ver in present_versions:
                if ver == active_settings.pii_vault_key_version:
                    target_hmacs.append(default_hmac)
                else:
                    ver_hmac_key = derive_tenant_key(
                        master_key,
                        tenant_id=actor.tenant_id,
                        purpose="hmac",
                        key_version=ver,
                    )
                    target_hmacs.append(
                        compute_value_hmac(
                            ver_hmac_key,
                            entity_type=entity_type,
                            raw_value=raw_value,
                        )
                    )

        total_deleted = 0
        for subject_hmac in dict.fromkeys(target_hmacs):
            total_deleted += int(
                (
                    await session.execute(
                        text(
                            "SELECT public.erase_pii_vault_entries("
                            ":doc_id, :value_hmac, :actor_id, :reason"
                            ")"
                        ),
                        {
                            "doc_id": document_id,
                            "value_hmac": subject_hmac,
                            "actor_id": actor.user_id,
                            "reason": checked_reason,
                        },
                    )
                ).scalar_one()
            )
        return total_deleted
