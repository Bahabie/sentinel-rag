"""Local Microsoft Presidio PII scrubbing and AES-256-GCM pseudonymization vault."""

from __future__ import annotations

from typing import TYPE_CHECKING, cast

from worker.app.pii.config import PiiVaultSettings, get_pii_vault_settings
from worker.app.pii.crypto import (
    PLACEHOLDER_TOKEN_RE,
    PiiCryptoError,
    VaultIntegrityError,
    build_placeholder_token,
    build_vault_aad,
    compute_value_hmac,
    decrypt_pii_value,
    derive_tenant_key,
    encrypt_pii_value,
)

if TYPE_CHECKING:
    from worker.app.pii.policy import (
        DEFAULT_ENTITY_THRESHOLDS,
        DEFAULT_PERSON_ALLOW_LIST,
        PiiPolicy,
        build_default_pii_policy,
    )
    from worker.app.pii.scrubber import (
        SUPPORTED_PII_ENTITIES,
        PendingVaultEntry,
        PiiScrubber,
        PiiScrubbingError,
        PlaceholderCollisionError,
        PresidioPiiScrubber,
        ScrubOutcome,
        build_offline_analyzer,
    )
    from worker.app.pii.vault import (
        PII_DETOKENIZE_ROLES,
        PII_ERASURE_ROLES,
        DetokenizationResult,
        DocumentAuthorizer,
        PiiAccessDeniedError,
        compute_deterministic_vault_entry_id,
        detokenize_for_authorized_actor,
        erase_pii_for_document,
        erase_pii_for_subject,
        get_default_document_authorizer,
        persist_vault_entries,
    )

_POLICY_EXPORTS: frozenset[str] = frozenset(
    {
        "DEFAULT_ENTITY_THRESHOLDS",
        "DEFAULT_PERSON_ALLOW_LIST",
        "PiiPolicy",
        "build_default_pii_policy",
    }
)

_SCRUBBER_EXPORTS: frozenset[str] = frozenset(
    {
        "SUPPORTED_PII_ENTITIES",
        "PendingVaultEntry",
        "PiiScrubber",
        "PiiScrubbingError",
        "PlaceholderCollisionError",
        "PresidioPiiScrubber",
        "ScrubOutcome",
        "build_offline_analyzer",
    }
)

_VAULT_EXPORTS: frozenset[str] = frozenset(
    {
        "PII_DETOKENIZE_ROLES",
        "PII_ERASURE_ROLES",
        "DetokenizationResult",
        "DocumentAuthorizer",
        "PiiAccessDeniedError",
        "compute_deterministic_vault_entry_id",
        "detokenize_for_authorized_actor",
        "erase_pii_for_document",
        "erase_pii_for_subject",
        "get_default_document_authorizer",
        "persist_vault_entries",
    }
)

__all__ = [
    "DEFAULT_ENTITY_THRESHOLDS",
    "DEFAULT_PERSON_ALLOW_LIST",
    "PII_DETOKENIZE_ROLES",
    "PII_ERASURE_ROLES",
    "PLACEHOLDER_TOKEN_RE",
    "SUPPORTED_PII_ENTITIES",
    "DetokenizationResult",
    "DocumentAuthorizer",
    "PendingVaultEntry",
    "PiiAccessDeniedError",
    "PiiCryptoError",
    "PiiPolicy",
    "PiiScrubber",
    "PiiScrubbingError",
    "PiiVaultSettings",
    "PlaceholderCollisionError",
    "PresidioPiiScrubber",
    "ScrubOutcome",
    "VaultIntegrityError",
    "build_default_pii_policy",
    "build_offline_analyzer",
    "build_placeholder_token",
    "build_vault_aad",
    "compute_deterministic_vault_entry_id",
    "compute_value_hmac",
    "decrypt_pii_value",
    "derive_tenant_key",
    "detokenize_for_authorized_actor",
    "encrypt_pii_value",
    "erase_pii_for_document",
    "erase_pii_for_subject",
    "get_default_document_authorizer",
    "get_pii_vault_settings",
    "persist_vault_entries",
]


def __getattr__(name: str) -> object:
    if name in _POLICY_EXPORTS:
        from worker.app.pii import policy

        return cast(object, getattr(policy, name))
    if name in _SCRUBBER_EXPORTS:
        from worker.app.pii import scrubber

        return cast(object, getattr(scrubber, name))
    if name in _VAULT_EXPORTS:
        from worker.app.pii import vault

        return cast(object, getattr(vault, name))
    msg = f"module {__name__!r} has no attribute {name!r}"
    raise AttributeError(msg)
