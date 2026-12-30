"""Lightweight pure-Python PII scrubbing contracts and error types (zero ML imports)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable
from uuid import UUID

from worker.app.parsers.types import NormalizedBBox, ParsedDocument

__all__ = [
    "PendingVaultEntry",
    "PiiScrubber",
    "PiiScrubbingError",
    "PlaceholderCollisionError",
    "ScrubOutcome",
]


class PiiScrubbingError(RuntimeError):
    """Raised when offline PII analysis fails without leaking raw document text."""


class PlaceholderCollisionError(PiiScrubbingError):
    """Raised if two distinct HMAC digests collide on the 64-bit placeholder prefix."""


@dataclass(frozen=True, slots=True)
class PendingVaultEntry:
    """Pre-encrypted PII vault entry safe for cross-step staging (contains zero plaintext)."""

    entity_type: str
    placeholder_token: str
    value_hmac_sha256: str
    nonce: bytes
    ciphertext: bytes
    key_version: int


@dataclass(frozen=True, slots=True)
class ScrubOutcome:
    """Scrubbed ParsedDocument + title paired with encrypted vault mappings and PII BBoxes."""

    title: str
    document: ParsedDocument
    vault_entries: tuple[PendingVaultEntry, ...]
    redaction_counts: dict[str, int]
    policy_version: str
    redaction_bboxes: tuple[NormalizedBBox, ...] = ()
    # Ephemeral raw matched spans per redacted element for PDFium sub-span tightening.
    # NEVER serialize this field into staging, Hatchet, Postgres, or Qdrant.
    element_redacted_spans: tuple[tuple[int, tuple[str, ...]], ...] = ()

    @property
    def total_redactions(self) -> int:
        """Total number of PII entity occurrences replaced across title, headings, and body."""
        return sum(self.redaction_counts.values())


@runtime_checkable
class PiiScrubber(Protocol):
    """Protocol for tenant-scoped pre-chunking PII pseudonymization."""

    @property
    def policy_version(self) -> str:
        """Active PII scrubbing policy identifier persisted in version metadata."""
        ...

    def scrub_document(
        self,
        *,
        tenant_id: UUID,
        document_id: UUID,
        title: str,
        parsed: ParsedDocument,
    ) -> ScrubOutcome:
        """Replace PII across title, section headings, and elements with tenant placeholders."""
        ...
