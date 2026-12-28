"""Lightweight non-blocking Hatchet v1 workflow trigger without importing worker dependencies."""

from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Protocol, runtime_checkable

from hatchet_sdk import Hatchet
from hatchet_sdk.config import ClientConfig, ClientTLSConfig

from backend.app.core.config import Settings
from backend.app.documents.contracts import INGESTION_WORKFLOW_NAME, IngestionWorkflowInput

logger = logging.getLogger(__name__)


class IngestionTriggerError(RuntimeError):
    """Base error raised when enqueueing an ingestion workflow fails."""


class IngestionTriggerUnavailableError(IngestionTriggerError):
    """Raised when Hatchet client token, TLS config, or transport is unavailable."""


@runtime_checkable
class IngestionTrigger(Protocol):
    """Protocol for triggering durable asynchronous document ingestion runs."""

    async def trigger_ingestion(self, wf_input: IngestionWorkflowInput) -> str:
        """Enqueue wf_input and return the workflow run identifier."""
        ...


def _resolve_hatchet_token(
    *,
    inline_token: str | None,
    token_file: Path | None,
) -> str:
    if inline_token is not None:
        cleaned = inline_token.strip()
        if cleaned:
            return cleaned
    if token_file is not None:
        try:
            content = token_file.expanduser().read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise IngestionTriggerUnavailableError(
                f"Unable to read Hatchet token file ({type(exc).__name__})."
            ) from None
        if content:
            return content
    raise IngestionTriggerUnavailableError(
        "Hatchet client token is not configured (set HATCHET_CLIENT_TOKEN or HATCHET_TOKEN_FILE)."
    )


class HatchetIngestionTrigger:
    """Zero-bloat Hatchet v1 trigger invoking workflow stubs via aio_run_no_wait."""

    def __init__(
        self,
        *,
        environment: str,
        host_port: str,
        server_url: str,
        tls_strategy: str,
        inline_token: str | None = None,
        token_file: Path | None = None,
        workflow_name: str = INGESTION_WORKFLOW_NAME,
    ) -> None:
        normalized_env = environment.strip().lower()
        normalized_tls = tls_strategy.strip().lower()
        if normalized_env in {"staging", "production"} and normalized_tls == "none":
            msg = (
                f"HATCHET_CLIENT_TLS_STRATEGY='none' is forbidden when ENVIRONMENT={environment!r}."
            )
            raise IngestionTriggerUnavailableError(msg)
        if normalized_tls not in {"none", "tls", "mtls"}:
            raise IngestionTriggerUnavailableError(
                f"Unsupported Hatchet TLS strategy: {tls_strategy!r}."
            )

        self._host_port = host_port.strip()
        self._server_url = server_url.strip().rstrip("/")
        self._tls_strategy = normalized_tls
        self._inline_token = inline_token
        self._token_file = token_file
        self._workflow_name = workflow_name
        self._init_lock = threading.Lock()
        self._hatchet: Hatchet | None = None

    @classmethod
    def from_settings(cls, settings: Settings) -> HatchetIngestionTrigger:
        """Construct HatchetIngestionTrigger from explicit validated backend Settings."""
        return cls(
            environment=settings.environment,
            host_port=settings.hatchet_client_host_port,
            server_url=settings.hatchet_client_server_url,
            tls_strategy=settings.hatchet_client_tls_strategy,
            inline_token=(
                settings.hatchet_client_token.get_secret_value()
                if settings.hatchet_client_token is not None
                else None
            ),
            token_file=settings.hatchet_token_file,
        )

    def _get_or_init_client(self) -> Hatchet:
        if self._hatchet is not None:
            return self._hatchet
        with self._init_lock:
            if self._hatchet is not None:
                return self._hatchet
            token = _resolve_hatchet_token(
                inline_token=self._inline_token,
                token_file=self._token_file,
            )
            try:
                config = ClientConfig(
                    token=token,
                    host_port=self._host_port,
                    server_url=self._server_url,
                    tls_config=ClientTLSConfig(strategy=self._tls_strategy),
                )
                client = Hatchet(config=config)
            except Exception as exc:
                logger.error("Hatchet client initialization failed (%s).", type(exc).__name__)
                raise IngestionTriggerUnavailableError(
                    f"Hatchet client initialization failed ({type(exc).__name__})."
                ) from None
            self._hatchet = client
            return client

    async def trigger_ingestion(self, wf_input: IngestionWorkflowInput) -> str:
        """Enqueue a zero-PII IngestionWorkflowInput run without blocking for completion."""
        client = self._get_or_init_client()
        try:
            stub = client.stubs.workflow(
                name=self._workflow_name,
                input_validator=IngestionWorkflowInput,
            )
            ref = await stub.aio_run_no_wait(
                wf_input,
                additional_metadata={"tenant_id": str(wf_input.tenant_id)},
            )
        except Exception as exc:
            logger.error("Hatchet ingestion enqueue failed (%s).", type(exc).__name__)
            raise IngestionTriggerUnavailableError(
                f"Failed to enqueue ingestion workflow ({type(exc).__name__})."
            ) from None
        return str(ref.workflow_run_id)
