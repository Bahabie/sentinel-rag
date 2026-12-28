"""Hatchet v1 durable 3-step ingestion DAG with per-tenant GROUP_ROUND_ROBIN fair queueing."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import timedelta

from hatchet_sdk import ConcurrencyExpression, ConcurrencyLimitStrategy, Context, Hatchet
from hatchet_sdk.exceptions import NonRetryableException
from hatchet_sdk.runnables.task import Task
from hatchet_sdk.runnables.workflow import Workflow
from hatchet_sdk.workflow_run import WorkflowRunRef
from pydantic import ValidationError

from backend.app.retrieval.embeddings import HybridEmbedder
from backend.app.retrieval.qdrant_store import EphemeralQdrantVectorIndexer, VectorIndexer
from worker.app.config import WorkerSettings, get_worker_settings
from worker.app.ingestion.lifecycle import IngestionRejectedError
from worker.app.ingestion.pipeline import IngestionRequest, TenantIngestionPipeline
from worker.app.parsers.base import DocumentParseError
from worker.app.pii.crypto import PiiCryptoError
from worker.app.pii.scrubber import PiiScrubbingError
from worker.app.workflows.contracts import IngestionWorkflowInput, PublishOutcome, StepOutcome
from worker.app.workflows.staging import EncryptedStagingStore
from worker.app.workflows.steps import (
    StepDependencies,
    classify_failure_code,
    mark_document_failed,
    parse_document_step,
    persist_and_swap_version_step,
    prepare_and_stage_request,
    scrub_pii_and_chunk_step,
)

NON_RETRYABLE_STEP_ERRORS: tuple[type[BaseException], ...] = (
    DocumentParseError,
    IngestionRejectedError,
    PiiCryptoError,
    PiiScrubbingError,
    ValidationError,
    ValueError,
    TypeError,
)


@dataclass(frozen=True, slots=True)
class TaskSpec:
    """Declarative metadata for a single durable step in the ingestion DAG."""

    name: str
    parents: tuple[str, ...]
    execution_timeout_seconds: int
    retries: int
    backoff_factor: float | None = None
    backoff_max_seconds: int | None = None


@dataclass(frozen=True, slots=True)
class IngestionDagSpec:
    """Declarative specification of the 3-step ingestion DAG and tenant fair-queueing policy."""

    workflow_name: str
    concurrency_expression: str
    limit_strategy: ConcurrencyLimitStrategy
    tasks: tuple[TaskSpec, ...]


INGESTION_DAG_SPEC = IngestionDagSpec(
    workflow_name="sentinel-document-ingestion",
    concurrency_expression="input.tenant_id",
    limit_strategy=ConcurrencyLimitStrategy.GROUP_ROUND_ROBIN,
    tasks=(
        TaskSpec(
            name="parse_document",
            parents=(),
            execution_timeout_seconds=180,
            retries=1,
        ),
        TaskSpec(
            name="scrub_pii_and_chunk",
            parents=("parse_document",),
            execution_timeout_seconds=120,
            retries=2,
        ),
        TaskSpec(
            name="persist_and_swap_version",
            parents=("scrub_pii_and_chunk",),
            execution_timeout_seconds=60,
            retries=3,
            backoff_factor=2.0,
            backoff_max_seconds=30,
        ),
    ),
)


@dataclass(frozen=True, slots=True)
class IngestionWorkflowBundle:
    """Bound Hatchet workflow and typed DAG task handles."""

    workflow: Workflow[IngestionWorkflowInput]
    parse_document: Task[IngestionWorkflowInput, StepOutcome]
    scrub_pii_and_chunk: Task[IngestionWorkflowInput, StepOutcome]
    persist_and_swap_version: Task[IngestionWorkflowInput, PublishOutcome]
    deps: StepDependencies
    max_runs_per_tenant: int


async def _guard_non_retryable[T](
    call: Callable[[], Awaitable[T]],
    *,
    on_permanent_error: Callable[[], None] | None = None,
    on_permanent_exception: Callable[[BaseException], Awaitable[None]] | None = None,
) -> T:
    """Convert permanent errors to sanitized NonRetryableException without leaking raw PII."""
    try:
        return await call()
    except NON_RETRYABLE_STEP_ERRORS as exc:
        if on_permanent_error is not None:
            on_permanent_error()
        if on_permanent_exception is not None:
            await on_permanent_exception(exc)
        raise NonRetryableException(
            f"Permanent ingestion failure ({type(exc).__name__})."
        ) from None


def build_default_step_dependencies(
    settings: WorkerSettings | None = None,
    *,
    embedder: HybridEmbedder | None = None,
) -> StepDependencies:
    """Construct default TenantIngestionPipeline (with Qdrant indexer) and EncryptedStagingStore."""
    active_settings = settings or get_worker_settings()
    indexer: VectorIndexer | None = (
        EphemeralQdrantVectorIndexer(embedder=embedder)
        if active_settings.enable_vector_indexing
        else None
    )
    return StepDependencies(
        pipeline=TenantIngestionPipeline(
            vector_indexer=indexer,
            qdrant_cutover_timeout_seconds=active_settings.qdrant_cutover_timeout_seconds,
            qdrant_upsert_batch_size=active_settings.qdrant_upsert_batch_size,
        ),
        staging=EncryptedStagingStore(root_dir=active_settings.staging_dir),
    )


def build_ingestion_workflow(
    hatchet: Hatchet,
    *,
    settings: WorkerSettings | None = None,
    deps: StepDependencies | None = None,
    workflow_name: str | None = None,
) -> IngestionWorkflowBundle:
    """Register the 3-step durable ingestion DAG with GROUP_ROUND_ROBIN tenant fairness."""
    active_settings = settings or get_worker_settings()
    active_deps = deps or build_default_step_dependencies(active_settings)
    wf_name = workflow_name or INGESTION_DAG_SPEC.workflow_name

    wf = hatchet.workflow(
        name=wf_name,
        description=(
            "Zero-trust tenant-isolated ingestion DAG: Docling parse -> local Presidio PII "
            "scrub & chunk -> atomic FORCE RLS version publish."
        ),
        input_validator=IngestionWorkflowInput,
        concurrency=ConcurrencyExpression(
            expression=INGESTION_DAG_SPEC.concurrency_expression,
            max_runs=active_settings.hatchet_max_runs_per_tenant,
            limit_strategy=INGESTION_DAG_SPEC.limit_strategy,
        ),
    )

    parse_spec, scrub_spec, persist_spec = INGESTION_DAG_SPEC.tasks

    async def _cleanup_failed_run(wf_input: IngestionWorkflowInput, exc: BaseException) -> None:
        active_deps.staging.delete_run_artifacts(
            tenant_id=wf_input.tenant_id,
            document_id=wf_input.document_id,
            run_id=wf_input.run_id,
        )
        active_deps.pipeline.artifact_store.delete_pending_run_pdf(
            tenant_id=wf_input.tenant_id,
            document_id=wf_input.document_id,
            run_id=wf_input.run_id,
        )
        await mark_document_failed(
            tenant_id=wf_input.tenant_id,
            document_id=wf_input.document_id,
            failure_code=classify_failure_code(exc),
            session_factory=active_deps.pipeline.session_factory,
        )

    @wf.task(
        name=parse_spec.name,
        execution_timeout=timedelta(seconds=parse_spec.execution_timeout_seconds),
        retries=parse_spec.retries,
    )
    async def parse_document(
        wf_input: IngestionWorkflowInput,
        _ctx: Context,
    ) -> StepOutcome:
        return await _guard_non_retryable(
            lambda: parse_document_step(wf_input, deps=active_deps),
            on_permanent_exception=lambda exc: _cleanup_failed_run(wf_input, exc),
        )

    @wf.task(
        name=scrub_spec.name,
        parents=[parse_document],
        execution_timeout=timedelta(seconds=scrub_spec.execution_timeout_seconds),
        retries=scrub_spec.retries,
    )
    async def scrub_pii_and_chunk(
        wf_input: IngestionWorkflowInput,
        ctx: Context,
    ) -> StepOutcome:
        parent_out = ctx.task_output(parse_document)
        return await _guard_non_retryable(
            lambda: scrub_pii_and_chunk_step(wf_input, parent_out, deps=active_deps),
            on_permanent_exception=lambda exc: _cleanup_failed_run(wf_input, exc),
        )

    @wf.task(
        name=persist_spec.name,
        parents=[scrub_pii_and_chunk],
        execution_timeout=timedelta(seconds=persist_spec.execution_timeout_seconds),
        retries=persist_spec.retries,
        backoff_factor=persist_spec.backoff_factor,
        backoff_max_seconds=persist_spec.backoff_max_seconds,
    )
    async def persist_and_swap_version(
        wf_input: IngestionWorkflowInput,
        ctx: Context,
    ) -> PublishOutcome:
        parent_out = ctx.task_output(scrub_pii_and_chunk)
        return await _guard_non_retryable(
            lambda: persist_and_swap_version_step(wf_input, parent_out, deps=active_deps),
            on_permanent_exception=lambda exc: _cleanup_failed_run(wf_input, exc),
        )

    return IngestionWorkflowBundle(
        workflow=wf,
        parse_document=parse_document,
        scrub_pii_and_chunk=scrub_pii_and_chunk,
        persist_and_swap_version=persist_and_swap_version,
        deps=active_deps,
        max_runs_per_tenant=active_settings.hatchet_max_runs_per_tenant,
    )


async def enqueue_ingestion(
    request: IngestionRequest,
    *,
    bundle: IngestionWorkflowBundle,
) -> WorkflowRunRef:
    """Encrypt request into staging and trigger asynchronous Hatchet workflow execution."""
    wf_input = prepare_and_stage_request(request, deps=bundle.deps)
    try:
        return await bundle.workflow.aio_run(
            wf_input,
            additional_metadata={"tenant_id": str(request.tenant_id)},
            wait_for_result=False,
        )
    except BaseException:
        bundle.deps.staging.delete_run_artifacts(
            tenant_id=wf_input.tenant_id,
            document_id=wf_input.document_id,
            run_id=wf_input.run_id,
        )
        raise


async def run_ingestion_and_wait(
    request: IngestionRequest,
    *,
    bundle: IngestionWorkflowBundle,
) -> PublishOutcome:
    """Encrypt request into staging, run the Hatchet DAG, and return PublishOutcome."""
    wf_input = prepare_and_stage_request(request, deps=bundle.deps)
    try:
        raw_result = await bundle.workflow.aio_run(
            wf_input,
            additional_metadata={"tenant_id": str(request.tenant_id)},
        )
    except BaseException:
        bundle.deps.staging.delete_run_artifacts(
            tenant_id=wf_input.tenant_id,
            document_id=wf_input.document_id,
            run_id=wf_input.run_id,
        )
        raise
    if not isinstance(raw_result, dict):
        raise TypeError("Expected terminal dictionary output from Hatchet workflow aio_run.")
    step_payload = raw_result.get("persist_and_swap_version", raw_result)
    return PublishOutcome.model_validate(step_payload)
