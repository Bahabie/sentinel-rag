"""Framework-neutral durable DAG step executors shared by Hatchet tasks and pytest suites."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import uuid4

from worker.app.dedup.hashing import compute_bytes_sha256
from worker.app.ingestion.lifecycle import IngestionRejectedError
from worker.app.ingestion.pipeline import (
    IngestionRequest,
    TenantIngestionPipeline,
    validate_ingestion_request,
)
from worker.app.parsers.base import DocumentParseError
from worker.app.pii.crypto import PiiCryptoError
from worker.app.pii.scrubber import PiiScrubbingError
from worker.app.workflows.contracts import (
    ArtifactKind,
    IngestionWorkflowInput,
    PublishOutcome,
    ShortCircuitPayload,
    StagedArtifactRef,
    StepOutcome,
)
from worker.app.workflows.serialization import (
    decode_parsed_envelope,
    decode_request_envelope,
    decode_scrubbed_envelope,
    encode_parsed_envelope,
    encode_request_envelope,
    encode_scrubbed_envelope,
)
from worker.app.workflows.staging import EncryptedStagingStore, StagingIntegrityError


@dataclass(frozen=True, slots=True)
class StepDependencies:
    """Injected ingestion pipeline and encrypted staging store for DAG step execution."""

    pipeline: TenantIngestionPipeline
    staging: EncryptedStagingStore


_PERMANENT_STEP_CLEANUP_ERRORS: tuple[type[BaseException], ...] = (
    DocumentParseError,
    IngestionRejectedError,
    PiiCryptoError,
    PiiScrubbingError,
    ValueError,
    TypeError,
)


def _verify_ref_matches_input(
    wf_input: IngestionWorkflowInput,
    ref: StagedArtifactRef | None,
    *,
    expected_kind: ArtifactKind,
) -> StagedArtifactRef:
    if ref is None:
        msg = f"Expected staged {expected_kind!r} artifact reference, got None."
        raise StagingIntegrityError(msg)
    if (
        ref.tenant_id != wf_input.tenant_id
        or ref.document_id != wf_input.document_id
        or ref.run_id != wf_input.run_id
        or ref.raw_bytes_sha256 != wf_input.raw_bytes_sha256
        or ref.kind != expected_kind
    ):
        raise StagingIntegrityError(
            "Staged artifact reference coordinates do not match active workflow run."
        )
    return ref


def prepare_and_stage_request(
    request: IngestionRequest,
    *,
    deps: StepDependencies,
) -> IngestionWorkflowInput:
    """Validate request, encrypt raw payload into run-scoped staging, and return workflow input."""
    validate_ingestion_request(request, max_file_size_bytes=deps.pipeline.max_file_size_bytes)
    raw_sha = compute_bytes_sha256(request.content)
    run_id = uuid4()
    req_ref = StagedArtifactRef(
        tenant_id=request.tenant_id,
        document_id=request.document_id,
        run_id=run_id,
        raw_bytes_sha256=raw_sha,
        kind="request",
    )
    deps.staging.stage_bytes(req_ref, encode_request_envelope(request))
    return IngestionWorkflowInput(
        tenant_id=request.tenant_id,
        document_id=request.document_id,
        run_id=run_id,
        raw_bytes_sha256=raw_sha,
        request_ref=req_ref,
        connector_id=request.connector_id,
    )


async def parse_document_step(
    wf_input: IngestionWorkflowInput,
    *,
    deps: StepDependencies,
) -> StepOutcome:
    """Step 1: Authenticate staged request, check tombstones/short-circuit, and run Docling."""
    try:
        req_ref = _verify_ref_matches_input(wf_input, wf_input.request_ref, expected_kind="request")
        request = decode_request_envelope(deps.staging.load_bytes(req_ref))
        if (
            request.tenant_id != wf_input.tenant_id
            or request.document_id != wf_input.document_id
            or compute_bytes_sha256(request.content) != wf_input.raw_bytes_sha256
        ):
            raise StagingIntegrityError(
                "Decrypted request metadata mismatched workflow coordinates."
            )

        meta = request.to_metadata()
        short = await deps.pipeline.precheck(meta, raw_bytes_sha256=wf_input.raw_bytes_sha256)
        if short is not None:
            deps.staging.delete_run_artifacts(
                tenant_id=wf_input.tenant_id,
                document_id=wf_input.document_id,
                run_id=wf_input.run_id,
            )
            return StepOutcome(
                skipped=True,
                short_circuit=ShortCircuitPayload(
                    version_id=short.version_id,
                    version_num=short.version_num,
                    document_sha256=short.document_sha256,
                    unchanged_chunks=len(short.diff.unchanged),
                    pii_redaction_count=short.pii_redaction_count,
                    pii_redactions_by_type=short.pii_redactions_by_type,
                ),
            )

        parsed = await deps.pipeline.parse(
            content=request.content,
            filename=request.filename,
            mime_type=request.mime_type,
        )
        parsed_ref = StagedArtifactRef(
            tenant_id=wf_input.tenant_id,
            document_id=wf_input.document_id,
            run_id=wf_input.run_id,
            raw_bytes_sha256=wf_input.raw_bytes_sha256,
            kind="parsed",
        )
        deps.staging.stage_bytes(parsed_ref, encode_parsed_envelope(meta, parsed))
        return StepOutcome(skipped=False, artifact_ref=parsed_ref)
    except _PERMANENT_STEP_CLEANUP_ERRORS:
        deps.staging.delete_run_artifacts(
            tenant_id=wf_input.tenant_id,
            document_id=wf_input.document_id,
            run_id=wf_input.run_id,
        )
        raise


async def scrub_pii_and_chunk_step(
    wf_input: IngestionWorkflowInput,
    parse_outcome: StepOutcome,
    *,
    deps: StepDependencies,
) -> StepOutcome:
    """Step 2: Run local Presidio scrubber, stage scrubbed chunks, and unlink raw artifacts."""
    if parse_outcome.skipped:
        return parse_outcome

    try:
        parsed_ref = _verify_ref_matches_input(
            wf_input,
            parse_outcome.artifact_ref,
            expected_kind="parsed",
        )
        meta, raw_parsed = decode_parsed_envelope(deps.staging.load_bytes(parsed_ref))
        if meta.tenant_id != wf_input.tenant_id or meta.document_id != wf_input.document_id:
            raise StagingIntegrityError(
                "Decrypted parsed envelope mismatched workflow coordinates."
            )

        scrubbed = await deps.pipeline.scrub_and_chunk(meta, raw_parsed)
        del raw_parsed

        scrubbed_ref = StagedArtifactRef(
            tenant_id=wf_input.tenant_id,
            document_id=wf_input.document_id,
            run_id=wf_input.run_id,
            raw_bytes_sha256=wf_input.raw_bytes_sha256,
            kind="scrubbed",
        )
        deps.staging.stage_bytes(scrubbed_ref, encode_scrubbed_envelope(meta, scrubbed))

        # Immediately unlink raw-PII request.bin and parsed.bin once scrubbed.bin is durable
        req_ref = StagedArtifactRef(
            tenant_id=wf_input.tenant_id,
            document_id=wf_input.document_id,
            run_id=wf_input.run_id,
            raw_bytes_sha256=wf_input.raw_bytes_sha256,
            kind="request",
        )
        if scrubbed.scrubbed_document.mime_type == "application/pdf":
            try:
                raw_req = decode_request_envelope(deps.staging.load_bytes(req_ref))
            except FileNotFoundError:
                raw_req = None
            if raw_req is not None:
                deps.pipeline.artifact_store.stage_pending_run_pdf(
                    tenant_id=wf_input.tenant_id,
                    document_id=wf_input.document_id,
                    run_id=wf_input.run_id,
                    raw_bytes_sha256=wf_input.raw_bytes_sha256,
                    pdf_bytes=raw_req.content,
                    redaction_bboxes=scrubbed.redaction_bboxes,
                )
                del raw_req

        deps.staging.delete_artifact(req_ref)
        deps.staging.delete_artifact(parsed_ref)
        return StepOutcome(skipped=False, artifact_ref=scrubbed_ref)
    except _PERMANENT_STEP_CLEANUP_ERRORS:
        deps.staging.delete_run_artifacts(
            tenant_id=wf_input.tenant_id,
            document_id=wf_input.document_id,
            run_id=wf_input.run_id,
        )
        deps.pipeline.artifact_store.delete_pending_run_pdf(
            tenant_id=wf_input.tenant_id,
            document_id=wf_input.document_id,
            run_id=wf_input.run_id,
        )
        raise


async def persist_and_swap_version_step(
    wf_input: IngestionWorkflowInput,
    scrub_outcome: StepOutcome,
    *,
    deps: StepDependencies,
    cleanup_staging: bool = True,
) -> PublishOutcome:
    """Step 3: Persist version/chunks/vault under RLS, validate counts, and swap active_version."""
    if scrub_outcome.skipped and scrub_outcome.short_circuit is not None:
        sc = scrub_outcome.short_circuit
        try:
            await deps.pipeline.verify_short_circuit_still_live(
                tenant_id=wf_input.tenant_id,
                document_id=wf_input.document_id,
                expected_version_id=sc.version_id,
            )
        finally:
            if cleanup_staging:
                deps.staging.delete_run_artifacts(
                    tenant_id=wf_input.tenant_id,
                    document_id=wf_input.document_id,
                    run_id=wf_input.run_id,
                )
        return PublishOutcome(
            tenant_id=wf_input.tenant_id,
            document_id=wf_input.document_id,
            version_id=sc.version_id,
            version_num=sc.version_num,
            document_sha256=sc.document_sha256,
            document_unchanged=True,
            chunks_to_embed=0,
            unchanged_chunks=sc.unchanged_chunks,
            pii_redaction_count=sc.pii_redaction_count,
            pii_redactions_by_type=sc.pii_redactions_by_type,
        )

    try:
        scrubbed_ref = _verify_ref_matches_input(
            wf_input,
            scrub_outcome.artifact_ref,
            expected_kind="scrubbed",
        )
        meta, scrubbed = decode_scrubbed_envelope(deps.staging.load_bytes(scrubbed_ref))
        if meta.tenant_id != wf_input.tenant_id or meta.document_id != wf_input.document_id:
            raise StagingIntegrityError(
                "Decrypted scrubbed envelope mismatched workflow coordinates."
            )

        result = await deps.pipeline.persist_and_publish(
            meta,
            raw_bytes_sha256=wf_input.raw_bytes_sha256,
            scrubbed=scrubbed,
            run_id=wf_input.run_id,
        )
    except _PERMANENT_STEP_CLEANUP_ERRORS:
        if cleanup_staging:
            deps.staging.delete_run_artifacts(
                tenant_id=wf_input.tenant_id,
                document_id=wf_input.document_id,
                run_id=wf_input.run_id,
            )
            deps.pipeline.artifact_store.delete_pending_run_pdf(
                tenant_id=wf_input.tenant_id,
                document_id=wf_input.document_id,
                run_id=wf_input.run_id,
            )
        raise

    if cleanup_staging:
        deps.staging.delete_run_artifacts(
            tenant_id=wf_input.tenant_id,
            document_id=wf_input.document_id,
            run_id=wf_input.run_id,
        )
        deps.pipeline.artifact_store.delete_pending_run_pdf(
            tenant_id=wf_input.tenant_id,
            document_id=wf_input.document_id,
            run_id=wf_input.run_id,
        )

    return PublishOutcome(
        tenant_id=result.tenant_id,
        document_id=result.document_id,
        version_id=result.version_id,
        version_num=result.version_num,
        document_sha256=result.document_sha256,
        document_unchanged=result.document_unchanged,
        chunks_to_embed=len(result.diff.to_embed),
        unchanged_chunks=len(result.diff.unchanged),
        pii_redaction_count=result.pii_redaction_count,
        pii_redactions_by_type=result.pii_redactions_by_type,
    )
