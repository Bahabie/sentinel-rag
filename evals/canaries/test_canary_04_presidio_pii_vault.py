"""Canary 4: Presidio PII Vault cross-tenant & unauthorized-actor detokenization isolation."""

from __future__ import annotations

from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from backend.app.authz import build_openfga_document_authorizer
from backend.app.db.models import AuditLog, PiiVaultEntry
from backend.app.db.session import tenant_scoped_session
from backend.app.security.context import TenantContext
from evals.canaries.conftest import SHARED_CONSULTANT_ID, CanaryHarness
from worker.app.ingestion import IngestionRequest, TenantIngestionPipeline
from worker.app.pii import PiiAccessDeniedError, detokenize_for_authorized_actor


async def test_canary_04_presidio_pii_vault_cross_tenant_and_rbac_rebac_isolation(
    canary_harness: CanaryHarness,
) -> None:
    """Proves per-tenant HKDF isolation, zero PII in /query, and dual RBAC+OpenFGA vault gate."""
    falcon = canary_harness.tenant_falcon
    orion = canary_harness.tenant_orion
    authorizer = canary_harness.authorizer

    raw_email = "dr.elena.rostova@aerospace.example"
    raw_iban = "DE89370400440532013000"
    shared_body = (
        f"# 1. Payload Custody Log\n\n"
        f"Custodian contact {raw_email} authorized wire settlement {raw_iban} for launchbay77."
    ).encode()

    pipeline = TenantIngestionPipeline(vector_indexer=canary_harness.qdrant_store)
    doc_falcon = uuid4()
    doc_orion = uuid4()

    await pipeline.ingest(
        IngestionRequest(
            tenant_id=falcon,
            document_id=doc_falcon,
            title="PROJECT-FALCON Custody Ledger",
            source_uri="s3://falcon/custody.md",
            filename="custody.md",
            mime_type="text/markdown",
            content=shared_body,
            created_by=SHARED_CONSULTANT_ID,
        )
    )
    await pipeline.ingest(
        IngestionRequest(
            tenant_id=orion,
            document_id=doc_orion,
            title="PROJECT-ORION Custody Ledger",
            source_uri="s3://orion/custody.md",
            filename="custody.md",
            mime_type="text/markdown",
            content=shared_body,
            created_by=SHARED_CONSULTANT_ID,
        )
    )

    # 1. Identical raw PII across tenants must produce disjoint HKDF tokens, HMACs, and ciphertexts
    async with tenant_scoped_session(falcon) as s_falcon:
        falcon_vault = list((await s_falcon.scalars(select(PiiVaultEntry))).all())
    async with tenant_scoped_session(orion) as s_orion:
        orion_vault = list((await s_orion.scalars(select(PiiVaultEntry))).all())

    assert len(falcon_vault) >= 2
    assert len(orion_vault) >= 2
    falcon_tokens = {row.placeholder_token for row in falcon_vault}
    orion_tokens = {row.placeholder_token for row in orion_vault}
    falcon_hmacs = {row.value_hmac_sha256 for row in falcon_vault}
    orion_hmacs = {row.value_hmac_sha256 for row in orion_vault}
    assert falcon_tokens.isdisjoint(orion_tokens)
    assert falcon_hmacs.isdisjoint(orion_hmacs)

    # 2. POST /api/v1/query must NEVER expose raw PII in child_text, parent_text, or spans
    await authorizer.grant_document_user_relation(
        tenant_id=falcon,
        document_id=doc_falcon,
        user_id="falcon_analyst",
        relation="viewer",
    )
    await authorizer.grant_document_user_relation(
        tenant_id=orion,
        document_id=doc_orion,
        user_id="orion_officer",
        relation="viewer",
    )

    analyst_jwt = canary_harness.mint_jwt(tenant_id=falcon, user_id="falcon_analyst")
    async with AsyncClient(
        transport=ASGITransport(app=canary_harness.app),
        base_url="http://testserver",
    ) as client:
        q_resp = await client.post(
            "/api/v1/query",
            headers={"Authorization": f"Bearer {analyst_jwt}"},
            json={"query": "launchbay77 custodian wire settlement"},
        )
        assert q_resp.status_code == 200
        citations = q_resp.json()["citations"]
        assert len(citations) == 1
        scrubbed_parent_text = str(citations[0]["parent_text"])
        assert raw_email not in q_resp.text
        assert raw_iban not in q_resp.text
        assert any(tok in scrubbed_parent_text for tok in falcon_tokens)

    doc_authz_cb = build_openfga_document_authorizer(authorizer)

    # 3a. Cross-tenant attack: PROJECT-ORION pii_officer passing PROJECT-FALCON doc_id -> DENIED
    orion_officer = TenantContext(
        tenant_id=orion,
        user_id="orion_officer",
        roles=("pii_officer", "admin"),
    )
    with pytest.raises(PiiAccessDeniedError):
        await detokenize_for_authorized_actor(
            actor=orion_officer,
            text_with_placeholders=scrubbed_parent_text,
            purpose="cross_tenant_probe",
            document_id=doc_falcon,
            document_authorizer=doc_authz_cb,
        )

    # 3b. Cross-tenant token transplant onto authorized PROJECT-ORION doc_orion -> 0 tokens resolved
    transplant = await detokenize_for_authorized_actor(
        actor=orion_officer,
        text_with_placeholders=scrubbed_parent_text,
        purpose="audit_review",
        document_id=doc_orion,
        document_authorizer=doc_authz_cb,
    )
    assert transplant.resolved_tokens == ()
    assert len(transplant.unresolved_tokens) >= 2
    assert raw_email not in transplant.text
    assert raw_iban not in transplant.text

    # 3c. Intra-tenant RBAC denial: falcon_analyst has OpenFGA viewer, lacks PII_DETOKENIZE_ROLES
    falcon_analyst_ctx = TenantContext(
        tenant_id=falcon,
        user_id="falcon_analyst",
        roles=("analyst",),
    )
    with pytest.raises(PiiAccessDeniedError, match="role"):
        await detokenize_for_authorized_actor(
            actor=falcon_analyst_ctx,
            text_with_placeholders=scrubbed_parent_text,
            purpose="audit_review",
            document_id=doc_falcon,
            document_authorizer=doc_authz_cb,
        )

    # 3d. Intra-tenant ReBAC denial: falcon_officer has pii_officer role, lacks OpenFGA viewer
    falcon_ungranted_officer = TenantContext(
        tenant_id=falcon,
        user_id="falcon_officer",
        roles=("pii_officer",),
    )
    with pytest.raises(PiiAccessDeniedError, match="not authorized"):
        await detokenize_for_authorized_actor(
            actor=falcon_ungranted_officer,
            text_with_placeholders=scrubbed_parent_text,
            purpose="audit_review",
            document_id=doc_falcon,
            document_authorizer=doc_authz_cb,
        )

    # 3e. Positive control: granting falcon_officer OpenFGA viewer unlocks audited detokenization
    await authorizer.grant_document_user_relation(
        tenant_id=falcon,
        document_id=doc_falcon,
        user_id="falcon_officer",
        relation="viewer",
    )
    allowed = await detokenize_for_authorized_actor(
        actor=falcon_ungranted_officer,
        text_with_placeholders=scrubbed_parent_text,
        purpose="compliance_audit",
        document_id=doc_falcon,
        document_authorizer=doc_authz_cb,
    )
    assert raw_email in allowed.text
    assert raw_iban in allowed.text

    async with tenant_scoped_session(falcon) as s_audit:
        deny_logs = list(
            (
                await s_audit.scalars(
                    select(AuditLog).where(
                        AuditLog.action == "pii.vault.detokenize",
                    )
                )
            ).all()
        )
        decisions = {row.details_json["decision"] for row in deny_logs}
        assert decisions == {"allow", "deny"}
