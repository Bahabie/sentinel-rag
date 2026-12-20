"""Offline unit tests for OpenFGA schema 1.1 manifest, identifiers, BatchCheck, and tuple delete."""

from __future__ import annotations

import json
from typing import Any
from uuid import uuid4

import httpx
import pytest
from pydantic import SecretStr, ValidationError

from backend.app.authz import (
    DEFAULT_MODEL_FGA_PATH,
    MAX_CHECKS_PER_BATCH_CHECK,
    OPENFGA_AUTHORIZATION_MODEL_JSON,
    AuthzIdentifierError,
    BatchCheckQuery,
    FgaTupleKey,
    OpenFgaAuthorizer,
    OpenFgaClient,
    OpenFgaError,
    OpenFgaStoreBinding,
    compile_fga_dsl_to_json,
    compute_model_sha256,
    format_document_object,
    format_folder_object,
    format_group_memberset,
    format_group_object,
    format_tenant_object,
    format_user_principal,
    parse_document_object,
)
from backend.app.core.config import OpenFgaSettings, QdrantSettings
from backend.app.security.context import NIL_UUID


def test_model_fga_matches_canonical_json_manifest_and_forbids_wildcards() -> None:
    """deploy/openfga/model.fga compiles 1:1 to OPENFGA_AUTHORIZATION_MODEL_JSON without *."""
    dsl_text = DEFAULT_MODEL_FGA_PATH.read_text(encoding="utf-8")
    assert "*" not in dsl_text

    compiled = compile_fga_dsl_to_json(dsl_text)
    assert compiled["schema_version"] == "1.1"
    assert compute_model_sha256(compiled) == compute_model_sha256(OPENFGA_AUTHORIZATION_MODEL_JSON)

    # Wildcard public access [user:*] must be rejected by the DSL compiler
    wildcard_dsl = (
        "model\n  schema 1.1\ntype user\ntype document\n  relations\n    define viewer: [user:*]\n"
    )
    with pytest.raises(ValueError, match="Wildcard public access"):
        compile_fga_dsl_to_json(wildcard_dsl)

    # Ensure tenant#member does NOT grant automatic document#viewer access
    doc_typedef = next(
        td
        for td in OPENFGA_AUTHORIZATION_MODEL_JSON["type_definitions"]
        if td["type"] == "document"
    )
    serialized_viewer = json.dumps(doc_typedef["relations"]["viewer"])
    assert '"computedUserset": {"relation": "member"}' not in serialized_viewer


def test_tenant_scoped_identifiers_reject_nil_wildcards_and_cross_tenant_objects() -> None:
    """All Zanzibar identifiers embed tenant_uuid and reject special characters or nil UUIDs."""
    tid_a = uuid4()
    tid_b = uuid4()
    doc_id = uuid4()
    folder_id = uuid4()

    assert format_tenant_object(tid_a) == f"tenant:{tid_a}"
    assert format_user_principal(tid_a, "alice@falcon.example") == (
        f"user:{tid_a}/alice@falcon.example"
    )
    assert format_group_object(tid_a, "m-and-a_board") == f"group:{tid_a}/m-and-a_board"
    assert format_group_memberset(tid_a, "m-and-a_board") == (f"group:{tid_a}/m-and-a_board#member")
    assert format_folder_object(tid_a, folder_id) == f"folder:{tid_a}/{folder_id}"

    doc_obj = format_document_object(tid_a, doc_id)
    assert doc_obj == f"document:{tid_a}/{doc_id}"
    assert parse_document_object(doc_obj, expected_tenant_id=tid_a) == doc_id

    # Cross-tenant parse and embedded-colon smuggling must fail closed
    with pytest.raises(AuthzIdentifierError, match="Cross-tenant"):
        parse_document_object(doc_obj, expected_tenant_id=tid_b)
    with pytest.raises(AuthzIdentifierError):
        parse_document_object(f"document:{tid_a}:{doc_id}", expected_tenant_id=tid_a)

    with pytest.raises(AuthzIdentifierError):
        format_tenant_object(NIL_UUID)
    with pytest.raises(AuthzIdentifierError):
        format_document_object(tid_a, NIL_UUID)

    for bad_principal in (
        "*",
        "user:*",
        "alice:admin",
        "alice/admin",
        "eng#member",
        "alice smith",
        "",
    ):
        with pytest.raises(AuthzIdentifierError):
            format_user_principal(tid_a, bad_principal)
        with pytest.raises(AuthzIdentifierError):
            format_group_object(tid_a, bad_principal)


async def test_batch_check_chunking_and_fail_closed_error_semantics() -> None:
    """BatchCheck chunks >50 items and fails closed on item errors, missing IDs, 5xx, & timeouts."""
    store_id = "01JFA000000000000000000001"
    model_id = "01JFA000000000000000000002"
    tid = uuid4()
    doc_ids = [uuid4() for _ in range(65)]
    allowed_target = doc_ids[0]
    errored_target = doc_ids[1]
    omitted_target = doc_ids[55]

    seen_batch_sizes: list[int] = []

    async def _handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer unit-test-openfga-preshared-token-32b"
        assert request.url.path == f"/stores/{store_id}/batch-check"
        body = json.loads(request.content.decode("utf-8"))
        assert body["authorization_model_id"] == model_id
        checks = body["checks"]
        assert len(checks) <= MAX_CHECKS_PER_BATCH_CHECK
        seen_batch_sizes.append(len(checks))

        result_map: dict[str, Any] = {}
        for item in checks:
            cid = item["correlation_id"]
            if cid == omitted_target.hex:
                continue
            if cid == errored_target.hex:
                result_map[cid] = {
                    "allowed": True,  # Even if allowed=True accompanies error, must fail closed!
                    "error": {"message": "resolution depth exceeded"},
                }
            elif cid == allowed_target.hex:
                result_map[cid] = {"allowed": True}
            else:
                result_map[cid] = {"allowed": False}
        return httpx.Response(200, json={"result": result_map})

    transport = httpx.MockTransport(_handler)
    async with OpenFgaClient(
        api_url="http://openfga.test",
        api_token="unit-test-openfga-preshared-token-32b",
        transport=transport,
    ) as client:
        authorizer = OpenFgaAuthorizer(
            client=client,
            binding=OpenFgaStoreBinding(store_id=store_id, authorization_model_id=model_id),
        )
        outcome = await authorizer.filter_authorized_documents(
            tenant_id=tid,
            user_id="alice",
            document_ids=doc_ids,
        )

    assert seen_batch_sizes == [50, 15]
    assert outcome.allowed_document_ids == frozenset({allowed_target})
    assert errored_target in outcome.denied_document_ids
    assert omitted_target in outcome.denied_document_ids
    assert outcome.deny_reason == "openfga_item_error"

    # Transport timeout must fail closed across 100% of candidate documents
    async def _timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("simulated timeout", request=request)

    async with OpenFgaClient(
        api_url="http://openfga.test",
        api_token="unit-test-openfga-preshared-token-32b",
        transport=httpx.MockTransport(_timeout_handler),
    ) as timeout_client:
        timeout_authz = OpenFgaAuthorizer(
            client=timeout_client,
            binding=OpenFgaStoreBinding(store_id=store_id, authorization_model_id=model_id),
        )
        timeout_outcome = await timeout_authz.filter_authorized_documents(
            tenant_id=tid,
            user_id="alice",
            document_ids=[allowed_target],
        )
        assert timeout_outcome.allowed_document_ids == frozenset()
        assert timeout_outcome.denied_document_ids == (allowed_target,)
        assert timeout_outcome.deny_reason == "openfga_unavailable"
        assert (
            await timeout_authz.check_document_access(
                tenant_id=tid,
                document_id=allowed_target,
                user_id="alice",
            )
            is False
        )

    # Duplicate correlation_id in raw BatchCheckQuery list must raise ValueError
    tk = FgaTupleKey(
        user=format_user_principal(tid, "alice"),
        relation="viewer",
        object=format_document_object(tid, allowed_target),
    )
    async with OpenFgaClient(
        api_url="http://openfga.test",
        api_token="unit-test-openfga-preshared-token-32b",
        transport=transport,
    ) as dup_client:
        with pytest.raises(ValueError, match="Duplicate BatchCheck correlation_id"):
            await dup_client.batch_check(
                store_id=store_id,
                authorization_model_id=model_id,
                checks=[
                    BatchCheckQuery(tuple_key=tk, correlation_id="same_id"),
                    BatchCheckQuery(tuple_key=tk, correlation_id="same_id"),
                ],
            )


async def test_delete_document_tuples_paginates_object_and_parent_links_idempotently() -> None:
    """delete_document_tuples reads object + child parent links and deletes in <=100 batches."""
    store_id = "01JFA000000000000000000001"
    model_id = "01JFA000000000000000000002"
    tid = uuid4()
    doc_id = uuid4()
    doc_obj = format_document_object(tid, doc_id)

    read_calls: list[dict[str, Any]] = []
    delete_batches: list[int] = []

    async def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if request.url.path.endswith("/read"):
            read_calls.append(body)
            tk_filter = body["tuple_key"]
            if tk_filter == {"object": doc_obj}:
                if body.get("continuation_token") is None:
                    tuples = [
                        {
                            "key": {
                                "user": f"user:{tid}/user-{i}",
                                "relation": "viewer",
                                "object": doc_obj,
                            }
                        }
                        for i in range(70)
                    ]
                    return httpx.Response(
                        200,
                        json={"tuples": tuples, "continuation_token": "page-2"},
                    )
                tuples = [
                    {
                        "key": {
                            "user": f"user:{tid}/user-{i}",
                            "relation": "viewer",
                            "object": doc_obj,
                        }
                    }
                    for i in range(70, 105)
                ]
                return httpx.Response(200, json={"tuples": tuples, "continuation_token": ""})

            if tk_filter == {"user": doc_obj, "object": "document:"}:
                child_doc = format_document_object(tid, uuid4())
                return httpx.Response(
                    200,
                    json={
                        "tuples": [
                            {
                                "key": {
                                    "user": doc_obj,
                                    "relation": "parent",
                                    "object": child_doc,
                                }
                            }
                        ],
                        "continuation_token": "",
                    },
                )
            raise AssertionError(f"Unexpected read filter: {tk_filter}")

        if request.url.path.endswith("/write"):
            deletes = body["deletes"]["tuple_keys"]
            delete_batches.append(len(deletes))
            # Simulate fallback when a tuple was concurrently deleted without on_missing support
            if len(deletes) == 6 and body["deletes"].get("on_missing") == "ignore":
                return httpx.Response(
                    400,
                    json={
                        "code": "write_failed_due_to_invalid_input",
                        "message": "cannot delete a tuple which does not exist",
                    },
                )
            if len(deletes) == 1:
                return httpx.Response(
                    400,
                    json={
                        "code": "write_failed_due_to_invalid_input",
                        "message": "cannot delete a tuple which does not exist",
                    },
                )
            return httpx.Response(200, json={})

        raise AssertionError(f"Unexpected path: {request.url.path}")

    async with OpenFgaClient(
        api_url="http://openfga.test",
        api_token="unit-test-openfga-preshared-token-32b",
        transport=httpx.MockTransport(_handler),
    ) as client:
        deleted_count = await client.delete_document_tuples(
            store_id=store_id,
            authorization_model_id=model_id,
            tenant_id=tid,
            document_id=doc_id,
        )

    assert deleted_count == 106
    assert len(read_calls) == 3  # 2 pages for object + 1 page for parent-link user
    assert delete_batches[0] == 100
    assert delete_batches[1] == 6


def test_qdrant_and_openfga_settings_enforce_production_guards() -> None:
    """Production settings reject committed placeholders and require pinned OpenFGA ULIDs."""
    with pytest.raises(ValidationError, match="placeholder QDRANT_API_KEY"):
        QdrantSettings(
            environment="production",
            qdrant_url="https://qdrant.internal:6333",
            embedding_local_files_only=True,
            qdrant_api_key=SecretStr("local_qdrant_api_key_minimum_32_bytes_change_me"),
        )

    with pytest.raises(ValidationError, match="placeholder OPENFGA_API_TOKEN"):
        OpenFgaSettings(
            environment="production",
            openfga_api_url="https://openfga.internal:8080",
            openfga_api_token=SecretStr("local_openfga_preshared_token_minimum_32_bytes_change_me"),
            openfga_store_id="01JFA000000000000000000001",
            openfga_model_id="01JFA000000000000000000002",
        )

    with pytest.raises(ValidationError, match="OPENFGA_STORE_ID and OPENFGA_MODEL_ID"):
        OpenFgaSettings(
            environment="staging",
            openfga_api_url="https://openfga.internal:8080",
            openfga_api_token=SecretStr("staging-real-openfga-token-with-high-entropy-48b"),
            openfga_store_id=None,
            openfga_model_id=None,
        )


async def test_nil_candidate_ids_are_explicit_denials_without_network_call() -> None:
    """Nil candidate IDs surface as explicit denials instead of being silently dropped."""

    async def _handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("no BatchCheck expected for only-invalid candidates")

    async with OpenFgaClient(
        api_url="http://openfga.test",
        api_token="unit-test-openfga-preshared-token-32b",
        transport=httpx.MockTransport(_handler),
    ) as client:
        authorizer = OpenFgaAuthorizer(
            client=client,
            binding=OpenFgaStoreBinding(
                store_id="01JFA000000000000000000001",
                authorization_model_id="01JFA000000000000000000002",
            ),
        )
        outcome = await authorizer.filter_authorized_documents(
            tenant_id=uuid4(), user_id="alice", document_ids=[NIL_UUID]
        )
    assert outcome.allowed_document_ids == frozenset()
    assert outcome.denied_document_ids == (NIL_UUID,)
    assert outcome.deny_reason == "invalid_document_id"


async def test_write_tuples_rejects_cross_tenant_user_object_pairs() -> None:
    """write_tuples fails closed when user and object tenant prefixes differ."""

    async def _handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("cross-tenant tuple must not reach OpenFGA")

    tid_a, tid_b = uuid4(), uuid4()
    bad = FgaTupleKey(
        user=format_user_principal(tid_a, "alice"),
        relation="viewer",
        object=format_document_object(tid_b, uuid4()),
    )
    async with OpenFgaClient(
        api_url="http://openfga.test",
        api_token="unit-test-openfga-preshared-token-32b",
        transport=httpx.MockTransport(_handler),
    ) as client:
        with pytest.raises(OpenFgaError):
            await client.write_tuples(
                store_id="01JFA000000000000000000001",
                authorization_model_id="01JFA000000000000000000002",
                writes=[bad],
            )


def test_binding_cache_is_bounded() -> None:
    """_BINDING_CACHE never grows beyond its configured cap."""
    from backend.app.authz import bootstrap

    bootstrap.clear_openfga_binding_cache()
    binding = OpenFgaStoreBinding(store_id="s", authorization_model_id="m")
    for i in range(bootstrap._BINDING_CACHE_MAX_ENTRIES * 2):
        bootstrap._cache_binding((f"u{i}", "n", None, None), binding)
    assert len(bootstrap._BINDING_CACHE) == bootstrap._BINDING_CACHE_MAX_ENTRIES
    bootstrap.clear_openfga_binding_cache()


def test_deployed_envs_require_https_and_local_onnx_for_qdrant_and_openfga() -> None:
    """staging/production reject http:// URLs, low-entropy secrets and runtime model egress."""
    strong = SecretStr("aB3$kL9#mQ2!xZ7&pR5^tY8*wE4@uI6%")
    with pytest.raises(ValidationError, match="https://"):
        QdrantSettings(
            environment="production",
            qdrant_url="http://qdrant.internal:6333",
            qdrant_api_key=strong,
            embedding_local_files_only=True,
        )
    with pytest.raises(ValidationError, match="EMBEDDING_LOCAL_FILES_ONLY"):
        QdrantSettings(
            environment="staging",
            qdrant_url="https://qdrant.internal:6333",
            qdrant_api_key=strong,
            embedding_local_files_only=False,
        )
    with pytest.raises(ValidationError, match="https://"):
        OpenFgaSettings(
            environment="production",
            openfga_api_url="http://openfga.internal:8080",
            openfga_api_token=strong,
            openfga_store_id="01JFA000000000000000000001",
            openfga_model_id="01JFA000000000000000000002",
        )
    with pytest.raises(ValidationError, match="entropy"):
        OpenFgaSettings(
            environment="local",
            openfga_api_token=SecretStr("a" * 40),
        )
