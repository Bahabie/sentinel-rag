"""Tenant-scoped OpenFGA Zanzibar authorization model, client, and pre-rerank BatchCheck."""

from backend.app.authz.bootstrap import (
    OpenFgaStoreBinding,
    clear_openfga_binding_cache,
    ensure_openfga_store_and_model,
)
from backend.app.authz.identifiers import (
    GROUP_ID_PATTERN,
    AuthzIdentifierError,
    format_document_object,
    format_folder_object,
    format_group_memberset,
    format_group_object,
    format_tenant_object,
    format_user_principal,
    parse_document_object,
)
from backend.app.authz.model_manifest import (
    DEFAULT_MODEL_FGA_PATH,
    OPENFGA_AUTHORIZATION_MODEL_JSON,
    OPENFGA_SCHEMA_VERSION,
    compile_fga_dsl_to_json,
    compute_model_sha256,
)
from backend.app.authz.openfga import (
    MAX_CHECKS_PER_BATCH_CHECK,
    MAX_TUPLES_PER_WRITE,
    BatchCheckItemOutcome,
    BatchCheckQuery,
    FgaTupleKey,
    OpenFgaClient,
    OpenFgaError,
    OpenFgaUnavailableError,
)
from backend.app.authz.service import (
    AccessibleDocumentsOutcome,
    DocumentAuthorizerCallback,
    DocumentBatchAuthzOutcome,
    OpenFgaAuthorizer,
    build_ephemeral_openfga_document_authorizer,
    build_openfga_document_authorizer,
    purge_document_tuples_ephemeral,
)

__all__ = [
    "DEFAULT_MODEL_FGA_PATH",
    "GROUP_ID_PATTERN",
    "MAX_CHECKS_PER_BATCH_CHECK",
    "MAX_TUPLES_PER_WRITE",
    "OPENFGA_AUTHORIZATION_MODEL_JSON",
    "OPENFGA_SCHEMA_VERSION",
    "AccessibleDocumentsOutcome",
    "AuthzIdentifierError",
    "BatchCheckItemOutcome",
    "BatchCheckQuery",
    "DocumentAuthorizerCallback",
    "DocumentBatchAuthzOutcome",
    "FgaTupleKey",
    "OpenFgaAuthorizer",
    "OpenFgaClient",
    "OpenFgaError",
    "OpenFgaStoreBinding",
    "OpenFgaUnavailableError",
    "build_ephemeral_openfga_document_authorizer",
    "build_openfga_document_authorizer",
    "clear_openfga_binding_cache",
    "compile_fga_dsl_to_json",
    "compute_model_sha256",
    "ensure_openfga_store_and_model",
    "format_document_object",
    "format_folder_object",
    "format_group_memberset",
    "format_group_object",
    "format_tenant_object",
    "format_user_principal",
    "parse_document_object",
    "purge_document_tuples_ephemeral",
]
