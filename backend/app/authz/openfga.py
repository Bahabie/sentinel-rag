"""Strict async HTTP client for OpenFGA v1.8.9 (BatchCheck, Check, Read, and idempotent Write)."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from types import TracebackType
from typing import Any
from uuid import UUID

import httpx

from backend.app.authz.identifiers import format_document_object, require_non_nil_uuid
from backend.app.core.config import (
    ULID_PATTERN,
    OpenFgaSettings,
    get_openfga_settings,
)

MAX_CHECKS_PER_BATCH_CHECK = 50
MAX_TUPLES_PER_WRITE = 100
CORRELATION_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,36}$")


_DESTRUCTIVE_ALLOWED_ENVIRONMENTS: frozenset[str] = frozenset({"local", "test"})


class OpenFgaError(RuntimeError):
    """Base error raised on OpenFGA communication, protocol, or authorization failures."""


class OpenFgaUnavailableError(OpenFgaError):
    """Raised when OpenFGA times out, refuses connections, or returns 5xx/protocol errors."""


def _require_ulid(value: object, *, field_name: str) -> str:
    """Fail closed unless value is a 26-char uppercase Crockford ULID (blocks path injection)."""
    if not isinstance(value, str) or ULID_PATTERN.fullmatch(value) is None:
        msg = f"OpenFGA {field_name} must be a 26-character uppercase ULID."
        raise OpenFgaError(msg)
    return value


@dataclass(frozen=True, slots=True)
class FgaTupleKey:
    """Immutable Zanzibar relationship tuple (user, relation, object)."""

    user: str
    relation: str
    object: str

    def to_dict(self) -> dict[str, str]:
        """Serialize tuple key to OpenFGA REST payload dictionary."""
        return {
            "user": self.user,
            "relation": self.relation,
            "object": self.object,
        }


def _tuple_tenant_prefix(value: str) -> str | None:
    _, sep, rest = value.partition(":")
    tenant = rest.partition("/")[0].partition("#")[0]
    return tenant if sep and tenant else None


def _assert_matching_tenant_prefix(key: FgaTupleKey) -> None:
    """Fail closed unless user and object carry the same non-empty tenant prefix."""
    user_tid = _tuple_tenant_prefix(key.user)
    object_tid = _tuple_tenant_prefix(key.object)
    if user_tid is None or object_tid is None or user_tid != object_tid:
        raise OpenFgaError("OpenFGA tuple user/object tenant prefixes must match.")


@dataclass(frozen=True, slots=True)
class BatchCheckQuery:
    """Single correlation-tagged check item inside an OpenFGA BatchCheck call."""

    tuple_key: FgaTupleKey
    correlation_id: str

    def __post_init__(self) -> None:
        if CORRELATION_ID_PATTERN.fullmatch(self.correlation_id) is None:
            msg = f"correlation_id must match ^[A-Za-z0-9_-]{{1,36}}$, got {self.correlation_id!r}."
            raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class BatchCheckItemOutcome:
    """Fail-closed evaluation outcome for a single correlation_id in BatchCheck."""

    correlation_id: str
    allowed: bool
    error_message: str | None = None


class OpenFgaClient:
    """Event-loop-safe async HTTP client wrapping OpenFGA v1.8.9 REST APIs."""

    def __init__(
        self,
        *,
        api_url: str,
        api_token: str,
        timeout_seconds: float = 3.0,
        transport: httpx.AsyncBaseTransport | None = None,
        environment: str = "production",
    ) -> None:
        cleaned_url = api_url.strip().rstrip("/")
        cleaned_token = api_token.strip()
        if not cleaned_url:
            raise ValueError("OpenFGA api_url must be non-empty.")
        if not cleaned_token:
            raise ValueError("OpenFGA api_token must be non-empty.")
        if timeout_seconds <= 0.0:
            raise ValueError("timeout_seconds must be > 0.")

        self._environment = environment
        timeout = httpx.Timeout(
            timeout=timeout_seconds,
            connect=min(1.0, timeout_seconds),
        )
        self._client = httpx.AsyncClient(
            base_url=cleaned_url,
            headers={
                "Authorization": f"Bearer {cleaned_token}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            timeout=timeout,
            transport=transport,
        )

    @classmethod
    def from_settings(
        cls,
        settings: OpenFgaSettings | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> OpenFgaClient:
        """Construct OpenFgaClient from validated OpenFgaSettings."""
        active = settings or get_openfga_settings()
        return cls(
            api_url=active.openfga_api_url,
            api_token=active.openfga_api_token.get_secret_value(),
            timeout_seconds=active.openfga_timeout_seconds,
            transport=transport,
            environment=active.environment,
        )

    @staticmethod
    def _store_path(store_id: str, suffix: str = "") -> str:
        checked = _require_ulid(store_id, field_name="store_id")
        return f"/stores/{checked}{suffix}"

    async def aclose(self) -> None:
        """Close the underlying httpx.AsyncClient connection pool."""
        await self._client.aclose()

    async def __aenter__(self) -> OpenFgaClient:
        return self

    async def __aexit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc: BaseException | None,
        _tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        try:
            response = await self._client.request(
                method,
                path,
                json=json_body,
                params=params,
            )
        except httpx.HTTPError as exc:
            msg = f"OpenFGA transport failure on {method} {path}: {type(exc).__name__}."
            raise OpenFgaUnavailableError(msg) from exc

        if response.status_code >= 500:
            msg = f"OpenFGA server error ({response.status_code}) on {method} {path}."
            raise OpenFgaUnavailableError(msg)

        try:
            payload = response.json() if response.content else {}
        except ValueError as exc:
            msg = f"Malformed JSON response from OpenFGA on {method} {path}."
            raise OpenFgaUnavailableError(msg) from exc

        if response.status_code >= 400:
            detail = payload.get("message", "") if isinstance(payload, dict) else ""
            code = payload.get("code", "") if isinstance(payload, dict) else ""
            msg = (
                f"OpenFGA rejected {method} {path} (HTTP {response.status_code}, "
                f"code={code!r}): {detail}"
            )
            raise OpenFgaError(msg)

        if not isinstance(payload, dict):
            msg = f"Expected JSON object from OpenFGA {method} {path}."
            raise OpenFgaUnavailableError(msg)
        return payload

    async def list_stores(self) -> list[dict[str, Any]]:
        """Paginate GET /stores and return all store metadata objects."""
        stores: list[dict[str, Any]] = []
        continuation_token: str | None = None
        while True:
            params: dict[str, Any] = {"page_size": 100}
            if continuation_token:
                params["continuation_token"] = continuation_token
            data = await self._request_json("GET", "/stores", params=params)
            batch = data.get("stores", [])
            if isinstance(batch, list):
                stores.extend(item for item in batch if isinstance(item, dict))
            next_tok = data.get("continuation_token")
            if not isinstance(next_tok, str) or not next_tok:
                break
            continuation_token = next_tok
        return stores

    async def get_store(self, store_id: str) -> dict[str, Any]:
        """Fetch store metadata by 26-char ULID."""
        return await self._request_json("GET", self._store_path(store_id, ""))

    async def create_store(self, name: str) -> str:
        """Create a new OpenFGA store and return its store_id ULID."""
        data = await self._request_json("POST", "/stores", json_body={"name": name})
        store_id = data.get("id")
        if not isinstance(store_id, str) or not store_id:
            raise OpenFgaUnavailableError("OpenFGA create_store response missing 'id'.")
        return store_id

    async def delete_store(self, store_id: str) -> None:
        """Delete an isolated OpenFGA store and all its tuples (local/test teardown only)."""
        if self._environment not in _DESTRUCTIVE_ALLOWED_ENVIRONMENTS:
            raise OpenFgaError("OpenFGA delete_store is forbidden outside local/test environments.")
        await self._request_json("DELETE", self._store_path(store_id, ""))

    async def list_authorization_models(
        self,
        store_id: str,
        *,
        page_size: int = 5,
    ) -> list[dict[str, Any]]:
        """Fetch recent authorization models for store_id."""
        data = await self._request_json(
            "GET",
            self._store_path(store_id, "/authorization-models"),
            params={"page_size": page_size},
        )
        models = data.get("authorization_models", [])
        if not isinstance(models, list):
            return []
        return [m for m in models if isinstance(m, dict)]

    async def get_authorization_model(self, store_id: str, model_id: str) -> dict[str, Any]:
        """Fetch a specific authorization model by ULID."""
        checked_model = _require_ulid(model_id, field_name="authorization_model_id")
        data = await self._request_json(
            "GET",
            self._store_path(store_id, f"/authorization-models/{checked_model}"),
        )
        model = data.get("authorization_model")
        if not isinstance(model, dict):
            raise OpenFgaError(f"Authorization model {model_id!r} missing in response.")
        return model

    async def write_authorization_model(
        self,
        store_id: str,
        model_json: dict[str, Any],
    ) -> str:
        """Publish a schema 1.1 authorization model and return authorization_model_id."""
        data = await self._request_json(
            "POST",
            self._store_path(store_id, "/authorization-models"),
            json_body=model_json,
        )
        model_id = data.get("authorization_model_id")
        if not isinstance(model_id, str) or not model_id:
            raise OpenFgaUnavailableError(
                "OpenFGA write_authorization_model response missing 'authorization_model_id'."
            )
        return model_id

    async def check(
        self,
        *,
        store_id: str,
        authorization_model_id: str,
        tuple_key: FgaTupleKey,
    ) -> bool:
        """Execute a single pinned-model Check call."""
        _require_ulid(authorization_model_id, field_name="authorization_model_id")
        data = await self._request_json(
            "POST",
            self._store_path(store_id, "/check"),
            json_body={
                "authorization_model_id": authorization_model_id,
                "tuple_key": tuple_key.to_dict(),
            },
        )
        return data.get("allowed") is True

    async def batch_check(
        self,
        *,
        store_id: str,
        authorization_model_id: str,
        checks: Sequence[BatchCheckQuery],
    ) -> dict[str, BatchCheckItemOutcome]:
        """Execute server-side OpenFGA BatchCheck chunked at <= 50 items with fail-closed map."""
        _require_ulid(authorization_model_id, field_name="authorization_model_id")
        if not checks:
            return {}

        seen_ids: set[str] = set()
        for item in checks:
            if item.correlation_id in seen_ids:
                msg = f"Duplicate BatchCheck correlation_id: {item.correlation_id!r}."
                raise ValueError(msg)
            seen_ids.add(item.correlation_id)

        outcomes: dict[str, BatchCheckItemOutcome] = {}
        for offset in range(0, len(checks), MAX_CHECKS_PER_BATCH_CHECK):
            chunk = checks[offset : offset + MAX_CHECKS_PER_BATCH_CHECK]
            data = await self._request_json(
                "POST",
                self._store_path(store_id, "/batch-check"),
                json_body={
                    "authorization_model_id": authorization_model_id,
                    "checks": [
                        {
                            "tuple_key": q.tuple_key.to_dict(),
                            "correlation_id": q.correlation_id,
                        }
                        for q in chunk
                    ],
                },
            )
            raw_result = data.get("result")
            if not isinstance(raw_result, dict):
                raise OpenFgaUnavailableError("OpenFGA batch-check response missing 'result' map.")

            for q in chunk:
                entry = raw_result.get(q.correlation_id)
                if not isinstance(entry, dict):
                    outcomes[q.correlation_id] = BatchCheckItemOutcome(
                        correlation_id=q.correlation_id,
                        allowed=False,
                        error_message="missing_correlation_id_in_response",
                    )
                    continue

                raw_err = entry.get("error")
                if raw_err:
                    err_msg = (
                        str(raw_err.get("message", "batch_check_item_error"))
                        if isinstance(raw_err, dict)
                        else str(raw_err)
                    )
                    outcomes[q.correlation_id] = BatchCheckItemOutcome(
                        correlation_id=q.correlation_id,
                        allowed=False,
                        error_message=err_msg,
                    )
                    continue

                outcomes[q.correlation_id] = BatchCheckItemOutcome(
                    correlation_id=q.correlation_id,
                    allowed=(entry.get("allowed") is True),
                    error_message=None,
                )

        return outcomes

    async def list_objects(
        self,
        *,
        store_id: str,
        authorization_model_id: str,
        user: str,
        relation: str,
        object_type: str = "document",
    ) -> tuple[str, ...]:
        """Execute pinned-model ListObjects returning raw Zanzibar object identifiers."""
        _require_ulid(authorization_model_id, field_name="authorization_model_id")
        cleaned_user = user.strip()
        cleaned_rel = relation.strip()
        cleaned_type = object_type.strip()
        if not cleaned_user or not cleaned_rel or not cleaned_type:
            raise ValueError("user, relation, and object_type must be non-empty.")

        data = await self._request_json(
            "POST",
            self._store_path(store_id, "/list-objects"),
            json_body={
                "authorization_model_id": authorization_model_id,
                "user": cleaned_user,
                "relation": cleaned_rel,
                "type": cleaned_type,
            },
        )
        raw_objects = data.get("objects")
        if not isinstance(raw_objects, list) or not all(
            isinstance(obj, str) for obj in raw_objects
        ):
            raise OpenFgaUnavailableError(
                "OpenFGA list-objects response missing string 'objects' list."
            )
        return tuple(raw_objects)

    async def write_tuples(
        self,
        *,
        store_id: str,
        authorization_model_id: str,
        writes: Sequence[FgaTupleKey] = (),
        deletes: Sequence[FgaTupleKey] = (),
    ) -> None:
        """Write and/or delete tuples idempotently in <= 100-item chunks."""
        _require_ulid(authorization_model_id, field_name="authorization_model_id")
        unique_writes = list(dict.fromkeys(writes))
        unique_deletes = list(dict.fromkeys(deletes))
        for key in (*unique_writes, *unique_deletes):
            _assert_matching_tenant_prefix(key)

        for offset in range(0, len(unique_writes), MAX_TUPLES_PER_WRITE):
            batch = unique_writes[offset : offset + MAX_TUPLES_PER_WRITE]
            await self._write_batch_idempotent(
                store_id=store_id,
                authorization_model_id=authorization_model_id,
                batch=batch,
            )

        for offset in range(0, len(unique_deletes), MAX_TUPLES_PER_WRITE):
            batch = unique_deletes[offset : offset + MAX_TUPLES_PER_WRITE]
            await self._delete_batch_idempotent(
                store_id=store_id,
                authorization_model_id=authorization_model_id,
                batch=batch,
            )

    async def _write_batch_idempotent(
        self,
        *,
        store_id: str,
        authorization_model_id: str,
        batch: Sequence[FgaTupleKey],
    ) -> None:
        try:
            await self._request_json(
                "POST",
                self._store_path(store_id, "/write"),
                json_body={
                    "authorization_model_id": authorization_model_id,
                    "writes": {
                        "tuple_keys": [tk.to_dict() for tk in batch],
                        "on_duplicate": "ignore",
                    },
                },
            )
        except OpenFgaError as exc:
            err_lower = str(exc).lower()
            if "already exists" not in err_lower and "on_duplicate" not in err_lower:
                raise
            for tk in batch:
                try:
                    await self._request_json(
                        "POST",
                        self._store_path(store_id, "/write"),
                        json_body={
                            "authorization_model_id": authorization_model_id,
                            "writes": {"tuple_keys": [tk.to_dict()]},
                        },
                    )
                except OpenFgaError as item_exc:
                    if "already exists" not in str(item_exc).lower():
                        raise

    async def _delete_batch_idempotent(
        self,
        *,
        store_id: str,
        authorization_model_id: str,
        batch: Sequence[FgaTupleKey],
    ) -> None:
        try:
            await self._request_json(
                "POST",
                self._store_path(store_id, "/write"),
                json_body={
                    "authorization_model_id": authorization_model_id,
                    "deletes": {
                        "tuple_keys": [tk.to_dict() for tk in batch],
                        "on_missing": "ignore",
                    },
                },
            )
        except OpenFgaError as exc:
            err_lower = str(exc).lower()
            if "does not exist" not in err_lower and "on_missing" not in err_lower:
                raise
            for tk in batch:
                try:
                    await self._request_json(
                        "POST",
                        self._store_path(store_id, "/write"),
                        json_body={
                            "authorization_model_id": authorization_model_id,
                            "deletes": {"tuple_keys": [tk.to_dict()]},
                        },
                    )
                except OpenFgaError as item_exc:
                    if "does not exist" not in str(item_exc).lower():
                        raise

    async def read_tuples(
        self,
        *,
        store_id: str,
        tuple_key_filter: dict[str, str],
    ) -> list[FgaTupleKey]:
        """Paginate POST /stores/{id}/read for a partial tuple_key filter."""
        collected: list[FgaTupleKey] = []
        continuation_token: str | None = None
        while True:
            body: dict[str, Any] = {
                "tuple_key": tuple_key_filter,
                "page_size": 100,
            }
            if continuation_token:
                body["continuation_token"] = continuation_token
            data = await self._request_json(
                "POST",
                self._store_path(store_id, "/read"),
                json_body=body,
            )
            raw_tuples = data.get("tuples", [])
            if isinstance(raw_tuples, list):
                for entry in raw_tuples:
                    if not isinstance(entry, dict):
                        continue
                    key = entry.get("key")
                    if (
                        isinstance(key, dict)
                        and isinstance(key.get("user"), str)
                        and isinstance(key.get("relation"), str)
                        and isinstance(key.get("object"), str)
                    ):
                        collected.append(
                            FgaTupleKey(
                                user=key["user"],
                                relation=key["relation"],
                                object=key["object"],
                            )
                        )
            next_tok = data.get("continuation_token")
            if not isinstance(next_tok, str) or not next_tok:
                break
            continuation_token = next_tok
        return collected

    async def delete_document_tuples(
        self,
        *,
        store_id: str,
        authorization_model_id: str,
        tenant_id: UUID,
        document_id: UUID,
    ) -> int:
        """Delete all tuples pointing to or inheriting from document:<tid>:<did> idempotently."""
        checked_tid = require_non_nil_uuid(tenant_id, field_name="tenant_id")
        checked_did = require_non_nil_uuid(document_id, field_name="document_id")
        doc_obj = format_document_object(checked_tid, checked_did)

        # 1. All tuples where object == document:<tid>:<did>
        object_tuples = await self.read_tuples(
            store_id=store_id,
            tuple_key_filter={"object": doc_obj},
        )
        # 2. Any child-document parent links where user == document:<tid>:<did>
        parent_link_tuples = await self.read_tuples(
            store_id=store_id,
            tuple_key_filter={"user": doc_obj, "object": "document:"},
        )

        to_delete = list(dict.fromkeys([*object_tuples, *parent_link_tuples]))
        if not to_delete:
            return 0

        await self.write_tuples(
            store_id=store_id,
            authorization_model_id=authorization_model_id,
            deletes=to_delete,
        )
        return len(to_delete)
