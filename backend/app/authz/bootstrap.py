"""Idempotent OpenFGA store and schema 1.1 authorization model bootstrap & CLI."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass

from backend.app.authz.model_manifest import (
    OPENFGA_AUTHORIZATION_MODEL_JSON,
    OPENFGA_SCHEMA_VERSION,
    compute_model_sha256,
)
from backend.app.authz.openfga import OpenFgaClient, OpenFgaError
from backend.app.core.config import OpenFgaSettings, get_openfga_settings


@dataclass(frozen=True, slots=True)
class OpenFgaStoreBinding:
    """Resolved immutable (store_id, authorization_model_id) ULID pair (event-loop agnostic)."""

    store_id: str
    authorization_model_id: str


_BINDING_CACHE: dict[tuple[str, str, str | None, str | None], OpenFgaStoreBinding] = {}


_BINDING_CACHE_MAX_ENTRIES = 64


def _cache_binding(
    key: tuple[str, str, str | None, str | None], binding: OpenFgaStoreBinding
) -> None:
    """Insert binding, evicting oldest entries so the cache stays bounded."""
    _BINDING_CACHE.pop(key, None)
    while len(_BINDING_CACHE) >= _BINDING_CACHE_MAX_ENTRIES:
        _BINDING_CACHE.pop(next(iter(_BINDING_CACHE)))
    _BINDING_CACHE[key] = binding


def clear_openfga_binding_cache() -> None:
    """Clear in-process (store_id, authorization_model_id) string cache (used by tests)."""
    _BINDING_CACHE.clear()


async def ensure_openfga_store_and_model(
    client: OpenFgaClient,
    *,
    settings: OpenFgaSettings | None = None,
    store_name_override: str | None = None,
    use_cache: bool = True,
) -> OpenFgaStoreBinding:
    """Verify pinned ULIDs in staging/prod or idempotently bootstrap store & model in local/test."""
    active = settings or get_openfga_settings()
    target_store_name = store_name_override or active.openfga_store_name
    cache_key = (
        active.openfga_api_url,
        target_store_name,
        active.openfga_store_id if store_name_override is None else None,
        active.openfga_model_id if store_name_override is None else None,
    )
    if use_cache and cache_key in _BINDING_CACHE:
        return _BINDING_CACHE[cache_key]

    expected_digest = compute_model_sha256(OPENFGA_AUTHORIZATION_MODEL_JSON)

    if store_name_override is None and (
        active.openfga_store_id is not None and active.openfga_model_id is not None
    ):
        store_meta = await client.get_store(active.openfga_store_id)
        if store_meta.get("id") != active.openfga_store_id:
            raise OpenFgaError("OpenFGA store_id verification mismatch.")
        remote_model = await client.get_authorization_model(
            active.openfga_store_id,
            active.openfga_model_id,
        )
        if remote_model.get("schema_version") != OPENFGA_SCHEMA_VERSION:
            msg = (
                f"Pinned OpenFGA model {active.openfga_model_id} has schema_version "
                f"{remote_model.get('schema_version')!r}, expected {OPENFGA_SCHEMA_VERSION!r}."
            )
            raise OpenFgaError(msg)
        if compute_model_sha256(remote_model) != expected_digest:
            msg = (
                f"Pinned OpenFGA model {active.openfga_model_id} type definitions drifted "
                "from canonical Sentinel schema 1.1 manifest."
            )
            raise OpenFgaError(msg)
        binding = OpenFgaStoreBinding(
            store_id=active.openfga_store_id,
            authorization_model_id=active.openfga_model_id,
        )
        if use_cache:
            _cache_binding(cache_key, binding)
        return binding

    if active.environment in {"staging", "production"} and store_name_override is None:
        raise OpenFgaError(
            "Auto-bootstrap is disabled in staging/production; pin OPENFGA_STORE_ID and "
            "OPENFGA_MODEL_ID."
        )

    existing_stores = await client.list_stores()
    matched_store_id: str | None = None
    for store in existing_stores:
        if store.get("name") == target_store_name and isinstance(store.get("id"), str):
            matched_store_id = store["id"]
            break

    store_id = (
        matched_store_id
        if matched_store_id is not None
        else await client.create_store(target_store_name)
    )

    recent_models = await client.list_authorization_models(store_id, page_size=1)
    model_id: str | None = None
    if recent_models:
        latest = recent_models[0]
        latest_id = latest.get("id")
        if (
            isinstance(latest_id, str)
            and latest.get("schema_version") == OPENFGA_SCHEMA_VERSION
            and compute_model_sha256(latest) == expected_digest
        ):
            model_id = latest_id

    if model_id is None:
        model_id = await client.write_authorization_model(
            store_id,
            OPENFGA_AUTHORIZATION_MODEL_JSON,
        )

    binding = OpenFgaStoreBinding(
        store_id=store_id,
        authorization_model_id=model_id,
    )
    if use_cache:
        _cache_binding(cache_key, binding)
    return binding


async def _cli_main() -> None:
    settings = get_openfga_settings()
    async with OpenFgaClient.from_settings(settings) as client:
        binding = await ensure_openfga_store_and_model(
            client,
            settings=settings,
            use_cache=False,
        )
    print(
        json.dumps(
            {
                "store_name": settings.openfga_store_name,
                "store_id": binding.store_id,
                "authorization_model_id": binding.authorization_model_id,
                "schema_version": OPENFGA_SCHEMA_VERSION,
            }
        )
    )


if __name__ == "__main__":
    asyncio.run(_cli_main())
