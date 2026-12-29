"""Strictly tenant- and user-scoped Redis session memory with atomic Lua ownership checks."""

from __future__ import annotations

import hashlib
import json
import logging
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from types import TracebackType
from typing import Any, Protocol, cast
from uuid import UUID, uuid4

from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import exists, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.authz.service import OpenFgaAuthorizer
from backend.app.core.config import (
    REDIS_KEY_PREFIX_PATTERN,
    RedisSettings,
    get_redis_settings,
)
from backend.app.db.models import AuditLog, Document, DocumentTombstone
from backend.app.db.session import tenant_scoped_session
from backend.app.memory.pii_redactor import redact_query_pii
from backend.app.security.context import NIL_UUID, TenantContext

logger = logging.getLogger(__name__)

_HEX_32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_SESSION_MEMORY_SCHEMA = "sentinel_session_memory_v1"
_MAX_TURN_CHARS = 1024

# KEYS[1] = owner_key, KEYS[2] = turns_key; ARGV[1] = expected user_hex
_LUA_LOAD_SESSION = """
local owner = redis.call("GET", KEYS[1])
if owner and owner ~= ARGV[1] then
    return {"ERR_OWNER_MISMATCH", ""}
end
local payload = redis.call("GET", KEYS[2])
if not payload then
    return {"OK", ""}
end
return {"OK", payload}
"""

# KEYS[1] = owner_key, KEYS[2] = turns_key; ARGV[1] = user_hex, ARGV[2] = json, ARGV[3] = ttl
_LUA_WRITE_SESSION = """
local owner = redis.call("GET", KEYS[1])
if owner and owner ~= ARGV[1] then
    return "ERR_OWNER_MISMATCH"
end
local ttl = tonumber(ARGV[3])
redis.call("SET", KEYS[1], ARGV[1], "EX", ttl)
redis.call("SET", KEYS[2], ARGV[2], "EX", ttl)
return "OK"
"""


# KEYS[1] = owner_key, KEYS[2] = turns_key; ARGV[1] = user_hex
_LUA_DELETE_SESSION = """
local owner = redis.call("GET", KEYS[1])
if owner and owner ~= ARGV[1] then
    return "ERR_OWNER_MISMATCH"
end
redis.call("DEL", KEYS[1], KEYS[2])
return "OK"
"""


class _RedisEvalClient(Protocol):
    """Typed protocol adapter for redis.asyncio EVAL scripting."""

    async def eval(self, script: str, numkeys: int, *keys_and_args: str | bytes) -> Any: ...


class SessionOwnershipError(PermissionError):
    """Raised when an intra-tenant caller attempts to read or write another user's session_id."""


@dataclass(frozen=True, slots=True)
class ConversationTurn:
    """Single PII-scrubbed multi-turn Q&A exchange bound to authorized live document IDs."""

    turn_index: int
    redacted_query: str
    scrubbed_answer: str
    cited_document_ids: tuple[UUID, ...]
    created_at: str


def _validate_session_id(session_id: object) -> UUID:
    if not isinstance(session_id, UUID):
        msg = f"session_id must be a UUID instance, got {type(session_id).__name__}."
        raise TypeError(msg)
    if session_id == NIL_UUID:
        raise ValueError("Nil session_id is forbidden.")
    return session_id


def _derive_pure_hex_keys(
    *,
    key_prefix: str,
    actor: TenantContext,
    session_id: UUID,
) -> tuple[str, str, str]:
    if not isinstance(actor, TenantContext):
        raise TypeError("actor must be a verified TenantContext instance.")
    checked_sid = _validate_session_id(session_id)
    tenant_hex = actor.tenant_id.hex
    session_hex = checked_sid.hex
    user_hex = hashlib.sha256(actor.user_id.encode("utf-8")).hexdigest()
    if (
        _HEX_32_RE.fullmatch(tenant_hex) is None
        or _HEX_32_RE.fullmatch(session_hex) is None
        or _HEX_64_RE.fullmatch(user_hex) is None
    ):
        raise ValueError("Failed to derive pure-hex Redis session memory keys.")
    cluster_tag = f"{{{tenant_hex}:{session_hex}}}"
    owner_key = f"{key_prefix}owner:{cluster_tag}"
    turns_key = f"{key_prefix}turns:{cluster_tag}:{user_hex}"
    return owner_key, turns_key, user_hex


def _decode_redis_str(raw: object) -> str:
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw) if raw is not None else ""


class SessionMemoryStore:
    """Pure-hex tenant/user/session Redis memory store with 0-ms OpenFGA revocation filtering."""

    def __init__(
        self,
        *,
        client: Redis,
        authorizer: OpenFgaAuthorizer | None = None,
        key_prefix: str = "sentinel:sessmem:v1:",
        ttl_seconds: int = 1800,
        max_turns: int = 6,
        owns_client: bool = False,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        allow_missing_authorizer_for_tests: bool = False,
    ) -> None:
        cleaned_prefix = key_prefix.strip()
        if REDIS_KEY_PREFIX_PATTERN.fullmatch(cleaned_prefix) is None:
            msg = f"Invalid session memory key_prefix: {key_prefix!r}"
            raise ValueError(msg)
        if isinstance(ttl_seconds, bool) or not (60 <= ttl_seconds <= 86400):
            raise ValueError("ttl_seconds must be an integer between 60 and 86400.")
        if isinstance(max_turns, bool) or not (1 <= max_turns <= 20):
            raise ValueError("max_turns must be an integer between 1 and 20.")

        self._client = client
        self._authorizer = authorizer
        self._key_prefix = cleaned_prefix if cleaned_prefix.endswith(":") else f"{cleaned_prefix}:"
        self._ttl_seconds = ttl_seconds
        self._max_turns = max_turns
        self._owns_client = owns_client
        self._session_factory = session_factory
        self._allow_missing_authorizer_for_tests = bool(allow_missing_authorizer_for_tests)

    @classmethod
    def from_settings(
        cls,
        settings: RedisSettings | None = None,
        *,
        authorizer: OpenFgaAuthorizer | None = None,
        key_prefix_override: str | None = None,
        ttl_seconds_override: int | None = None,
        max_turns_override: int | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> SessionMemoryStore:
        """Construct SessionMemoryStore enforcing identical rediss:// TLS rules as SemanticCache."""
        active = settings or get_redis_settings()
        timeout = active.redis_cache_timeout_seconds
        raw_url = active.redis_url.get_secret_value()
        tls_kwargs: dict[str, Any] = {}
        if raw_url.startswith("rediss://"):
            tls_kwargs = {"ssl_cert_reqs": "required", "ssl_check_hostname": True}
        client = Redis.from_url(
            raw_url,
            decode_responses=False,
            socket_timeout=timeout,
            socket_connect_timeout=timeout,
            health_check_interval=30,
            **tls_kwargs,
        )
        return cls(
            client=client,
            authorizer=authorizer,
            key_prefix=key_prefix_override or active.redis_session_key_prefix,
            ttl_seconds=(
                ttl_seconds_override
                if ttl_seconds_override is not None
                else active.redis_session_ttl_seconds
            ),
            max_turns=(
                max_turns_override
                if max_turns_override is not None
                else active.redis_session_max_turns
            ),
            owns_client=True,
            session_factory=session_factory,
        )

    @property
    def key_prefix(self) -> str:
        """Configured Redis session memory key prefix."""
        return self._key_prefix

    @property
    def client(self) -> Redis:
        """Underlying async Redis client."""
        return self._client

    async def aclose(self) -> None:
        """Close owned async Redis connection pool cleanly."""
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> SessionMemoryStore:
        return self

    async def __aexit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc: BaseException | None,
        _tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def _record_ownership_denial(
        self,
        *,
        actor: TenantContext,
        session_id: UUID,
        operation: str,
        ip_address: str | None,
    ) -> None:
        try:
            async with tenant_scoped_session(
                tenant_id=actor.tenant_id,
                session_factory=self._session_factory,
            ) as audit_session:
                audit_session.add(
                    AuditLog(
                        tenant_id=actor.tenant_id,
                        id=uuid4(),
                        actor_id=actor.user_id,
                        action="session.memory.deny",
                        document_id=None,
                        ip_address=ip_address,
                        details_json={
                            "decision": "deny",
                            "operation": operation,
                            "reason": "session_owner_mismatch",
                            "session_id": str(session_id),
                        },
                    )
                )
        except Exception as exc:
            logger.warning("Session ownership denial audit write failed (%s).", type(exc).__name__)

    async def _filter_live_authorized_turns(
        self,
        *,
        actor: TenantContext,
        turns: Sequence[ConversationTurn],
    ) -> tuple[ConversationTurn, ...]:
        if not turns:
            return ()
        referenced_ids = list(
            dict.fromkeys(doc_id for turn in turns for doc_id in turn.cited_document_ids)
        )
        if not referenced_ids:
            return ()

        allowed_ids: set[UUID]
        if self._authorizer is not None:
            authz_outcome = await self._authorizer.filter_authorized_documents(
                tenant_id=actor.tenant_id,
                user_id=actor.user_id,
                document_ids=referenced_ids,
                relation="viewer",
            )
            allowed_ids = set(authz_outcome.allowed_document_ids)
        elif self._allow_missing_authorizer_for_tests:
            allowed_ids = set(referenced_ids)
        else:
            logger.warning(
                "SessionMemoryStore authorizer is unconfigured; failing closed on turn load."
            )
            return ()

        if not allowed_ids:
            return ()

        tombstone_exists = exists(
            select(1).where(
                DocumentTombstone.tenant_id == Document.tenant_id,
                DocumentTombstone.document_id == Document.id,
            )
        )
        async with tenant_scoped_session(
            tenant_id=actor.tenant_id,
            session_factory=self._session_factory,
        ) as session:
            stmt = select(Document.id).where(
                Document.tenant_id == actor.tenant_id,
                Document.id.in_(tuple(allowed_ids)),
                Document.status == "ready",
                Document.active_version_id.is_not(None),
                ~tombstone_exists,
            )
            live_ready_ids = set((await session.scalars(stmt)).all())

        surviving: list[ConversationTurn] = []
        for turn in turns:
            if turn.cited_document_ids and all(
                doc_id in live_ready_ids for doc_id in turn.cited_document_ids
            ):
                surviving.append(turn)
        return tuple(surviving)

    def _parse_verified_turns(
        self,
        raw_payload: str,
        *,
        actor: TenantContext,
        session_id: UUID,
    ) -> tuple[ConversationTurn, ...]:
        if not raw_payload:
            return ()
        try:
            decoded = json.loads(raw_payload)
        except json.JSONDecodeError:
            return ()
        if not isinstance(decoded, Mapping):
            return ()
        if (
            decoded.get("schema") != _SESSION_MEMORY_SCHEMA
            or decoded.get("tenant_id") != str(actor.tenant_id)
            or decoded.get("user_id") != actor.user_id
            or decoded.get("session_id") != str(session_id)
        ):
            logger.warning("Session memory envelope identity mismatch; discarding payload.")
            return ()

        raw_turns = decoded.get("turns")
        if not isinstance(raw_turns, list):
            return ()

        turns: list[ConversationTurn] = []
        for item in raw_turns[-self._max_turns :]:
            if not isinstance(item, Mapping):
                continue
            t_idx = item.get("turn_index")
            r_query = item.get("redacted_query")
            s_ans = item.get("scrubbed_answer")
            raw_docs = item.get("cited_document_ids")
            created = item.get("created_at")
            if (
                isinstance(t_idx, bool)
                or not isinstance(t_idx, int)
                or t_idx < 1
                or not isinstance(r_query, str)
                or not isinstance(s_ans, str)
                or not isinstance(raw_docs, list)
                or not raw_docs
                or not isinstance(created, str)
            ):
                continue
            doc_uuids: list[UUID] = []
            valid_docs = True
            for raw_did in raw_docs:
                try:
                    parsed_did = UUID(str(raw_did))
                except (TypeError, ValueError):
                    valid_docs = False
                    break
                if parsed_did == NIL_UUID:
                    valid_docs = False
                    break
                doc_uuids.append(parsed_did)
            if not valid_docs or not doc_uuids:
                continue
            turns.append(
                ConversationTurn(
                    turn_index=t_idx,
                    redacted_query=r_query[:_MAX_TURN_CHARS],
                    scrubbed_answer=s_ans[:_MAX_TURN_CHARS],
                    cited_document_ids=tuple(doc_uuids),
                    created_at=created,
                )
            )
        return tuple(turns)

    async def load_turns(
        self,
        *,
        actor: TenantContext,
        session_id: UUID,
        ip_address: str | None = None,
    ) -> tuple[ConversationTurn, ...]:
        """Load ownership-verified, PII-free, live-ACL-filtered session turns."""
        owner_key, turns_key, user_hex = _derive_pure_hex_keys(
            key_prefix=self._key_prefix,
            actor=actor,
            session_id=session_id,
        )
        if self._authorizer is None and not self._allow_missing_authorizer_for_tests:
            logger.warning(
                "SessionMemoryStore.load_turns called with authorizer=None; failing closed."
            )
            return ()
        eval_client = cast(_RedisEvalClient, self._client)
        try:
            raw_res = await eval_client.eval(_LUA_LOAD_SESSION, 2, owner_key, turns_key, user_hex)
        except RedisError as exc:
            logger.warning("Redis session memory load degraded (%s).", type(exc).__name__)
            return ()

        if not isinstance(raw_res, list) or len(raw_res) != 2:
            return ()
        status_code = _decode_redis_str(raw_res[0])
        if status_code == "ERR_OWNER_MISMATCH":
            await self._record_ownership_denial(
                actor=actor,
                session_id=session_id,
                operation="read",
                ip_address=ip_address,
            )
            raise SessionOwnershipError(
                "Caller is not authorized to access the requested conversation session."
            )

        raw_json = _decode_redis_str(raw_res[1])
        parsed_turns = self._parse_verified_turns(raw_json, actor=actor, session_id=session_id)
        return await self._filter_live_authorized_turns(actor=actor, turns=parsed_turns)

    async def append_turn(
        self,
        *,
        actor: TenantContext,
        session_id: UUID,
        raw_query: str,
        scrubbed_answer: str,
        cited_document_ids: Sequence[UUID],
        ip_address: str | None = None,
    ) -> ConversationTurn | None:
        """Scrub raw query PII, verify ownership atomically, and append a grounded turn."""
        owner_key, turns_key, user_hex = _derive_pure_hex_keys(
            key_prefix=self._key_prefix,
            actor=actor,
            session_id=session_id,
        )
        valid_doc_ids = tuple(
            dict.fromkeys(
                did for did in cited_document_ids if isinstance(did, UUID) and did != NIL_UUID
            )
        )
        if not valid_doc_ids or not scrubbed_answer.strip():
            return None

        redacted_query = redact_query_pii(raw_query.strip())[:_MAX_TURN_CHARS]
        bounded_answer = redact_query_pii(scrubbed_answer.strip())[:_MAX_TURN_CHARS]
        if not redacted_query or not bounded_answer:
            return None

        eval_client = cast(_RedisEvalClient, self._client)
        try:
            raw_existing = await eval_client.eval(
                _LUA_LOAD_SESSION,
                2,
                owner_key,
                turns_key,
                user_hex,
            )
        except RedisError as exc:
            logger.warning("Redis session memory pre-append read failed (%s).", type(exc).__name__)
            return None

        if isinstance(raw_existing, list) and len(raw_existing) == 2:
            if _decode_redis_str(raw_existing[0]) == "ERR_OWNER_MISMATCH":
                await self._record_ownership_denial(
                    actor=actor,
                    session_id=session_id,
                    operation="write",
                    ip_address=ip_address,
                )
                raise SessionOwnershipError(
                    "Caller is not authorized to modify the requested conversation session."
                )
            prior = list(
                self._parse_verified_turns(
                    _decode_redis_str(raw_existing[1]),
                    actor=actor,
                    session_id=session_id,
                )
            )
        else:
            prior = []

        next_idx = (prior[-1].turn_index + 1) if prior else 1
        new_turn = ConversationTurn(
            turn_index=next_idx,
            redacted_query=redacted_query,
            scrubbed_answer=bounded_answer,
            cited_document_ids=valid_doc_ids,
            created_at=datetime.now(tz=UTC).isoformat(),
        )
        retained = [*prior, new_turn][-self._max_turns :]
        envelope = {
            "schema": _SESSION_MEMORY_SCHEMA,
            "session_id": str(session_id),
            "tenant_id": str(actor.tenant_id),
            "turns": [
                {
                    "cited_document_ids": [str(did) for did in t.cited_document_ids],
                    "created_at": t.created_at,
                    "redacted_query": t.redacted_query,
                    "scrubbed_answer": t.scrubbed_answer,
                    "turn_index": t.turn_index,
                }
                for t in retained
            ],
            "user_id": actor.user_id,
        }
        encoded = json.dumps(envelope, separators=(",", ":"), sort_keys=True)

        try:
            write_res = await eval_client.eval(
                _LUA_WRITE_SESSION,
                2,
                owner_key,
                turns_key,
                user_hex,
                encoded,
                str(self._ttl_seconds),
            )
        except RedisError as exc:
            logger.warning("Redis session memory write degraded (%s).", type(exc).__name__)
            return None

        if _decode_redis_str(write_res) == "ERR_OWNER_MISMATCH":
            await self._record_ownership_denial(
                actor=actor,
                session_id=session_id,
                operation="write",
                ip_address=ip_address,
            )
            raise SessionOwnershipError(
                "Caller is not authorized to modify the requested conversation session."
            )
        return new_turn

    async def delete_session(
        self,
        *,
        actor: TenantContext,
        session_id: UUID,
    ) -> bool:
        """Delete a caller-owned session's Redis keys atomically; ignore Redis outages."""
        owner_key, turns_key, user_hex = _derive_pure_hex_keys(
            key_prefix=self._key_prefix,
            actor=actor,
            session_id=session_id,
        )
        eval_client = cast(_RedisEvalClient, self._client)
        try:
            res = await eval_client.eval(_LUA_DELETE_SESSION, 2, owner_key, turns_key, user_hex)
            return _decode_redis_str(res) == "OK"
        except RedisError as exc:
            logger.warning("Redis session memory delete degraded (%s).", type(exc).__name__)
            return False

    async def drop_keys_by_prefix(self) -> int:
        """Delete all Redis keys under this store's prefix (used in isolated canary teardowns)."""
        pattern = f"{self._key_prefix}*"
        deleted = 0
        cursor = 0
        while True:
            raw_cursor, keys = await self._client.scan(cursor=cursor, match=pattern, count=200)
            if keys:
                deleted += int(await self._client.delete(*keys))
            cursor = int(raw_cursor)
            if cursor == 0:
                break
        return deleted
