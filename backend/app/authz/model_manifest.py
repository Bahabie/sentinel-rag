"""Canonical OpenFGA schema 1.1 model definition, DSL compiler, and SHA-256 digest helper."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

OPENFGA_SCHEMA_VERSION = "1.1"

_REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_MODEL_FGA_PATH = _REPO_ROOT / "deploy" / "openfga" / "model.fga"

_TYPE_HEADER_RE = re.compile(r"^type\s+([a-z][a-z0-9_]*)$")
_DEFINE_RE = re.compile(r"^define\s+([a-z][a-z0-9_]*)\s*:\s*(.+)$")
_DIRECT_BRACKET_RE = re.compile(r"^\[([^\]]+)\]$")
_FROM_RE = re.compile(r"^([a-z][a-z0-9_]*)\s+from\s+([a-z][a-z0-9_]*)$")
_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]*$")


def _parse_direct_types(inner: str) -> list[dict[str, Any]]:
    refs: list[dict[str, Any]] = []
    for raw_item in inner.split(","):
        token = raw_item.strip()
        if not token:
            raise ValueError("Empty type reference in direct assignment bracket.")
        if "*" in token:
            msg = f"Wildcard public access ({token!r}) is forbidden in Sentinel OpenFGA models."
            raise ValueError(msg)
        if "#" in token:
            type_name, rel_name = token.split("#", 1)
            if _IDENT_RE.fullmatch(type_name) is None or _IDENT_RE.fullmatch(rel_name) is None:
                msg = f"Invalid userset reference {token!r}."
                raise ValueError(msg)
            refs.append({"type": type_name, "relation": rel_name})
        else:
            if _IDENT_RE.fullmatch(token) is None:
                msg = f"Invalid direct type reference {token!r}."
                raise ValueError(msg)
            refs.append({"type": token})
    return refs


def _split_top_level_or(expr: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    tokens = re.split(r"(\s+or\s+)", expr)
    for tok in tokens:
        if tok.strip() == "or" and tok.startswith(" ") and tok.endswith(" ") and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
            continue
        depth += tok.count("[") - tok.count("]")
        buf.append(tok)
    if buf:
        parts.append("".join(buf).strip())
    return [p for p in parts if p]


def compile_fga_dsl_to_json(dsl_text: str) -> dict[str, Any]:
    """Compile Sentinel's OpenFGA schema 1.1 DSL subset into canonical OpenFGA JSON AST."""
    lines = [
        raw.strip()
        for raw in dsl_text.splitlines()
        if raw.strip() and not raw.strip().startswith("#")
    ]
    if len(lines) < 3 or lines[0] != "model" or lines[1] != "schema 1.1":
        raise ValueError("OpenFGA DSL must begin with 'model' and 'schema 1.1'.")

    type_defs: list[dict[str, Any]] = []
    current_type: dict[str, Any] | None = None

    for line in lines[2:]:
        type_match = _TYPE_HEADER_RE.fullmatch(line)
        if type_match is not None:
            current_type = {
                "type": type_match.group(1),
                "relations": {},
                "metadata": None,
            }
            type_defs.append(current_type)
            continue

        if line == "relations":
            if current_type is None:
                raise ValueError("Unexpected 'relations' keyword before 'type' declaration.")
            continue

        def_match = _DEFINE_RE.fullmatch(line)
        if def_match is None or current_type is None:
            msg = f"Unsupported or malformed OpenFGA DSL statement: {line!r}."
            raise ValueError(msg)

        rel_name = def_match.group(1)
        rhs_expr = def_match.group(2).strip()
        or_terms = _split_top_level_or(rhs_expr)

        children: list[dict[str, Any]] = []
        direct_types: list[dict[str, Any]] = []

        for term in or_terms:
            bracket_match = _DIRECT_BRACKET_RE.fullmatch(term)
            if bracket_match is not None:
                direct_types.extend(_parse_direct_types(bracket_match.group(1)))
                children.append({"this": {}})
                continue

            from_match = _FROM_RE.fullmatch(term)
            if from_match is not None:
                children.append(
                    {
                        "tupleToUserset": {
                            "tupleset": {"relation": from_match.group(2)},
                            "computedUserset": {"relation": from_match.group(1)},
                        }
                    }
                )
                continue

            if _IDENT_RE.fullmatch(term) is not None:
                children.append({"computedUserset": {"relation": term}})
                continue

            msg = f"Unsupported relation expression term {term!r} in relation {rel_name!r}."
            raise ValueError(msg)

        rel_ast = children[0] if len(children) == 1 else {"union": {"child": children}}
        current_type["relations"][rel_name] = rel_ast

        if current_type["metadata"] is None:
            current_type["metadata"] = {"relations": {}}
        current_type["metadata"]["relations"][rel_name] = {
            "directly_related_user_types": direct_types,
        }

    return {
        "schema_version": OPENFGA_SCHEMA_VERSION,
        "type_definitions": type_defs,
    }


OPENFGA_AUTHORIZATION_MODEL_JSON: dict[str, Any] = {
    "schema_version": "1.1",
    "type_definitions": [
        {
            "type": "user",
            "relations": {},
            "metadata": None,
        },
        {
            "type": "tenant",
            "relations": {
                "admin": {"this": {}},
                "member": {
                    "union": {
                        "child": [
                            {"this": {}},
                            {"computedUserset": {"relation": "admin"}},
                        ]
                    }
                },
            },
            "metadata": {
                "relations": {
                    "admin": {"directly_related_user_types": [{"type": "user"}]},
                    "member": {"directly_related_user_types": [{"type": "user"}]},
                }
            },
        },
        {
            "type": "group",
            "relations": {
                "tenant": {"this": {}},
                "member": {"this": {}},
            },
            "metadata": {
                "relations": {
                    "tenant": {"directly_related_user_types": [{"type": "tenant"}]},
                    "member": {
                        "directly_related_user_types": [
                            {"type": "user"},
                            {"type": "group", "relation": "member"},
                        ]
                    },
                }
            },
        },
        {
            "type": "folder",
            "relations": {
                "tenant": {"this": {}},
                "parent": {"this": {}},
                "owner": {"this": {}},
                "editor": {
                    "union": {
                        "child": [
                            {"this": {}},
                            {"computedUserset": {"relation": "owner"}},
                            {
                                "tupleToUserset": {
                                    "tupleset": {"relation": "parent"},
                                    "computedUserset": {"relation": "editor"},
                                }
                            },
                        ]
                    }
                },
                "viewer": {
                    "union": {
                        "child": [
                            {"this": {}},
                            {"computedUserset": {"relation": "editor"}},
                            {
                                "tupleToUserset": {
                                    "tupleset": {"relation": "parent"},
                                    "computedUserset": {"relation": "viewer"},
                                }
                            },
                            {
                                "tupleToUserset": {
                                    "tupleset": {"relation": "tenant"},
                                    "computedUserset": {"relation": "admin"},
                                }
                            },
                        ]
                    }
                },
            },
            "metadata": {
                "relations": {
                    "tenant": {"directly_related_user_types": [{"type": "tenant"}]},
                    "parent": {"directly_related_user_types": [{"type": "folder"}]},
                    "owner": {
                        "directly_related_user_types": [
                            {"type": "user"},
                            {"type": "group", "relation": "member"},
                        ]
                    },
                    "editor": {
                        "directly_related_user_types": [
                            {"type": "user"},
                            {"type": "group", "relation": "member"},
                        ]
                    },
                    "viewer": {
                        "directly_related_user_types": [
                            {"type": "user"},
                            {"type": "group", "relation": "member"},
                        ]
                    },
                }
            },
        },
        {
            "type": "document",
            "relations": {
                "tenant": {"this": {}},
                "parent": {"this": {}},
                "owner": {"this": {}},
                "editor": {
                    "union": {
                        "child": [
                            {"this": {}},
                            {"computedUserset": {"relation": "owner"}},
                            {
                                "tupleToUserset": {
                                    "tupleset": {"relation": "parent"},
                                    "computedUserset": {"relation": "editor"},
                                }
                            },
                        ]
                    }
                },
                "viewer": {
                    "union": {
                        "child": [
                            {"this": {}},
                            {"computedUserset": {"relation": "editor"}},
                            {
                                "tupleToUserset": {
                                    "tupleset": {"relation": "parent"},
                                    "computedUserset": {"relation": "viewer"},
                                }
                            },
                            {
                                "tupleToUserset": {
                                    "tupleset": {"relation": "tenant"},
                                    "computedUserset": {"relation": "admin"},
                                }
                            },
                        ]
                    }
                },
            },
            "metadata": {
                "relations": {
                    "tenant": {"directly_related_user_types": [{"type": "tenant"}]},
                    "parent": {
                        "directly_related_user_types": [
                            {"type": "folder"},
                            {"type": "document"},
                        ]
                    },
                    "owner": {
                        "directly_related_user_types": [
                            {"type": "user"},
                            {"type": "group", "relation": "member"},
                        ]
                    },
                    "editor": {
                        "directly_related_user_types": [
                            {"type": "user"},
                            {"type": "group", "relation": "member"},
                        ]
                    },
                    "viewer": {
                        "directly_related_user_types": [
                            {"type": "user"},
                            {"type": "group", "relation": "member"},
                        ]
                    },
                }
            },
        },
    ],
}


def _strip_empty_protobuf_fields(node: Any) -> Any:
    """Recursively strip default empty Protobuf 'object': '' fields emitted by OpenFGA REST."""
    if isinstance(node, dict):
        return {
            str(k): _strip_empty_protobuf_fields(v)
            for k, v in node.items()
            if not (k == "object" and v == "")
        }
    if isinstance(node, list):
        return [_strip_empty_protobuf_fields(item) for item in node]
    return node


def normalize_model_for_digest(model_payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize OpenFGA model JSON (stripping server-assigned id/source_info) for comparison."""
    normalized_types: list[dict[str, Any]] = []
    raw_types = model_payload.get("type_definitions", [])
    if not isinstance(raw_types, list):
        raise ValueError("OpenFGA model payload missing 'type_definitions' list.")

    for td in raw_types:
        if not isinstance(td, dict):
            continue
        raw_relations = _strip_empty_protobuf_fields(td.get("relations") or {})
        raw_meta = td.get("metadata")
        clean_meta_rels: dict[str, Any] = {}
        if isinstance(raw_meta, dict) and isinstance(raw_meta.get("relations"), dict):
            for rel_key, rel_meta in sorted(raw_meta["relations"].items()):
                direct_list = (
                    rel_meta.get("directly_related_user_types", [])
                    if isinstance(rel_meta, dict)
                    else []
                )
                clean_direct = [
                    {
                        "type": item["type"],
                        **({"relation": item["relation"]} if item.get("relation") else {}),
                    }
                    for item in direct_list
                    if isinstance(item, dict) and isinstance(item.get("type"), str)
                ]
                clean_meta_rels[str(rel_key)] = {
                    "directly_related_user_types": clean_direct,
                }

        normalized_types.append(
            {
                "type": td.get("type"),
                "relations": raw_relations,
                "metadata": {"relations": clean_meta_rels} if clean_meta_rels else None,
            }
        )

    return {
        "schema_version": str(model_payload.get("schema_version", "")),
        "type_definitions": normalized_types,
    }


def compute_model_sha256(model_payload: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest over normalized OpenFGA schema 1.1 JSON."""
    canonical = json.dumps(
        normalize_model_for_digest(model_payload),
        separators=(",", ":"),
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
