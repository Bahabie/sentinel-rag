"""Calibrated per-entity Presidio policy, technical allow-list, and PERSON scoring."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

SUPPORTED_PII_ENTITIES: tuple[str, ...] = (
    "CREDIT_CARD",
    "EMAIL_ADDRESS",
    "IBAN_CODE",
    "IP_ADDRESS",
    "PERSON",
    "PHONE_NUMBER",
    "TR_TCKN",
    "US_SSN",
)

# Explicitly ignored spaCy NER labels (keeps DATE_TIME, LOCATION, NRP, ORGANIZATION disabled).
DISABLED_SPACY_NER_LABELS: frozenset[str] = frozenset(
    {
        "CARDINAL",
        "DATE",
        "EVENT",
        "FAC",
        "GPE",
        "LANGUAGE",
        "LAW",
        "LOC",
        "MONEY",
        "NORP",
        "ORDINAL",
        "ORG",
        "PERCENT",
        "PRODUCT",
        "QUANTITY",
        "TIME",
        "WORK_OF_ART",
    }
)

DEFAULT_ENTITY_THRESHOLDS: dict[str, float] = {
    "CREDIT_CARD": 0.50,
    "EMAIL_ADDRESS": 0.50,
    "IBAN_CODE": 0.50,
    "IP_ADDRESS": 0.60,
    "PERSON": 0.78,
    "PHONE_NUMBER": 0.50,
    "TR_TCKN": 0.50,
    "US_SSN": 0.50,
}

# Categorized, casefolded technical terms frequently misclassified as PERSON by en_core_web_sm.
# Applied strictly to probabilistic PERSON spans — NEVER to deterministic PII recognizers.
DEFAULT_PERSON_ALLOW_LIST: frozenset[str] = frozenset(
    {
        # Frontend / UI
        "angular",
        "chakra ui",
        "cypress",
        "framer",
        "framer motion",
        "jest",
        "material ui",
        "next.js",
        "nextjs",
        "playwright",
        "radix ui",
        "react",
        "shadcn",
        "storybook",
        "svelte",
        "tailwind",
        "tailwind css",
        "vite",
        "vitest",
        "vue",
        "webpack",
        # Hosting / Cloud / DevOps
        "ansible",
        "argocd",
        "caddy",
        "cloudflare",
        "cloudflare workers",
        "datadog",
        "docker",
        "envoy",
        "fly.io",
        "github actions",
        "gitlab",
        "grafana",
        "haproxy",
        "helm",
        "heroku",
        "istio",
        "jenkins",
        "kubernetes",
        "netlify",
        "nginx",
        "prometheus",
        "pulumi",
        "render",
        "sentry",
        "terraform",
        "traefik",
        "vercel",
        # Backend / Data / AI
        "airflow",
        "cassandra",
        "chroma",
        "clickhouse",
        "databricks",
        "django",
        "docling",
        "drizzle",
        "drizzle orm",
        "duckdb",
        "elasticsearch",
        "express",
        "fastapi",
        "fastembed",
        "flask",
        "flink",
        "graphql",
        "grpc",
        "hatchet",
        "huggingface",
        "kafka",
        "langchain",
        "mariadb",
        "milvus",
        "mongodb",
        "mysql",
        "nestjs",
        "onnx",
        "openfga",
        "pgbouncer",
        "pinecone",
        "postgres",
        "postgresql",
        "presidio",
        "prisma",
        "pytorch",
        "qdrant",
        "rabbitmq",
        "redis",
        "redisearch",
        "scikit-learn",
        "snowflake",
        "spacy",
        "spark",
        "spring boot",
        "sqlite",
        "supabase",
        "tensorflow",
        "weaviate",
        # Embedded / Systems / Languages / OS
        "alpine",
        "android",
        "arduino",
        "c++",
        "c11",
        "clang",
        "cmake",
        "debian",
        "esp32",
        "freertos",
        "gcc",
        "golang",
        "ios",
        "javascript",
        "linux",
        "llvm",
        "macos",
        "posix",
        "python",
        "rust",
        "stm32",
        "typescript",
        "ubuntu",
        "windows",
        "zephyr",
    }
)

# Unambiguous non-human engineering nouns/modifiers used strictly to reject PERSON noise.
TECHNICAL_HEAD_NOUNS: frozenset[str] = frozenset(
    {
        "abort",
        "algorithm",
        "allocator",
        "api",
        "architecture",
        "backend",
        "benchmark",
        "binary",
        "broker",
        "buffer",
        "bus",
        "cache",
        "cli",
        "cluster",
        "compiler",
        "component",
        "config",
        "configuration",
        "container",
        "controller",
        "daemon",
        "database",
        "db",
        "deployment",
        "driver",
        "embedded",
        "embedder",
        "endpoint",
        "engine",
        "envelope",
        "firmware",
        "framework",
        "frontend",
        "gateway",
        "hardware",
        "index",
        "infra",
        "infrastructure",
        "interface",
        "kernel",
        "latency",
        "lexer",
        "library",
        "loop",
        "machine",
        "matrix",
        "mesh",
        "microservice",
        "middleware",
        "model",
        "modular",
        "module",
        "motion",
        "network",
        "node",
        "orm",
        "os",
        "package",
        "parser",
        "pipeline",
        "platform",
        "plugin",
        "protocol",
        "proxy",
        "query",
        "queue",
        "quorum",
        "renderer",
        "reranker",
        "router",
        "runtime",
        "scheduler",
        "schema",
        "sdk",
        "server",
        "service",
        "shader",
        "socket",
        "software",
        "sql",
        "stack",
        "state",
        "storage",
        "store",
        "stream",
        "subsystem",
        "system",
        "systems",
        "telemetry",
        "terminal",
        "thread",
        "threshold",
        "token",
        "tokenizer",
        "toolkit",
        "ui",
        "ux",
        "vault",
        "vector",
        "vm",
        "webhook",
        "window",
        "worker",
        "workers",
        "workflow",
    }
)

_PATRONYMIC_PREFIXES: frozenset[str] = frozenset(
    {
        "al",
        "ben",
        "bin",
        "da",
        "de",
        "del",
        "di",
        "du",
        "el",
        "fitz",
        "ibn",
        "la",
        "le",
        "mac",
        "mc",
        "st",
        "van",
        "von",
    }
)
_NAME_PARTICLES: frozenset[str] = _PATRONYMIC_PREFIXES | frozenset({"das", "dos", "st."})
_HONORIFICS: frozenset[str] = frozenset({"dr.", "mr.", "mrs.", "ms.", "prof."})
_CODE_PUNCT_CHARS: frozenset[str] = frozenset("/\\_{}[]()<>+#$@=*|")
_CAMELCASE_TOKEN_RE = re.compile(r"^([A-Z][a-z0-9]+)[A-Z][A-Za-z0-9]*$")
_PRECEDING_PERSON_CONTEXT_RE = re.compile(
    r"(?i)(?:\b(?:dr|mr|mrs|ms|prof)\.|\b(?:contact|author|name|beneficiary|custodian|candidate|"
    r"reviewer|owner|engineer|applicant|signed\s+by|completed\s+by|prepared\s+by)\s*[:,-]?)\s+$"
)
_FOLLOWING_CREDENTIAL_RE = re.compile(r"^\s*,\s*(?:Ph\.?D\.?|M\.?D\.?|Jr\.?|Sr\.?|II|III|IV)\b")
_EMAIL_LOCAL_PART_RE = re.compile(
    r"\b([A-Za-z0-9._%+-]{1,64})@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,24}\b"
)
_SPLIT_NAME_SUBPARTS_RE = re.compile(r"[-'’]+")


def _normalize_allow_entry(raw: str) -> str:
    collapsed = " ".join(unicodedata.normalize("NFC", raw).split())
    return collapsed.casefold()


def parse_allow_list_csv(raw: str) -> tuple[str, ...]:
    """Parse comma- or newline-separated operator allow-list entries."""
    if not raw:
        return ()
    entries: list[str] = []
    for part in re.split(r"[,\r\n]+", raw):
        cleaned = _normalize_allow_entry(part)
        if cleaned:
            entries.append(cleaned)
    return tuple(entries)


def is_camelcase_code_identifier(span_text: str) -> bool:
    """Return True for single-token mid-word CamelCase tech identifiers (e.g. PgBouncer)."""
    words = span_text.split()
    if len(words) != 1:
        return False
    cleaned = words[0].strip(".,;:()[]{}\"'")
    if len(cleaned) < 4:
        return False
    match = _CAMELCASE_TOKEN_RE.fullmatch(cleaned)
    return match is not None and match.group(1).lower() not in _PATRONYMIC_PREFIXES


def _is_valid_unicode_name_token(raw_token: str) -> bool:
    """Validate a single name token using Unicode-aware isalpha (preserves Turkish/etc.)."""
    token = raw_token.strip(",;:")
    if not token:
        return False
    lowered = token.casefold()
    if lowered in _HONORIFICS:
        return True
    if token.endswith("."):
        core = token[:-1]
        return len(core) == 1 and core.isalpha()
    parts = [p for p in _SPLIT_NAME_SUBPARTS_RE.split(token) if p]
    if not parts:
        return False
    return all(part.isalpha() for part in parts)


def _ascii_fold_for_email_match(value: str) -> str:
    """Fold Unicode diacritics and Turkish dotless i for email local-part affinity checks."""
    translated = value.replace("ı", "i").replace("İ", "i")
    decomposed = unicodedata.normalize("NFKD", translated)
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return stripped.casefold()


def _has_email_local_part_affinity(full_text: str, single_token: str) -> bool:
    """Return True if a single-word PERSON candidate matches an email local-part (never domain)."""
    folded_token = _ascii_fold_for_email_match(single_token)
    if len(folded_token) < 4:
        return False
    for match in _EMAIL_LOCAL_PART_RE.finditer(full_text):
        local_part = _ascii_fold_for_email_match(match.group(1))
        if folded_token in local_part:
            return True
    return False


def _has_person_context(full_text: str, start: int, end: int, tokens: list[str]) -> bool:
    prefix = full_text[max(0, start - 48) : start]
    if _PRECEDING_PERSON_CONTEXT_RE.search(prefix) is not None:
        return True
    suffix = full_text[end : min(len(full_text), end + 24)]
    if _FOLLOWING_CREDENTIAL_RE.search(suffix) is not None:
        return True
    if len(tokens) == 1:
        cleaned = tokens[0].strip(".,;:")
        if _has_email_local_part_affinity(full_text, cleaned):
            return True
    return False


def calibrate_spacy_person_score(full_text: str, start: int, end: int) -> float:
    """Return calibrated confidence in [0.0, 0.90] for a spaCy PERSON candidate span."""
    if start < 0 or end <= start or end > len(full_text):
        return 0.0
    span_text = unicodedata.normalize("NFC", full_text[start:end].strip())
    if not span_text:
        return 0.0
    if any(ch.isdigit() for ch in span_text):
        return 0.0
    if any(ch in _CODE_PUNCT_CHARS for ch in span_text) or "::" in span_text or "->" in span_text:
        return 0.0
    if is_camelcase_code_identifier(span_text):
        return 0.0

    tokens = span_text.split()
    if not tokens:
        return 0.0

    for raw_tok in tokens:
        if not _is_valid_unicode_name_token(raw_tok):
            return 0.0

    cleaned_tokens = [tok.strip(".,;:") for tok in tokens if tok.strip(".,;:")]
    if not cleaned_tokens:
        return 0.0

    # Reject single-token ALL-CAPS acronyms (e.g. API, ORM, SQL, CAN, SPI).
    if len(cleaned_tokens) == 1 and cleaned_tokens[0].isupper():
        return 0.0

    # Reject spans containing unambiguous non-human engineering head-nouns/modifiers.
    for tok in cleaned_tokens:
        for sub in _SPLIT_NAME_SUBPARTS_RE.split(tok):
            if sub and sub.casefold() in TECHNICAL_HEAD_NOUNS:
                return 0.0

    content_tokens = [
        tok
        for tok in tokens
        if tok.strip(",;:").casefold() not in _HONORIFICS
        and tok.strip(".,;:").casefold() not in _NAME_PARTICLES
    ]
    if not content_tokens:
        return 0.0

    # Multi-word spans must contain at least one Unicode-uppercase-initial content token.
    if len(tokens) > 1 and not any(tok.lstrip(".,;:")[:1].isupper() for tok in content_tokens):
        return 0.0

    content_count = len(content_tokens)
    base_score = 0.82 if 2 <= content_count <= 3 else 0.55

    if base_score < 0.78 and _has_person_context(full_text, start, end, cleaned_tokens):
        return min(0.90, base_score + 0.25)

    return base_score


def _validate_threshold(value: float, *, name: str) -> float:
    if isinstance(value, bool) or not (0.0 < value <= 1.0):
        msg = f"{name} must be in (0.0, 1.0], got {value!r}."
        raise ValueError(msg)
    return float(value)


@dataclass(frozen=True, slots=True)
class PiiPolicy:
    """Per-entity threshold and PERSON-only technical allow-list policy."""

    entity_thresholds: Mapping[str, float] = field(
        default_factory=lambda: dict(DEFAULT_ENTITY_THRESHOLDS)
    )
    person_allow_list: frozenset[str] = DEFAULT_PERSON_ALLOW_LIST

    def __post_init__(self) -> None:
        if not self.entity_thresholds:
            raise ValueError("entity_thresholds must not be empty.")
        valid_entities = frozenset(SUPPORTED_PII_ENTITIES)
        validated: dict[str, float] = {}
        for entity, thresh in self.entity_thresholds.items():
            if entity not in valid_entities:
                msg = f"Unsupported PII entity in policy: {entity!r}."
                raise ValueError(msg)
            validated[entity] = _validate_threshold(thresh, name=f"threshold[{entity}]")
        normalized_allow = frozenset(
            cleaned
            for entry in self.person_allow_list
            if (cleaned := _normalize_allow_entry(entry))
        )
        object.__setattr__(self, "entity_thresholds", validated)
        object.__setattr__(self, "person_allow_list", normalized_allow)

    @property
    def enabled_entities(self) -> tuple[str, ...]:
        """Ordered tuple of enabled PII entity types."""
        return tuple(self.entity_thresholds.keys())

    def threshold_for(self, entity_type: str) -> float:
        """Return calibrated score threshold for entity_type (fail closed at 0.50 if unlisted)."""
        return self.entity_thresholds.get(entity_type, 0.50)

    def min_threshold(self) -> float:
        """Return the minimum threshold across enabled entities for AnalyzerEngine.analyze()."""
        return min(self.entity_thresholds.values())

    def is_person_allowlisted(self, span_text: str) -> bool:
        """Return True when a PERSON candidate matches the normalized technical allow-list."""
        return _normalize_allow_entry(span_text) in self.person_allow_list


def build_default_pii_policy(
    *,
    base_threshold: float = 0.50,
    person_threshold: float = 0.78,
    ip_threshold: float = 0.60,
    extra_person_allow_list: Iterable[str] = (),
) -> PiiPolicy:
    """Build calibrated default PiiPolicy with optional operator PERSON allow-list additions."""
    base = _validate_threshold(base_threshold, name="base_threshold")
    person = _validate_threshold(person_threshold, name="person_threshold")
    ip_thresh = _validate_threshold(ip_threshold, name="ip_threshold")
    thresholds: dict[str, float] = {
        "CREDIT_CARD": base,
        "EMAIL_ADDRESS": base,
        "IBAN_CODE": base,
        "IP_ADDRESS": ip_thresh,
        "PERSON": person,
        "PHONE_NUMBER": base,
        "TR_TCKN": base,
        "US_SSN": base,
    }
    combined_allow = set(DEFAULT_PERSON_ALLOW_LIST)
    for entry in extra_person_allow_list:
        cleaned = _normalize_allow_entry(entry)
        if cleaned:
            combined_allow.add(cleaned)
    return PiiPolicy(
        entity_thresholds=thresholds,
        person_allow_list=frozenset(combined_allow),
    )
