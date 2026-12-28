"""Zero-dependency linear-time PII sanitizer preventing raw PII storage in Redis session memory."""

from __future__ import annotations

import ipaddress
import re

from backend.app.crypto.hkdf_aead import PiiCryptoError

_EXISTING_PLACEHOLDER_RE = re.compile(r"\[[A-Z][A-Z0-9_]{1,63}_[0-9a-f]{16}\]|\[REDACTED_[A-Z_]+\]")
_JWT_TOKEN_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER_SECRET_RE = re.compile(r"(?i)\b(bearer)\s+([A-Za-z0-9._~+/-]{16,}=*)")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,24}\b")
_US_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}[- ](?!00)\d{2}[- ](?!0000)\d{4}\b")
_IBAN_CANDIDATE_RE = re.compile(
    r"\b[A-Za-z]{2}\d{2}(?:[A-Za-z0-9]{11,30}|(?: [A-Za-z0-9]{1,4}){3,8})\b"
)
_TCKN_CANDIDATE_RE = re.compile(r"\b[1-9]\d{10}\b")
_CC_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]?){13,18}\d\b")
_IPV4_CANDIDATE_RE = re.compile(
    r"(?<![\w.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\w.])"
)
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![\w:])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}"
    r"|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}"
    r"|:(?::[0-9A-Fa-f]{1,4}){1,7})(?![\w:]|\.\d)"
)
_E164_COMPACT_PHONE_RE = re.compile(r"(?<![\w+])\+[1-9]\d{6,14}\b")
_INTL_GROUPED_PHONE_RE = re.compile(r"(?<![\w+])\+[1-9]\d{0,2}(?:[-\s]\d{2,4}){2,4}\b")
_PHONE_CANDIDATE_RE = re.compile(
    r"(?<![\w.])(?:\+\d{1,3}[-.\s]?)?(?:\(\d{2,4}\)|\d{2,4})[-.\s]\d{3,4}[-.\s]\d{3,4}(?![\w.])"
)


def _is_valid_ipv4(raw_ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(raw_ip)
    except ValueError:
        return False
    return addr.packed[0] != 0


def _is_valid_ipv6(raw_ip: str) -> bool:
    try:
        ipaddress.IPv6Address(raw_ip)
    except ValueError:
        return False
    return True


def _is_valid_tckn(digits_str: str) -> bool:
    if len(digits_str) != 11 or not digits_str.isdigit() or digits_str[0] == "0":
        return False
    digits = [int(ch) for ch in digits_str]
    odd_sum = digits[0] + digits[2] + digits[4] + digits[6] + digits[8]
    even_sum = digits[1] + digits[3] + digits[5] + digits[7]
    if digits[9] != (odd_sum * 7 - even_sum) % 10:
        return False
    return digits[10] == sum(digits[:10]) % 10


def _is_valid_luhn(raw_text: str) -> bool:
    digits = [int(ch) for ch in raw_text if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        val = digit * 2 if idx % 2 == parity else digit
        if val > 9:
            val -= 9
        total += val
    return total % 10 == 0


def _is_valid_iban(raw_iban: str) -> bool:
    cleaned = raw_iban.replace(" ", "").upper()
    if not (15 <= len(cleaned) <= 34):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric_parts: list[str] = []
    for ch in rearranged:
        if ch.isdigit():
            numeric_parts.append(ch)
        elif "A" <= ch <= "Z":
            numeric_parts.append(str(ord(ch) - 55))
        else:
            return False
    return int("".join(numeric_parts)) % 97 == 1


def _redact_iban_match(match: re.Match[str]) -> str:
    raw = match.group(0)
    if " " not in raw:
        return "[REDACTED_IBAN]" if _is_valid_iban(raw) else raw
    groups = raw.split(" ")
    for end_idx in range(len(groups), 1, -1):
        prefix = "".join(groups[:end_idx])
        if 15 <= len(prefix) <= 34 and _is_valid_iban(prefix):
            tail = " ".join(groups[end_idx:])
            return f"[REDACTED_IBAN] {tail}" if tail else "[REDACTED_IBAN]"
    return raw


def _apply_outside_placeholders(
    text: str,
    pattern: re.Pattern[str],
    replacer: object,
) -> str:
    protected = [(m.start(), m.end()) for m in _EXISTING_PLACEHOLDER_RE.finditer(text)]
    out: list[str] = []
    cursor = 0
    for match in pattern.finditer(text):
        start, end = match.start(), match.end()
        if any(not (end <= p_s or start >= p_e) for p_s, p_e in protected):
            continue
        replacement: str | None
        if callable(replacer):
            replacement = str(replacer(match))
        elif isinstance(replacer, str):
            replacement = replacer
        else:
            raise PiiCryptoError("Unsupported redaction replacement handler.")
        if replacement == match.group(0):
            continue
        out.append(text[cursor:start])
        out.append(replacement)
        cursor = end
    if cursor == 0:
        return text
    out.append(text[cursor:])
    return "".join(out)


def redact_query_pii(text: str) -> str:
    """Scrub structured PII and bearer tokens from user query text before Redis persistence."""
    if not isinstance(text, str):
        raise TypeError("Query text for PII redaction must be a string.")
    if not text:
        return ""

    current = text
    current = _apply_outside_placeholders(current, _JWT_TOKEN_RE, "[REDACTED_TOKEN]")
    current = _apply_outside_placeholders(
        current,
        _BEARER_SECRET_RE,
        lambda m: f"{m.group(1)} [REDACTED_TOKEN]",
    )
    current = _apply_outside_placeholders(current, _EMAIL_RE, "[REDACTED_EMAIL]")
    current = _apply_outside_placeholders(
        current,
        _IBAN_CANDIDATE_RE,
        _redact_iban_match,
    )
    current = _apply_outside_placeholders(
        current,
        _CC_CANDIDATE_RE,
        lambda m: "[REDACTED_CREDIT_CARD]" if _is_valid_luhn(m.group(0)) else m.group(0),
    )
    current = _apply_outside_placeholders(
        current,
        _TCKN_CANDIDATE_RE,
        lambda m: "[REDACTED_TR_TCKN]" if _is_valid_tckn(m.group(0)) else m.group(0),
    )
    current = _apply_outside_placeholders(current, _US_SSN_RE, "[REDACTED_US_SSN]")
    current = _apply_outside_placeholders(
        current,
        _IPV4_CANDIDATE_RE,
        lambda m: "[REDACTED_IP]" if _is_valid_ipv4(m.group(0)) else m.group(0),
    )
    current = _apply_outside_placeholders(
        current,
        _IPV6_CANDIDATE_RE,
        lambda m: "[REDACTED_IP]" if _is_valid_ipv6(m.group(0)) else m.group(0),
    )
    current = _apply_outside_placeholders(current, _E164_COMPACT_PHONE_RE, "[REDACTED_PHONE]")
    current = _apply_outside_placeholders(
        current,
        _INTL_GROUPED_PHONE_RE,
        lambda m: "[REDACTED_PHONE]" if sum(ch.isdigit() for ch in m.group(0)) >= 7 else m.group(0),
    )
    current = _apply_outside_placeholders(
        current,
        _PHONE_CANDIDATE_RE,
        lambda m: (
            "[REDACTED_PHONE]"
            if sum(ch.isdigit() for ch in m.group(0)) >= (10 if "." in m.group(0) else 7)
            else m.group(0)
        ),
    )
    return current
