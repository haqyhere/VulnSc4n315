"""Mandatory PII, Cookie Value, and Secret Redaction Filter (UU PDP / GDPR / SEC-08)."""

from __future__ import annotations

import re
from typing import Any

# Patterns that must never persist raw in SQLite or exported reports
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("BEARER_TOKEN", re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*")),
    ("BASIC_AUTH", re.compile(r"(?i)(Basic\s+)[A-Za-z0-9+/=]{8,}")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_PAT", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("STRIPE_LIVE_KEY", re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b")),
    ("DB_URI_CRED", re.compile(r"(?i)\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:)([^@\s/]+)(@)")),
    ("GENERIC_API_KV", re.compile(r"(?i)((?:api[_-]?key|secret[_-]?key|access[_-]?token|password|passwd|db_pass|mysql_pwd|pgpassword|auth_token|private_token)\s*[:=]\s*['\"]?)([^\s'\",;]{4,})")),
    ("CLI_FLAG_SECRET", re.compile(r"(?i)((?:--?(?:pass(?:word|wd)?|pwd|token|secret|api[-_]?key|auth))\s*(?:=|\s)\s*['\"]?)([^\s'\",;|&]{2,})")),
    ("CLI_SHORT_PASS", re.compile(r"((?:\b(?:mysql|mysqldump|mysqladmin|redis-cli|unzip|7z|rar|sshpass|curl|smbclient|sqlcmd|mongosh?)\b[^\n;|\r]*?\s-[pP])(?:=|\s+)?)([^\s'\",;|&]{2,})")),
    ("CURL_USER_PASS", re.compile(r"((?:\bcurl\b[^\n;|\r]*?\s(?:-u|--user)\s+['\"]?[^:\s'\"]+):)([^\s'\",;|&]+)")),
]

# Match quoted string literals (including truncated trailing strings without closing quote)
_STRING_LITERAL_RE = re.compile(
    r'("""[\s\S]*?(?:"""|$)|\'\'\'[\s\S]*?(?:\'\'\'|$)|"(?:\\.|[^"\\])*(?:"|$)|\'(?:\\.|[^\'\\])*(?:\'|$)|`(?:\\.|[^`\\])*(?:`|$))'
)

_SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
}


def redact_set_cookie(raw_cookie: str) -> str:
    """Mask the cookie value while keeping all security attributes intact for inspection."""
    parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
    if not parts:
        return ""
    first = parts[0]
    if "=" in first:
        name, val = first.split("=", 1)
        redacted_first = f"{name.strip()}=[REDACTED_LEN_{len(val)}]"
    else:
        redacted_first = "[REDACTED_COOKIE]"
    return "; ".join([redacted_first, *parts[1:]])


def redact_text(text: str) -> str:
    """Redact credentials, JWTs, private keys, and API tokens from free-form text."""
    if not text:
        return text
    out = text
    for label, pattern in _SECRET_PATTERNS:
        if label in {"BEARER_TOKEN", "BASIC_AUTH", "GENERIC_API_KV", "CLI_FLAG_SECRET", "CLI_SHORT_PASS", "CURL_USER_PASS"}:
            out = pattern.sub(rf"\1[REDACTED_{label}]", out)
        elif label == "DB_URI_CRED":
            out = pattern.sub(r"\1[REDACTED_PASSWORD]\3", out)
        else:
            out = pattern.sub(f"[REDACTED_{label}]", out)
    return out


def redact_code_excerpt(excerpt: str) -> str:
    """Redact credentials, CLI secrets, and all quoted string literals from SAST/IaC code excerpts."""
    if not excerpt:
        return excerpt

    def _mask_literal(match: re.Match[str]) -> str:
        tok = match.group(0)
        if tok.startswith('"""'):
            return '"""[REDACTED_LITERAL]"""'
        if tok.startswith("'''"):
            return "'''[REDACTED_LITERAL]'''"
        quote = tok[0]
        return f"{quote}[REDACTED_LITERAL]{quote}"

    masked = _STRING_LITERAL_RE.sub(_mask_literal, excerpt)
    return redact_text(masked)


def redact_headers(headers: dict[str, Any] | list[tuple[str, str]]) -> dict[str, str | list[str]]:
    """Return a sanitized header dictionary safe for database storage and reporting."""
    items = headers.items() if isinstance(headers, dict) else headers
    sanitized: dict[str, str | list[str]] = {}
    for k, v in items:
        key_l = k.lower()
        values = v if isinstance(v, list) else [str(v)]
        clean_vals: list[str] = []
        for item in values:
            if key_l == "set-cookie":
                clean_vals.append(redact_set_cookie(item))
            elif key_l in _SENSITIVE_HEADER_NAMES:
                clean_vals.append(f"[REDACTED_HEADER_LEN_{len(item)}]")
            else:
                clean_vals.append(redact_text(item))
        if key_l in sanitized:
            existing = sanitized[key_l]
            if isinstance(existing, list):
                existing.extend(clean_vals)
            else:
                sanitized[key_l] = [existing, *clean_vals]
        else:
            sanitized[key_l] = clean_vals if len(clean_vals) > 1 else clean_vals[0]
    return sanitized


def redact_nested(obj: Any) -> Any:
    """Recursively redact strings and header maps inside structured evidence dicts."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_nested(x) for x in obj]
    if isinstance(obj, dict):
        result: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in {"headers", "redacted_headers", "response_headers"} and isinstance(v, dict):
                result[k] = redact_headers(v)
            elif kl == "set-cookie" and isinstance(v, str):
                result[k] = redact_set_cookie(v)
            else:
                result[k] = redact_nested(v)
        return result
    return obj
