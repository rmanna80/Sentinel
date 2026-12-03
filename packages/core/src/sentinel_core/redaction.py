"""Remove secrets from evidence before it is stored or logged."""

from __future__ import annotations

import re
from typing import Any

_SENSITIVE_NAMES = r"pass(?:word|wd)?|pwd|secret|token|api[_-]?key|client[_-]?secret|access[_-]?token|private[_-]?key"

# Order matters: the specific shapes run first so the general "name = value" rule cannot half-redact them.
_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED-PRIVATE-KEY]"),
    # HTTP credentials: the whole value goes, including the scheme word ("Basic dXNlcjpwYXNz").
    (re.compile(r"(?i)\b(authorization)\s*[=:]\s*(?:(?:basic|bearer|digest|negotiate|ntlm)\s+)?[^\s,;\"']+"),
     r"\1=[REDACTED]"),
    (re.compile(r"(?i)\b(set-cookie|cookie)\s*[=:]\s*[^\r\n]+"), r"\1=[REDACTED]"),
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer [REDACTED]"),
    # user:password@host in any URL-like string (https, postgres, mongodb+srv, ...)
    (re.compile(r"\b([a-z][a-z0-9+.\-]{1,20}://[^/\s:@\"']{1,256}):[^/\s@\"']{1,256}@"), r"\1:[REDACTED]@"),
    # command-line passwords: --password X, --password=X, /password:X and the tools that take one after -p / -u
    (re.compile(rf"(?i)((?:--?|/)(?:{_SENSITIVE_NAMES})(?:[=:]|\s+))(\"[^\"]*\"|'[^']*'|\S+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(\bsshpass\s+-p\s*)(\"[^\"]*\"|'[^']*'|\S+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(\bmysql(?:dump|admin)?(?:\.exe)?\b[^|;&\r\n]*?\s-p)(?=\S)(\S+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(\bcurl(?:\.exe)?\b[^|;&\r\n]*?\s(?:-u|--user)\s+[^:\s]+:)(\S+)"), r"\1[REDACTED]"),
    # name = value / "name": "value", with or without quotes around either side
    (re.compile(rf"(?i)([\"']?)\b({_SENSITIVE_NAMES})\1\s*[=:]\s*(\"[^\"]*\"|'[^']*'|[^\s,;}}\]]+)"), r"\2=[REDACTED]"),
    # well-known token formats, wherever they appear
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED-AWS-KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "[REDACTED-GITHUB-TOKEN]"),
    (re.compile(r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED-SLACK-TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "[REDACTED-GOOGLE-KEY]"),
]
# A dictionary key whose name *ends* in one of these words holds a secret ("db_password", "client-secret",
# "set-cookie"). Ending, not containing: "password_min_length" and "PasswordComplexity" are policy settings
# that posture evidence needs to show.
_SECRET_KEYS = re.compile(rf"(?i)(?:^|[_\-. ])(?:{_SENSITIVE_NAMES}|authorization|cookie|credentials?)$")


def redact_text(text: str) -> tuple[str, bool]:
    changed = False
    for pattern, repl in _PATTERNS:
        text, n = pattern.subn(repl, text)
        changed = changed or n > 0
    return text, changed


def redact(value: Any) -> tuple[Any, bool]:
    """Recursively redact strings and secret-named keys. Returns (value, was_redacted)."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        changed = False
        out: dict[Any, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and _SECRET_KEYS.search(k) and v not in (None, "", False):
                out[k] = "[REDACTED]"
                changed = True
                continue
            out[k], c = redact(v)
            changed = changed or c
        return out, changed
    if isinstance(value, list):
        changed = False
        items = []
        for v in value:
            nv, c = redact(v)
            items.append(nv)
            changed = changed or c
        return items, changed
    return value, False
