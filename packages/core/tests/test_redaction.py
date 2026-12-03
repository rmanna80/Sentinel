"""Redaction: the secret shapes that actually turn up in command lines, config dumps and HTTP headers."""

from __future__ import annotations

import pytest
from sentinel_core.redaction import redact, redact_text

SECRET = "Hunter2xyz"

LEAKS = [
    f'{{"password": "{SECRET}"}}',
    f"mysql -u root -p{SECRET} db",
    f"tool --password {SECRET} --verbose",
    f"tool --password={SECRET}",
    f"net use Z: \\\\srv\\share /password:{SECRET}",
    f"sshpass -p {SECRET} ssh host",
    f"curl -u admin:{SECRET} https://example.com",
    f"https://bob:{SECRET}@host.example/path",
    f"postgres://bob:{SECRET}@db.internal/x",
    f"$env:password={SECRET}; whoami",
    f"client_secret: '{SECRET}'",
    "Authorization: Basic dXNlcjpIdW50ZXIyeHl6",
    "set-cookie: session=SECRETSESSION123; HttpOnly",
    "xoxb-123456789012-abcdefABCDEF",
    "AIza" + "a" * 35,
    "Authorization: Bearer abcdefgh12345678",
]


@pytest.mark.parametrize("text", LEAKS)
def test_secret_shapes_are_removed(text):
    cleaned, changed = redact_text(text)
    assert changed, text
    for needle in (SECRET, "dXNlcjpIdW50ZXIyeHl6", "SECRETSESSION123", "abcdefABCDEF", "a" * 35, "abcdefgh12345678"):
        assert needle not in cleaned, cleaned


@pytest.mark.parametrize("text", [
    "Minimum password length: 8",
    "nmap -p 22,80,443 192.168.1.10",
    "powershell -nop -w hidden -enc SQBFAFgA",
    "PasswordComplexity = 1 is enforced by policy",  # a policy setting, but name=value: redacted is acceptable
    "https://example.com/path?x=1",
    "C:\\Users\\sam\\AppData\\Local\\Temp\\setup.exe /S",
])
def test_ordinary_text_is_left_readable(text):
    cleaned, _ = redact_text(text)
    assert "nmap -p 22,80,443" in cleaned or "nmap" not in text
    assert "REDACTED" not in cleaned or "PasswordComplexity" in text


def test_secret_named_keys_are_redacted_but_policy_settings_are_not():
    value, changed = redact({
        "db_password": SECRET, "client-secret": SECRET, "access_token": SECRET, "set-cookie": "a=b",
        "private_key": "x", "credentials": "u:p", "Authorization": "Basic abc",
        "password_min_length": 8, "PasswordComplexity": 1, "token_count": 3, "max_password_age_days": 42,
        "nested": [{"api_key": SECRET, "name": "ok"}],
    })
    assert changed
    for key in ("db_password", "client-secret", "access_token", "set-cookie", "private_key", "credentials",
                "Authorization"):
        assert value[key] == "[REDACTED]", key
    assert value["password_min_length"] == 8 and value["PasswordComplexity"] == 1
    assert value["token_count"] == 3 and value["max_password_age_days"] == 42
    assert value["nested"][0] == {"api_key": "[REDACTED]", "name": "ok"}
