"""API keys and other secrets: OS credential store first, private file as an honest fallback."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from sentinel_core.local_secrets import NoCredentialStore, credential_store, write_private_text

from ..config import get_settings

log = logging.getLogger(__name__)
SERVICE = "sentinel-server"


def _fallback_path() -> Path:
    return get_settings().data_dir / "secrets.json"


def _read_fallback() -> dict[str, str]:
    p = _fallback_path()
    if not p.exists():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _write_fallback(data: dict[str, str]) -> None:
    p = _fallback_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    write_private_text(p, json.dumps(data))  # owner-only from the moment it exists


def _store() -> Any | None:
    """The OS credential store, or None. Chosen by Sentinel, never by keyring's user configuration."""
    if backend_name() == "file":
        return None
    try:
        return credential_store()
    except NoCredentialStore:
        return None


def backend_name() -> str:
    try:
        return type(credential_store()).__name__
    except NoCredentialStore:
        return "file"


def set_secret(name: str, value: str) -> str:
    store = _store()
    if store is not None:
        try:
            store.set_password(SERVICE, name, value)
            data = _read_fallback()
            if data.pop(name, None) is not None:
                _write_fallback(data)
            return "credential store"
        except Exception as exc:
            log.warning("credential store write failed (%s); using private file", exc)
    data = _read_fallback()
    data[name] = value
    _write_fallback(data)
    return "private file"


def get_secret(name: str) -> str | None:
    store = _store()
    if store is not None:
        try:
            v = store.get_password(SERVICE, name)
            if v:
                return v
        except Exception as exc:
            log.warning("credential store read failed (%s); trying the private file", exc)
    return _read_fallback().get(name)


def delete_secret(name: str) -> None:
    store = _store()
    if store is not None:
        try:
            store.delete_password(SERVICE, name)
        except Exception as exc:  # deleting something that is not there is not an error worth surfacing
            log.debug("credential store delete: %s", exc)
    data = _read_fallback()
    if data.pop(name, None) is not None:
        _write_fallback(data)


def has_secret(name: str) -> bool:
    return bool(get_secret(name))
