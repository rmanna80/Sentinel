"""Agent configuration, local state and device-token storage."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import sys
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from sentinel_core.checks import AgentState
from sentinel_core.local_secrets import NoCredentialStore, credential_store, make_private_dir, write_private_text

log = logging.getLogger(__name__)

KEYRING_SERVICE = "sentinel-agent"


def agent_home() -> Path:
    override = os.environ.get("SENTINEL_AGENT_HOME")
    if override:
        base = Path(override)
    elif sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "Sentinel" / "agent"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "sentinel-agent"
    return make_private_dir(base)  # holds the device token fallback and log cursors: owner-only


@dataclass
class AgentConfig:
    server_url: str | None = None
    device_id: int | None = None
    poll_interval_seconds: float = 5.0
    metrics_interval_seconds: float = 60.0
    # Folders the malware check may scan. Nothing outside these is ever scanned.
    malware_scan_paths: list[str] = field(default_factory=list)
    # Development projects whose dependency manifests are checked for known vulnerabilities.
    project_paths: list[str] = field(default_factory=list)
    # Sentinel X: when on, the run loop reads Sysmon telemetry each cycle and ships detections (off by default).
    telemetry_enabled: bool = False
    # Sentinel X: folders of Sigma rules to run alongside the built-in ones, and the lowest level to import.
    sigma_rule_paths: list[str] = field(default_factory=list)
    sigma_min_level: str = "high"
    # Sentinel X: detections you have decided not to be told about. Each entry names a program (full path)
    # or a folder, optionally one rule, and must give a reason. See sentinel_detect.suppression.Suppression.
    suppressions: list[dict[str, Any]] = field(default_factory=list)
    # Sentinel X: also learn which programs start which on this device and report a code runner started by
    # something that has never started it here. Off by default: it is noisy until it has learned the device.
    baseline_enabled: bool = False

    @classmethod
    def load(cls) -> AgentConfig:
        path = agent_home() / "agent.json"
        if not path.exists():
            return cls()
        data = json.loads(path.read_text(encoding="utf-8"))
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)

    def save(self) -> None:
        path = agent_home() / "agent.json"
        path.write_text(json.dumps(asdict(self), indent=2), encoding="utf-8")

    def as_mapping(self) -> dict[str, Any]:
        return asdict(self)


def validate_server_url(url: str) -> str:
    """Plain HTTP is only allowed to this machine; anything remote must use HTTPS."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("server URL must look like http://127.0.0.1:8765")
    if parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("plain HTTP is only allowed to 127.0.0.1; use HTTPS for a remote server")
    return url.rstrip("/")


# --------------------------------------------------------------------------- device token


def _token_file() -> Path:
    return agent_home() / "device_token"


def store_token(server_url: str, token: str) -> str:
    """Store the device token in the OS credential store; fall back to a private file."""
    try:
        credential_store().set_password(KEYRING_SERVICE, server_url, token)
        with contextlib.suppress(FileNotFoundError):
            _token_file().unlink()
        return "credential store"
    except Exception as exc:  # no store (headless Linux), or the store refused the write
        log.warning("credential store unavailable (%s); using a private file", exc)
        path = _token_file()
        write_private_text(path, token)
        return str(path)


def load_token(server_url: str) -> str | None:
    """Read the device token. Never consults keyring's user configuration (see ``sentinel_core.local_secrets``)."""
    try:
        token = credential_store().get_password(KEYRING_SERVICE, server_url)
        if token:
            return token
    except NoCredentialStore:
        pass
    except Exception as exc:
        log.warning("credential store could not be read (%s); trying the private file", exc)
    path = _token_file()
    if path.exists():
        return path.read_text(encoding="utf-8").strip() or None
    return None


# --------------------------------------------------------------------------- local state


class FileState:
    """Persistent key/value store for things like log cursors."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path or (agent_home() / "state.json")
        self._lock = threading.Lock()
        self._data: dict[str, str] = {}
        if self._path.exists():
            try:
                self._data = json.loads(self._path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                log.warning("agent state file unreadable; starting fresh")

    def get(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            return self._data.get(key, default)

    def set(self, key: str, value: str) -> None:
        with self._lock:
            self._data[key] = value
            tmp = self._path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._data, indent=2), encoding="utf-8")
            tmp.replace(self._path)


class MemoryState:
    def __init__(self, data: dict[str, str] | None = None) -> None:
        self._data = dict(data or {})

    def get(self, key: str, default: str | None = None) -> str | None:
        return self._data.get(key, default)

    def set(self, key: str, value: str) -> None:
        self._data[key] = value


class StagedState:
    """Buffers one check's state writes (e.g. log cursors) over a shared base state until ``commit()``.

    Reads see the buffered value first, then the base. Nothing reaches the base until the caller commits,
    which the server-run agent does only after the server accepted that check's result: a cursor saved before
    a failed upload would lose those events for good. Dropping the object discards the writes.
    """

    def __init__(self, base: AgentState) -> None:
        self._base = base
        self._lock = threading.Lock()
        self._staged: dict[str, str] = {}

    def get(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            if key in self._staged:
                return self._staged[key]
        return self._base.get(key, default)

    def set(self, key: str, value: str) -> None:
        with self._lock:
            self._staged[key] = value

    @property
    def pending(self) -> dict[str, str]:
        with self._lock:
            return dict(self._staged)

    def commit(self) -> None:
        with self._lock:
            staged, self._staged = self._staged, {}
        for key, value in staged.items():
            self._base.set(key, value)

    def discard(self) -> None:
        with self._lock:
            self._staged.clear()
