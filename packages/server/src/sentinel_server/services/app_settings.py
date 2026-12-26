"""Non-secret application settings stored in the database, with typed defaults."""

from __future__ import annotations

from typing import Annotated, Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, ValidationError, field_validator
from sqlalchemy.orm import Session

from ..models import AppSetting

DEFAULTS: dict[str, Any] = {
    "notifications": {
        "min_severity": "high",  # notify for new findings and alerts at or above this
        "new_network_devices": True,  # tell me when a computer sees a device on its network for the first time
        "quiet_hours_enabled": False,
        "quiet_start": "22:00",
        "quiet_end": "07:00",
        "timezone": "America/New_York",
        "email_enabled": False,
        "email_to": "",
        "smtp_host": "",
        "smtp_port": 587,
        "smtp_username": "",
        "smtp_from": "",
        "smtp_starttls": True,
    },
    # Local-first: nothing the server does on its own reaches the internet until you turn it on.
    # Pwned Passwords stays on because it only runs when you type a password into its check yourself,
    # and only a 5-character hash prefix is sent.
    "integrations": {
        "osv": {"enabled": False},
        "nvd": {"enabled": False},
        "kev": {"enabled": False},
        "epss": {"enabled": False},
        "msrc": {"enabled": False},
        "hibp": {"enabled": False},
        "pwned_passwords": {"enabled": True},
        # Threat-intelligence feed. Fetches public Hacker News search results (no account, nothing about you
        # is sent) and matches headlines to your inventory. Off by default like every outbound integration.
        "hackernews": {"enabled": False, "min_points": 20, "refresh_hours": 6},
        "ollama": {"enabled": False, "url": "http://127.0.0.1:11434", "model": "llama3.1:8b"},
    },
    # Networks you own, so an uploaded Wi-Fi survey can flag an evil-twin AP imitating your SSID,
    # or an open/WEP network that is actually yours. Everything else is left classified "unknown".
    "field_data": {"own_ssids": [], "own_bssids": []},
    # 0 means keep forever. The audit log, scans and findings are never pruned.
    # Automatic backups. Off until you turn them on and say where they go; see services/backups.py.
    "backups": {"enabled": False, "every_hours": 6, "keep": 20, "destination": "", "folders": [],
                "max_file_mb": 200},
    # The fail-safe. "armed" lets Sentinel cut a computer off the network BY ITSELF on a short list of
    # near-certain signs. Off by default; arming it is a deliberate act, recorded in the audit log.
    "failsafe": {"armed": False, "on_known_bad_file": True, "on_critical_behaviour": True},
    "retention": {"log_event_days": 90, "metric_days": 90, "outbound_request_days": 180,
                  "read_notification_days": 180, "dismissed_detection_days": 365},
}


def get_setting(db: Session, key: str) -> Any:
    row = db.get(AppSetting, key)
    default = DEFAULTS.get(key)
    if row is None:
        return _copy(default)
    if isinstance(default, dict) and isinstance(row.value, dict):
        return _merge(default, row.value)
    return row.value


def set_setting(db: Session, key: str, value: Any) -> Any:
    row = db.get(AppSetting, key)
    if row is None:
        row = AppSetting(key=key, value=value)
        db.add(row)
    else:
        row.value = value
    db.flush()
    return get_setting(db, key)


def _copy(v: Any) -> Any:
    import copy

    return copy.deepcopy(v)


def _merge(default: dict[str, Any], value: dict[str, Any]) -> dict[str, Any]:
    out = _copy(default)
    for k, v in value.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def integration_enabled(db: Session, name: str) -> bool:
    return bool(get_setting(db, "integrations").get(name, {}).get("enabled"))


# --------------------------------------------------------------------------- validation
#
# Settings are stored as JSON and read by pages and by the background loop. A value of the wrong type does not
# fail when it is saved; it fails later, every time something reads it (a page returns 500, a background job
# stops). So every group has a schema, and a value is checked against it before it is stored.

_Text = Annotated[str, Field(max_length=320)]
_Clock = Annotated[str, Field(pattern=r"^([01]\d|2[0-3]):[0-5]\d$")]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class NotificationSettings(_Strict):
    min_severity: Literal["critical", "high", "medium", "low", "info"]
    new_network_devices: StrictBool
    quiet_hours_enabled: StrictBool
    quiet_start: _Clock
    quiet_end: _Clock
    timezone: _Text
    email_enabled: StrictBool
    email_to: _Text
    smtp_host: Annotated[str, Field(max_length=253)]
    smtp_port: Annotated[StrictInt, Field(ge=1, le=65535)]
    smtp_username: _Text
    smtp_from: _Text
    smtp_starttls: StrictBool

    @field_validator("timezone")
    @classmethod
    def _known_zone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError("unknown time zone (example: America/New_York)") from exc
        return value


class _Switch(_Strict):
    enabled: StrictBool


class _HackerNews(_Switch):
    min_points: Annotated[StrictInt, Field(ge=0, le=100_000)] = 20
    refresh_hours: Annotated[StrictInt, Field(ge=1, le=24 * 30)] = 6


class _Ollama(_Switch):
    url: Annotated[str, Field(max_length=200)]
    model: Annotated[str, Field(min_length=1, max_length=128, pattern=r"^\S+$")]


class IntegrationSettings(_Strict):
    osv: _Switch
    nvd: _Switch
    kev: _Switch
    epss: _Switch
    msrc: _Switch
    hibp: _Switch
    pwned_passwords: _Switch
    hackernews: _HackerNews
    ollama: _Ollama


class FieldDataSettings(_Strict):
    own_ssids: Annotated[list[Annotated[str, Field(max_length=64)]], Field(max_length=256)]
    own_bssids: Annotated[list[Annotated[str, Field(max_length=32)]], Field(max_length=1024)]


class RetentionSettings(_Strict):
    log_event_days: Annotated[StrictInt, Field(ge=1, le=3650)]
    metric_days: Annotated[StrictInt, Field(ge=1, le=3650)]
    outbound_request_days: Annotated[StrictInt, Field(ge=0, le=3650)]
    read_notification_days: Annotated[StrictInt, Field(ge=0, le=3650)]
    dismissed_detection_days: Annotated[StrictInt, Field(ge=0, le=3650)]


class BackupSettings(_Strict):
    enabled: StrictBool
    every_hours: Annotated[StrictInt, Field(ge=1, le=168)]
    keep: Annotated[StrictInt, Field(ge=2, le=365)]
    destination: Annotated[str, Field(max_length=1024)]
    folders: Annotated[list[Annotated[str, Field(min_length=1, max_length=1024)]], Field(max_length=20)]
    max_file_mb: Annotated[StrictInt, Field(ge=1, le=10_000)]


class FailsafeSettings(_Strict):
    armed: StrictBool
    on_known_bad_file: StrictBool
    on_critical_behaviour: StrictBool


SCHEMAS: dict[str, type[BaseModel]] = {
    "backups": BackupSettings,
    "failsafe": FailsafeSettings,
    "notifications": NotificationSettings,
    "integrations": IntegrationSettings,
    "field_data": FieldDataSettings,
    "retention": RetentionSettings,
}


class InvalidSetting(ValueError):
    """A settings value failed its schema. ``str()`` is a short message safe to show to the user."""


def validated(key: str, value: dict[str, Any]) -> dict[str, Any]:
    """Return ``value`` checked against the schema for ``key``, or raise :class:`InvalidSetting`."""
    try:
        return SCHEMAS[key].model_validate(value).model_dump()
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(part) for part in first["loc"]) or key
        raise InvalidSetting(f"{where}: {first['msg']}") from exc
