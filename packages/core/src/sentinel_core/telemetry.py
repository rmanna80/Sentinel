"""Operating-system telemetry events and the detections correlated from them.

These models are the contract for Sentinel X, the behavioural-detection layer. An endpoint collector
(Event Tracing for Windows today) produces a stream of :class:`TelemetryEvent`; the detection engine in
``sentinel_detect`` correlates that stream and emits :class:`Detection` objects. Only detections — with the
handful of events that triggered them carried along as evidence — are shipped to the server. The raw event
firehose never leaves the endpoint.

A :class:`TelemetryEvent` is deliberately a single flat model with one ``kind`` discriminator and a wide set
of mostly-optional fields, rather than a class per event type. It mirrors the existing :class:`LogEvent`: it
serialises trivially, survives a new collector adding a field, and is cheap to store. ``details`` is the
escape hatch for anything a specific collector wants to carry that has no first-class field yet.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, field_validator

from .models import Confidence, FindingKind, Severity
from .redaction import redact, redact_text


def _as_utc(value: datetime) -> datetime:
    """Every timestamp is timezone-aware. One without a zone is taken as UTC, which is what collectors emit;
    mixing the two kinds would make every time comparison in the engine raise."""
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


# --------------------------------------------------------------------------- events


class EventKind(StrEnum):
    PROCESS_CREATE = "process_create"
    PROCESS_EXIT = "process_exit"
    NETWORK_CONNECT = "network_connect"
    FILE_WRITE = "file_write"
    FILE_DELETE = "file_delete"
    REGISTRY_SET = "registry_set"
    IMAGE_LOAD = "image_load"
    PROCESS_ACCESS = "process_access"  # one process opened a handle to another (Sysmon 10)
    REMOTE_THREAD = "remote_thread"  # one process started a thread inside another (Sysmon 8)
    DNS_QUERY = "dns_query"  # a process resolved a name (Sysmon 22)
    WMI_SUBSCRIPTION = "wmi_subscription"  # a WMI event filter/consumer/binding was registered (Sysmon 19-21)


# A process is identified by its GUID, not its PID. Windows reuses PIDs within seconds; a GUID (the agent's
# boot id + PID + creation time, Sysmon-style) is unique for the life of the machine. Every correlation keys
# off the GUID so that a short-lived malicious process can never be confused with whatever reuses its PID.
class TelemetryEvent(BaseModel):
    kind: EventKind
    ts: datetime  # when the event occurred, from the collector; the engine's only clock
    host: str = Field(max_length=256)
    seq: int = Field(ge=0)  # monotonic within one stream; orders events that share a timestamp

    # the process that performed the action (for process_create, the process that was created)
    pid: int = Field(ge=0)
    process_guid: str = Field(min_length=1, max_length=128)
    image: str = Field(default="", max_length=1024)  # full path of the acting process's executable
    user: str | None = Field(default=None, max_length=256)

    # process_create / process_exit
    command_line: str | None = Field(default=None, max_length=8192)
    parent_pid: int | None = Field(default=None, ge=0)
    parent_guid: str | None = Field(default=None, max_length=128)
    parent_image: str | None = Field(default=None, max_length=1024)
    exit_code: int | None = None

    # network_connect
    dest_ip: str | None = Field(default=None, max_length=64)
    dest_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=8)  # tcp | udp
    direction: str | None = Field(default=None, max_length=8)  # outbound | inbound

    # file_write / file_delete / image_load
    file_path: str | None = Field(default=None, max_length=1024)

    # registry_set
    registry_path: str | None = Field(default=None, max_length=1024)  # full key path
    registry_value: str | None = Field(default=None, max_length=256)  # value name within the key

    # process_access / remote_thread: the process that was acted upon (the acting process is ``image``)
    target_image: str | None = Field(default=None, max_length=1024)
    target_guid: str | None = Field(default=None, max_length=128)

    # dns_query
    dns_query: str | None = Field(default=None, max_length=1024)

    details: dict[str, Any] = Field(default_factory=dict)  # collector extras: hashes, new value data, ...

    @field_validator("ts")
    @classmethod
    def _aware(cls, value: datetime) -> datetime:
        return _as_utc(value)


# --------------------------------------------------------------------------- detections


class ProcessSnapshot(BaseModel):
    """A point-in-time view of one process, used to carry a detection's process-tree context."""

    process_guid: str = Field(max_length=128)
    pid: int = Field(ge=0)
    image: str = Field(default="", max_length=1024)
    command_line: str | None = Field(default=None, max_length=8192)
    user: str | None = Field(default=None, max_length=256)
    parent_guid: str | None = Field(default=None, max_length=128)


class Detection(BaseModel):
    """A behaviour the engine concluded is worth investigating, with the evidence that led to it.

    A detection is a conclusion, not an alarm bell on a single event: the ``events`` list holds the actual
    telemetry that triggered it and ``process_tree`` the ancestry that puts it in context, so the reasoning
    can always be re-examined. Nothing here is ever executed; remediation, if any, is for a human to decide.
    """

    rule_id: str = Field(pattern=r"^[a-z0-9_.\-]+$", max_length=128)
    title: str = Field(max_length=300)
    summary: str = Field(max_length=1000)  # the one-line "what happened"
    explanation: str = Field(max_length=8000)  # the narrative: why this sequence merits investigation
    severity: Severity
    confidence: Confidence
    kind: FindingKind = FindingKind.HEURISTIC
    technique_ids: list[str] = Field(default_factory=list, max_length=20)  # MITRE ATT&CK, e.g. "T1059.001"
    technique_names: list[str] = Field(default_factory=list, max_length=20)
    host: str = Field(max_length=256)
    first_ts: datetime  # earliest triggering event
    last_ts: datetime  # latest triggering event (when the detection fired)
    dedup_key: str = Field(max_length=512)  # stable across repeats of the same behaviour, for throttling
    process_guids: list[str] = Field(default_factory=list, max_length=50)
    events: list[TelemetryEvent] = Field(default_factory=list)  # verbatim evidence
    process_tree: list[ProcessSnapshot] = Field(default_factory=list)  # ancestry context

    @field_validator("first_ts", "last_ts")
    @classmethod
    def _aware(cls, value: datetime) -> datetime:
        return _as_utc(value)


def redact_detection(detection: Detection) -> Detection:
    """A copy of ``detection`` with secrets removed from everything that can carry a command line.

    A detection's evidence is the triggering events themselves, and a command line is exactly where a
    password or token typed on the command line ends up. This runs on the agent before a detection is sent
    and again on the server before it is stored.
    """
    def text(value: str | None) -> str | None:
        return None if value is None else redact_text(value)[0]

    events = [e.model_copy(update={"command_line": text(e.command_line), "details": redact(e.details)[0]})
              for e in detection.events]
    tree = [p.model_copy(update={"command_line": text(p.command_line)}) for p in detection.process_tree]
    return detection.model_copy(update={
        "summary": redact_text(detection.summary)[0], "explanation": redact_text(detection.explanation)[0],
        "events": events, "process_tree": tree,
    })


class SensorStatus(BaseModel):
    """What the Sentinel X sensor on a device says about itself, sent with each telemetry cycle.

    A detection engine that has silently stopped looks exactly like a quiet machine. This is how the server
    tells the two apart: when the sensor last ran, whether it could read telemetry, how far behind it is, and
    whether anything is waiting to be delivered.
    """

    collector: str = Field(max_length=32)  # "sysmon" or "auditd"
    cycle_at: datetime  # when this cycle ran, by the device's clock
    ok: bool  # telemetry was read this cycle
    error: str | None = Field(default=None, max_length=300)  # why it was not, in plain words
    events: int = Field(default=0, ge=0)  # events read this cycle
    newest_event_at: datetime | None = None  # the newest event ever read; with cycle_at this shows lag
    waiting: int = Field(default=0, ge=0)  # detections not yet accepted by the server
    rules: int = Field(default=0, ge=0)
    rule_errors: int = Field(default=0, ge=0)  # events on which a rule failed since the agent started
    dropped_future_events: int = Field(default=0, ge=0)
    baseline_ready: bool | None = None  # None when the optional baseline is off

    @field_validator("cycle_at", "newest_event_at")
    @classmethod
    def _aware(cls, value: datetime | None) -> datetime | None:
        return _as_utc(value) if value is not None else None
