"""Sentinel X behavioural detections: the read/triage API for conclusions shipped by the agent's engine.

The agent posts detections to ``/api/agent/detections`` (device-authenticated, in :mod:`..api.agent`); this
module is the user side — listing, filtering, viewing the evidence, and acknowledging or dismissing. Nothing
here runs anything: a detection's ``events`` and ``process_tree`` are stored evidence, shown for review only.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sentinel_core.telemetry import SensorStatus
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .. import audit
from ..db import get_db
from ..deps import AuthContext, current_auth
from ..models import BehaviorDetection, Device, now

router = APIRouter(prefix="/api/behavior", tags=["behavior"])

SEVERITIES = ("critical", "high", "medium", "low", "info")


class DetectionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    device_id: int | None
    rule_id: str
    title: str
    summary: str
    severity: str
    confidence: str
    technique_ids: list[str]
    technique_names: list[str]
    host: str
    first_ts: datetime
    last_ts: datetime
    count: int
    status: str
    created_at: datetime


class DetectionDetail(DetectionOut):
    explanation: str
    process_guids: list[str]
    events: list[dict[str, Any]]
    process_tree: list[dict[str, Any]]


class DetectionPage(BaseModel):
    items: list[DetectionOut]
    total: int


class StatusUpdate(BaseModel):
    status: str = Field(pattern=r"^(new|acknowledged|dismissed)$")


class RuleCount(BaseModel):
    rule_id: str
    title: str
    count: int


class BehaviorSummary(BaseModel):
    total: int
    new: int
    acknowledged: int
    dismissed: int
    by_severity: dict[str, int]
    hosts: int
    top_rules: list[RuleCount]
    note: str


# --------------------------------------------------------------------------- routes


@router.get("/detections", response_model=DetectionPage)
def list_detections(
    status_filter: str | None = Query(None, alias="status"),
    severity: str | None = None,
    host: str | None = None,
    q: str | None = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    auth: AuthContext = Depends(current_auth),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(BehaviorDetection)
    if status_filter == "all":
        pass
    elif status_filter:
        stmt = stmt.where(BehaviorDetection.status == status_filter)
    else:
        stmt = stmt.where(BehaviorDetection.status != "dismissed")  # default view hides dismissed
    if severity:
        stmt = stmt.where(BehaviorDetection.severity == severity)
    if host:
        stmt = stmt.where(BehaviorDetection.host == host)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(BehaviorDetection.title.ilike(like), BehaviorDetection.summary.ilike(like)))
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    items = db.execute(
        stmt.order_by(BehaviorDetection.last_ts.desc()).limit(limit).offset(offset)
    ).scalars().all()
    return {"items": items, "total": total}


@router.get("/detections/{detection_id}", response_model=DetectionDetail)
def get_detection(detection_id: int, auth: AuthContext = Depends(current_auth),
                  db: Session = Depends(get_db)) -> BehaviorDetection:
    det = db.get(BehaviorDetection, detection_id)
    if det is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such detection")
    return det


@router.patch("/detections/{detection_id}", response_model=DetectionDetail)
def update_detection(detection_id: int, body: StatusUpdate, auth: AuthContext = Depends(current_auth),
                     db: Session = Depends(get_db)) -> BehaviorDetection:
    det = db.get(BehaviorDetection, detection_id)
    if det is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such detection")
    det.status = body.status
    audit.record(db, auth.actor, "behavior.detection_status_changed", "behavior_detection", det.id,
                 {"status": body.status})
    db.commit()
    db.refresh(det)
    return det


@router.get("/summary", response_model=BehaviorSummary)
def behavior_summary(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> BehaviorSummary:
    def count_where(*where: Any) -> int:
        return db.execute(select(func.count(BehaviorDetection.id)).where(*where)).scalar_one()

    open_only = BehaviorDetection.status != "dismissed"
    by_severity = {
        sev: count_where(BehaviorDetection.severity == sev, open_only) for sev in SEVERITIES
    }
    top = db.execute(
        select(BehaviorDetection.rule_id, func.min(BehaviorDetection.title), func.count(BehaviorDetection.id))
        .where(open_only).group_by(BehaviorDetection.rule_id)
        .order_by(func.count(BehaviorDetection.id).desc()).limit(5)
    ).all()
    return BehaviorSummary(
        total=count_where(),
        new=count_where(BehaviorDetection.status == "new"),
        acknowledged=count_where(BehaviorDetection.status == "acknowledged"),
        dismissed=count_where(BehaviorDetection.status == "dismissed"),
        by_severity=by_severity,
        hosts=db.execute(select(func.count(func.distinct(BehaviorDetection.host)))).scalar_one(),
        top_rules=[RuleCount(rule_id=r, title=t or r, count=c) for r, t, c in top],
        note="Behavioural detections correlated from OS telemetry on your devices. These are conclusions with "
             "evidence, not raw events; investigate before acting. Nothing is remediated automatically.",
    )


# --------------------------------------------------------------------------- sensor health

SENSOR_STALE_AFTER = timedelta(minutes=10)  # several missed cycles: the agent is stopped, asleep or cut off
SENSOR_LAG_WARN = timedelta(minutes=5)


class SensorOut(BaseModel):
    device_id: int
    device: str
    state: Literal["off", "ok", "waiting", "behind", "error", "silent"]
    explanation: str
    reported_at: datetime | None
    collector: str | None = None
    events_last_cycle: int | None = None
    newest_event_at: datetime | None = None
    waiting: int | None = None
    rule_errors: int | None = None
    dropped_future_events: int | None = None
    baseline_ready: bool | None = None


def sensor_view(device: Device, at: datetime) -> SensorOut:
    """Turn a device's last self-report into one state and a sentence a person can act on."""
    raw, received = device.sensor_status, device.sensor_status_at
    if not isinstance(raw, dict) or received is None:
        return SensorOut(device_id=device.id, device=device.name, state="off", reported_at=None,
                         explanation="Sentinel X has not reported from this device. It is off until you run the agent "
                                     "with telemetry switched on.")
    try:
        status_ = SensorStatus.model_validate(raw)
    except ValueError:
        return SensorOut(device_id=device.id, device=device.name, state="error", reported_at=received,
                         explanation="The last report from this device could not be read.")
    common = {"device_id": device.id, "device": device.name, "reported_at": received, "collector": status_.collector,
              "events_last_cycle": status_.events, "newest_event_at": status_.newest_event_at,
              "waiting": status_.waiting, "rule_errors": status_.rule_errors,
              "dropped_future_events": status_.dropped_future_events, "baseline_ready": status_.baseline_ready}
    if at - received > SENSOR_STALE_AFTER:
        minutes = int((at - received).total_seconds() // 60)
        return SensorOut(state="silent", explanation=(
            f"No report for {minutes} minutes. The agent is stopped, the computer is asleep or off, or it cannot "
            "reach the server. Nothing on this device is being watched until it reports again."), **common)
    if not status_.ok:
        return SensorOut(state="error", explanation=(
            f"The sensor is running but could not read telemetry: {status_.error or 'no reason given'}"), **common)
    if status_.newest_event_at is not None and status_.cycle_at - status_.newest_event_at > SENSOR_LAG_WARN \
            and status_.events > 0:
        behind = int((status_.cycle_at - status_.newest_event_at).total_seconds() // 60)
        return SensorOut(state="behind", explanation=(
            f"The sensor is reading events from {behind} minutes ago: it is working through a backlog, so a "
            "detection would arrive that much later."), **common)
    if status_.waiting:
        return SensorOut(state="waiting", explanation=(
            f"{status_.waiting} detection(s) are held on the device and will be sent again shortly."), **common)
    notes = []
    if status_.rule_errors:
        notes.append(f"{status_.rule_errors} event(s) made a rule fail and were skipped by that rule")
    if status_.dropped_future_events:
        notes.append(f"{status_.dropped_future_events} event(s) with a future timestamp were ignored")
    return SensorOut(state="ok", explanation="Reading telemetry and reporting normally."
                     + (" Note: " + "; ".join(notes) + "." if notes else ""), **common)


@router.get("/sensors", response_model=list[SensorOut])
def list_sensors(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> list[SensorOut]:
    devices = db.execute(select(Device).where(Device.is_active.is_(True)).order_by(Device.name, Device.id)).scalars()
    at = now()
    return [sensor_view(d, at) for d in devices]
