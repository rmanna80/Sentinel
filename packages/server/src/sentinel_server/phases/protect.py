"""Always-on protection: the watch team, automatic backups and the fail-safe.

"The watch team" is how the dashboard presents Sentinel's background workers: each has one job, a state and a
last-activity time, and they hand work to each other through the records they share (a detection becomes an
alert, an alert can become an isolation order). They are ordinary programs following fixed rules. None of
them is an AI model, and the AI assistant can neither start nor steer any of them; it only explains.
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit
from ..config import Settings
from ..db import get_db, session_scope
from ..deps import AuthContext, current_auth, settings_dep
from ..models import Alert, BehaviorDetection, Device, IntelSync, Scan, Schedule, now
from ..services import backups, failsafe
from ..services.app_settings import InvalidSetting, get_setting, integration_enabled, set_setting, validated
from ..services.notify import notify
from . import schedules as sched

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/protect", tags=["protect"])

BACKUP_KEY = "backups"
_backup_lock = threading.Lock()  # one backup at a time, however it was started


# ============================================================================ backups

def _destination(db: Session, settings: Settings) -> Path:
    text = get_setting(db, BACKUP_KEY)["destination"].strip()
    return Path(text).expanduser() if text else backups.default_destination(settings.data_dir)


def _db_path(settings: Settings) -> Path | None:
    return Path(settings.db_url.removeprefix("sqlite:///")) if settings.db_url.startswith("sqlite:///") else None


def _backup_state(db: Session) -> dict[str, Any]:
    row = db.get(IntelSync, BACKUP_KEY)
    return dict(row.data or {}) if row else {}


def run_backup(settings: Settings, started_by: str) -> backups.Snapshot | None:
    """Take a snapshot now. Copies files, so it runs outside any database transaction and never in the
    background loop's own thread. Returns None when another backup is already running."""
    if not _backup_lock.acquire(blocking=False):
        return None
    try:
        with session_scope() as db:
            cfg = get_setting(db, BACKUP_KEY)
            destination = _destination(db, settings)
        error: str | None = None
        snap: backups.Snapshot | None = None
        removed: list[str] = []
        try:
            snap = backups.create(db_path=_db_path(settings), folders=list(cfg["folders"]), destination=destination,
                                  data_dir=settings.data_dir, max_file_mb=cfg["max_file_mb"])
            removed = backups.prune(destination, cfg["keep"])
        except backups.BackupProblem as exc:
            error = str(exc)
        except OSError as exc:
            error = f"Could not write to {destination}: {exc.strerror or exc}."
        with session_scope() as db:
            row = db.get(IntelSync, BACKUP_KEY) or IntelSync(source=BACKUP_KEY, status="never", data={})
            db.add(row)
            t = now()
            data = dict(row.data or {})
            data.update({"last_attempt_at": t.isoformat(), "last_error": error})
            if snap is not None:
                data.update({"last_ok_at": t.isoformat(), "last_id": snap.id, "last_note": snap.note,
                             "last_complete": snap.complete})
            row.data, row.status, row.last_synced_at = data, "error" if error else "ok", t
            audit.record(db, started_by, "backup.failed" if error else "backup.created", "backup",
                         snap.id if snap else None,
                         {"error": error} if error else {"files": snap.files if snap else 0, "removed": removed})
            if error:
                notify(db, severity="high", kind="backup", force=True, link="/protect", title="A backup failed",
                       body=error, dedupe_key=f"backup-failed-{t:%Y%m%d%H}")
        return snap
    finally:
        _backup_lock.release()


def _backup_due(db: Session, t: datetime) -> bool:
    cfg = get_setting(db, BACKUP_KEY)
    if not cfg["enabled"]:
        return False
    last = _backup_state(db).get("last_attempt_at")
    return last is None or t - datetime.fromisoformat(last) >= timedelta(hours=cfg["every_hours"])


class BackupConfig(BaseModel):
    enabled: bool
    every_hours: int = Field(ge=1, le=168)
    keep: int = Field(ge=2, le=365)
    destination: str = Field(default="", max_length=1024)
    folders: list[str] = Field(default_factory=list, max_length=20)
    max_file_mb: int = Field(default=200, ge=1, le=10_000)


def _backup_status(db: Session, settings: Settings) -> dict[str, Any]:
    cfg = get_setting(db, BACKUP_KEY)
    destination = _destination(db, settings)
    state = _backup_state(db)
    snaps = backups.list_snapshots(destination)
    warnings: list[str] = []
    if cfg["enabled"] or snaps:
        shared = [f for f in cfg["folders"] if Path(f).exists() and destination.exists()
                  and backups.same_drive(Path(f), destination)]
        if destination.exists() and backups.same_drive(settings.data_dir, destination) and (shared or not cfg["folders"]):
            warnings.append("Backups are kept on the same drive as the originals. A failed drive, or an attacker "
                            "who can write to it, would take both. Choose a destination on another drive.")
    if cfg["enabled"] and not cfg["folders"]:
        warnings.append("Only Sentinel's own data is being backed up. Add the folders that matter to you.")
    last_ok = state.get("last_ok_at")
    next_at = None
    if cfg["enabled"]:
        base = datetime.fromisoformat(state["last_attempt_at"]) if state.get("last_attempt_at") else now()
        next_at = ((base + timedelta(hours=cfg["every_hours"])) if state.get("last_attempt_at") else now()).isoformat()
    return {"settings": cfg, "destination": str(destination), "running": _backup_lock.locked(),
            "last_ok_at": last_ok, "last_error": state.get("last_error"), "last_note": state.get("last_note"),
            "next_at": next_at, "warnings": warnings, "snapshots": [s.model_dump(mode="json") for s in snaps[:60]],
            "count": len(snaps)}


@router.get("/backups")
def backups_status(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db),
                   settings: Settings = Depends(settings_dep)) -> dict[str, Any]:
    return _backup_status(db, settings)


@router.put("/backups/settings")
def backups_configure(body: BackupConfig, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db),
                      settings: Settings = Depends(settings_dep)) -> dict[str, Any]:
    destination = Path(body.destination).expanduser() if body.destination.strip() else \
        backups.default_destination(settings.data_dir)
    if body.destination.strip() and not destination.is_absolute():
        raise HTTPException(422, "Give the destination as a full path, such as E:\\SentinelBackups.")
    if destination.exists() and not destination.is_dir():
        raise HTTPException(422, "The destination is a file, not a folder.")
    cleaned: list[str] = []
    for text in body.folders:
        try:
            folder = backups.check_folder(text, destination, settings.data_dir)
        except backups.BackupProblem as exc:
            raise HTTPException(422, str(exc)) from exc
        if str(folder) not in cleaned:
            cleaned.append(str(folder))
    try:
        value = validated(BACKUP_KEY, {**body.model_dump(), "destination": body.destination.strip(), "folders": cleaned})
    except InvalidSetting as exc:
        raise HTTPException(422, f"Invalid setting: {exc}") from exc
    set_setting(db, BACKUP_KEY, value)
    audit.record(db, auth.actor, "backup.configured", "settings", BACKUP_KEY,
                 {"enabled": value["enabled"], "folders": len(cleaned), "every_hours": value["every_hours"]})
    db.commit()
    return _backup_status(db, settings)


@router.post("/backups/run", status_code=202)
def backups_run(auth: AuthContext = Depends(current_auth), settings: Settings = Depends(settings_dep)) -> dict[str, Any]:
    if _backup_lock.locked():
        raise HTTPException(409, "A backup is already running.")
    threading.Thread(target=run_backup, args=(settings, auth.actor), name="sentinel-backup", daemon=True).start()
    return {"started": True}


class RestoreRequest(BaseModel):
    folder_index: int = Field(ge=0, le=64)
    confirm: Literal["restore"]   # the dashboard sends this only after the person has read what will happen


@router.post("/backups/{snapshot_id}/restore")
def backups_restore(snapshot_id: str, body: RestoreRequest, auth: AuthContext = Depends(current_auth),
                    db: Session = Depends(get_db), settings: Settings = Depends(settings_dep)) -> dict[str, Any]:
    """Copy one folder out of a backup into a NEW folder beside the original. A person asks for each restore;
    nothing in Sentinel restores by itself."""
    destination = _destination(db, settings)
    db.rollback()  # copying can take a while: do not sit in a transaction
    try:
        result = backups.restore_folder(destination, snapshot_id, body.folder_index)
    except backups.BackupProblem as exc:
        raise HTTPException(409, str(exc)) from exc
    audit.record(db, auth.actor, "backup.restored", "backup", snapshot_id,
                 {"original": result["original"], "restored_to": result["restored_to"]})
    db.commit()
    return result


# ============================================================================ fail-safe

class Reason(BaseModel):
    reason: str = Field(default="", max_length=300)


def _act(db: Session, action: Literal["isolate", "release", "drill"], auth: AuthContext, reason: str) -> dict[str, Any]:
    try:
        out = failsafe.request(db, action, auth.actor, reason)
    except failsafe.Refused as exc:
        raise HTTPException(409, str(exc)) from exc
    db.commit()
    return out


@router.get("/failsafe")
def failsafe_status(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict[str, Any]:
    return failsafe.public(db)


@router.post("/failsafe/isolate")
def failsafe_isolate(body: Reason, auth: AuthContext = Depends(current_auth),
                     db: Session = Depends(get_db)) -> dict[str, Any]:
    return _act(db, "isolate", auth, body.reason or "Isolated by hand from the dashboard")


@router.post("/failsafe/release")
def failsafe_release(body: Reason, auth: AuthContext = Depends(current_auth),
                     db: Session = Depends(get_db)) -> dict[str, Any]:
    return _act(db, "release", auth, body.reason or "Reconnected from the dashboard")


@router.post("/failsafe/drill")
def failsafe_drill(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict[str, Any]:
    return _act(db, "drill", auth, "Drill: isolate for 60 seconds, then reconnect")


class Arm(BaseModel):
    armed: bool
    on_known_bad_file: bool = True
    on_critical_behaviour: bool = True


@router.put("/failsafe/settings")
def failsafe_configure(body: Arm, auth: AuthContext = Depends(current_auth),
                     db: Session = Depends(get_db)) -> dict[str, Any]:
    current = get_setting(db, failsafe.KEY)
    set_setting(db, failsafe.KEY, validated(failsafe.KEY, {**current, "on_known_bad_file": body.on_known_bad_file,
                                                           "on_critical_behaviour": body.on_critical_behaviour}))
    failsafe.set_armed(db, body.armed, auth.actor)
    db.commit()
    return failsafe.public(db)


class Dismiss(BaseModel):
    key: str = Field(pattern=r"^(alert|behaviour):\d{1,12}$")


@router.post("/failsafe/dismiss")
def failsafe_dismiss(body: Dismiss, auth: AuthContext = Depends(current_auth),
                     db: Session = Depends(get_db)) -> dict[str, Any]:
    failsafe.dismiss(db, body.key, auth.actor)
    db.commit()
    return failsafe.public(db)


# --- the responder's two endpoints. Loopback only by construction (the server listens on 127.0.0.1), and
# --- authenticated with a secret that only administrators on this computer can read.

def _responder(request: Request, db: Session = Depends(get_db)) -> None:
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer ") or not failsafe.responder_authenticated(db, header.removeprefix("Bearer ").strip()):
        raise HTTPException(401, "Responder credential required")


class ResponderPoll(BaseModel):
    version: str = Field(max_length=32)
    can_act: bool
    problem: str = Field(default="", max_length=300)
    isolated: bool = False


class ResponderReport(BaseModel):
    order_id: int
    ok: bool
    detail: str = Field(default="", max_length=500)


@router.post("/responder/poll")
def responder_poll(body: ResponderPoll, _: None = Depends(_responder), db: Session = Depends(get_db)) -> dict[str, Any]:
    order = failsafe.responder_poll(db, version=body.version, can_act=body.can_act, problem=body.problem,
                                    isolated=body.isolated)
    db.commit()
    # Only the action name crosses to the responder. It takes no parameters, paths or commands from here.
    return {"order": {"id": order["id"], "action": order["action"]} if order else None}


@router.post("/responder/report", status_code=204)
def responder_report(body: ResponderReport, _: None = Depends(_responder), db: Session = Depends(get_db)) -> None:
    failsafe.responder_report(db, order_id=body.order_id, ok=body.ok, detail=body.detail)
    db.commit()


# ============================================================================ the watch team

class Member(BaseModel):
    key: str
    name: str
    job: str
    state: Literal["working", "off", "problem"]
    detail: str
    last_activity: datetime | None
    hands_to: str | None
    fix: str | None            # where to go to turn it on or repair it


def _team(db: Session, settings: Settings) -> list[Member]:
    t = now()
    devices = list(db.execute(select(Device).where(Device.is_active.is_(True))).scalars())
    ids = [d.id for d in devices]
    out: list[Member] = []

    live = [d for d in devices if d.sensor_status_at and t - d.sensor_status_at < timedelta(minutes=10)
            and (d.sensor_status or {}).get("running")]
    seen = max((d.sensor_status_at for d in devices if d.sensor_status_at), default=None)
    out.append(Member(
        key="watcher", name="Watcher", job="Watches what programs do on each computer, as it happens (Sentinel X).",
        state="working" if live else "off", last_activity=seen, hands_to="Investigator",
        detail=(f"Live on {len(live)} of {len(devices)} computer{'s' if len(devices) != 1 else ''}." if live
                else "Live monitoring is not running. Start the agent with --telemetry (scripts\\start.ps1 -Telemetry)."),
        fix=None if live else "/behavior"))

    active = list(db.execute(select(Schedule).where(Schedule.enabled.is_(True))).scalars())
    last_scan = db.execute(select(func.max(Scan.completed_at)).where(Scan.device_id.in_(ids))).scalar() if ids else None
    nxt = min((s.next_run_at for s in active if s.next_run_at), default=None)
    out.append(Member(
        key="scanner", name="Inspector", job="Re-checks every setting on a schedule, so a change is noticed.",
        state="working" if active else "off", last_activity=last_scan, hands_to="Vulnerability hunter",
        detail=(f"{len(active)} schedule{'s' if len(active) != 1 else ''} running. Next check {nxt:%b %d, %H:%M} UTC."
                if active and nxt else "No scans are scheduled, so checks only happen when you start one."),
        fix=None if active else "/schedules"))

    lookups = [s for s in ("osv", "nvd", "msrc", "kev", "epss") if integration_enabled(db, s)]
    queue = db.get(IntelSync, "vuln_queue")
    out.append(Member(
        key="hunter", name="Vulnerability hunter",
        job="Compares installed programs with newly published weaknesses, every day, without a new scan.",
        state="working" if lookups else "off", last_activity=queue.last_synced_at if queue else None,
        hands_to="Investigator",
        detail=(f"{len(lookups)} of 5 public sources on." if lookups
                else "Vulnerability lookups are off, so newly published weaknesses are not being checked."),
        fix=None if len(lookups) == 5 else "/integrations"))

    open_alerts = db.execute(select(func.count(Alert.id)).where(
        Alert.status.in_(("new", "acknowledged", "investigating")))).scalar_one()
    newest = max(filter(None, [db.execute(select(func.max(Alert.detected_at))).scalar(),
                               db.execute(select(func.max(BehaviorDetection.created_at))).scalar()]), default=None)
    out.append(Member(
        key="investigator", name="Investigator",
        job="Applies the detection rules to what the others collect, and groups related alerts into incidents.",
        state="working", last_activity=newest, hands_to="Responder",
        detail=(f"{open_alerts} alert{'s' if open_alerts != 1 else ''} open. Runs every "
                f"{settings.scheduler_tick_seconds} seconds."),
        fix=None))

    b = _backup_status(db, settings)
    out.append(Member(
        key="backup", name="Backup keeper", job="Keeps dated copies of Sentinel's data and the folders you chose.",
        state="problem" if b["last_error"] else "working" if b["settings"]["enabled"] else "off",
        last_activity=datetime.fromisoformat(b["last_ok_at"]) if b["last_ok_at"] else None, hands_to=None,
        detail=(b["last_error"] or (f"{b['count']} backup{'s' if b['count'] != 1 else ''} kept, a new one every "
                                    f"{b['settings']['every_hours']} hours." if b["settings"]["enabled"]
                                    else "Automatic backups are off.")),
        fix=None if b["settings"]["enabled"] and not b["last_error"] else "/protect"))

    f = failsafe.public(db, t)
    if f["state"] == "isolated":
        state, detail = "working", "This computer is isolated from the network. Reconnect it when you are sure."
    elif not f["responder"]["running"]:
        state, detail = ("problem" if f["armed"] else "off"), f["responder"]["detail"]
    elif f["armed"]:
        state, detail = "working", "Armed: will cut the network by itself on the listed near-certain signs."
    else:
        state, detail = "working", "Ready, not armed: it acts only when you press Isolate."
    last = f["history"][0]["at"] if f["history"] else None
    out.append(Member(
        key="responder", name="Responder", job="Cuts a computer off the network when an intrusion is near-certain.",
        state=state, detail=detail, last_activity=datetime.fromisoformat(last) if last else None, hands_to=None,
        fix="/protect" if state != "working" else None))
    return out


@router.get("/team", response_model=list[Member])
def team(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db),
         settings: Settings = Depends(settings_dep)) -> list[Member]:
    return _team(db, settings)


@router.post("/autopilot")
def autopilot(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict[str, Any]:
    """Give every computer that has no schedule an hourly settings check and a daily full scan. Existing
    schedules are left exactly as they are."""
    t = now()
    created: list[str] = []
    for device in db.execute(select(Device).where(Device.is_active.is_(True))).scalars():
        if db.execute(select(Schedule.id).where(Schedule.device_id == device.id).limit(1)).first():
            continue
        for name, scan_type, frequency, at in ((f"Hourly check: {device.name}", "posture", "hourly", "00:00"),
                                               (f"Daily full scan: {device.name}", "full", "daily", "12:00")):
            s = Schedule(name=name[:128], device_id=device.id, scan_type=scan_type, frequency=frequency,
                         time_of_day=at, timezone=sched.DEFAULT_TZ, enabled=True, created_by=auth.user.id)
            s.next_run_at = sched.next_run_for(s, t)
            db.add(s)
            created.append(name)
    if created:
        audit.record(db, auth.actor, "autopilot.schedules_created", "schedule", None, {"created": created})
    db.commit()
    return {"created": created}


# ============================================================================ background

def tick(db: Session) -> None:
    """Every scheduler tick: decide about the fail-safe, and start a backup if one is due."""
    failsafe.evaluate(db)
    if _backup_due(db, now()) and not _backup_lock.locked():
        from ..config import get_settings

        threading.Thread(target=run_backup, args=(get_settings(), "system"), name="sentinel-backup", daemon=True).start()
