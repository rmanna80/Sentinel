"""The fail-safe: cutting a computer off the network when an intrusion is near-certain.

The owner decided (2026-12-25) that Sentinel may take ONE action by itself, on a short list of near-certain
signs: isolate the computer from every network. Everything else about response still needs a person. This
module is the decision and the record; it changes nothing on any computer. The change is made by a separate
program, ``sentinel-responder``, which knows two actions (isolate, release) and takes no other instruction.

Why isolation and not shutting down: it stops an attacker's access and data leaving just as completely,
keeps what is in memory for investigation, survives a restart, and is undone with one click. Shutting down
destroys evidence and the attacker's foothold starts again when the computer does.

Rules this module keeps:

* Off until armed. Arming is recorded in the audit log with who did it.
* It acts alone only on ``TRIGGERS`` below, and only on something that appeared AFTER arming. Old alerts
  never fire it.
* It never releases by itself. Only a signed-in person ends an isolation.
* It never orders anything unless a responder is running to carry it out, and says so when it could not act.
* Every order, result and refusal is written to the audit log and kept in the history shown to the owner.
* The AI assistant has no path to any function here.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..models import Alert, BehaviorDetection, IntelSync, now
from .app_settings import get_setting
from .notify import notify

KEY = "failsafe"
FRESH = timedelta(minutes=30)          # a trigger older than this is history, not an emergency
RESPONDER_ALIVE = timedelta(seconds=90)
HISTORY = 60

State = Literal["normal", "isolate_ordered", "isolated", "release_ordered", "drill_ordered"]


class Trigger(BaseModel):
    key: str                # "alert:12" / "behaviour:7": stable, so one event can fire at most once
    kind: Literal["known_bad_file", "critical_behaviour"]
    title: str
    device_id: int | None
    seen_at: datetime
    link: str
    why: str


# The whole list. Each is a sign with a specific, checkable cause, rated high confidence by the rule that
# raised it. Heuristics ("a sign-in after several failures") are deliberately absent: they ask a person.
TRIGGERS: dict[str, str] = {
    "known_bad_file": "A file on the computer matched a hash you yourself imported as known-malicious.",
    "critical_behaviour": "Live monitoring (Sentinel X) raised a detection rated both critical and high confidence.",
}


def _row(db: Session, *, lock: bool = False) -> IntelSync:
    row = db.get(IntelSync, KEY, with_for_update=lock)
    if row is None:
        row = IntelSync(source=KEY, status="normal", data={})
        db.add(row)
    return row


def _data(row: IntelSync) -> dict[str, Any]:
    # A deep copy: the stored value's own lists must never be changed in place, or the database layer sees
    # "the same object" on save and writes nothing.
    d = copy.deepcopy(dict(row.data or {}))
    d.setdefault("state", "normal")
    d.setdefault("order", None)
    d.setdefault("order_seq", 0)
    d.setdefault("handled", [])
    d.setdefault("history", [])
    d.setdefault("responder", None)
    d.setdefault("armed_at", None)
    return d


def _save(row: IntelSync, d: dict[str, Any]) -> None:
    d["history"] = d["history"][-HISTORY:]
    d["handled"] = d["handled"][-500:]
    row.data = d
    row.status = d["state"]
    row.last_synced_at = now()


def _log(db: Session, d: dict[str, Any], event: str, by: str, detail: str, t: datetime) -> None:
    d["history"].append({"at": t.isoformat(), "event": event, "by": by, "detail": detail})
    audit.record(db, by, f"failsafe.{event}", "failsafe", None, {"detail": detail})


def find_triggers(db: Session, since: datetime, settings: dict[str, Any], t: datetime) -> list[Trigger]:
    """Near-certain signs that appeared after ``since`` and are still fresh and unhandled by a person."""
    floor = max(since, t - FRESH)
    out: list[Trigger] = []
    if settings.get("on_known_bad_file", True):
        for a in db.execute(select(Alert).where(
                Alert.rule_id == "det.ioc_hash_match", Alert.confidence == "high", Alert.status == "new",
                Alert.detected_at >= floor).order_by(Alert.id)).scalars():
            out.append(Trigger(key=f"alert:{a.id}", kind="known_bad_file", title=a.title, device_id=a.device_id,
                               seen_at=a.detected_at, link=f"/threats/alerts/{a.id}", why=TRIGGERS["known_bad_file"]))
    if settings.get("on_critical_behaviour", True):
        for b in db.execute(select(BehaviorDetection).where(
                BehaviorDetection.severity == "critical", BehaviorDetection.confidence == "high",
                BehaviorDetection.status == "new", BehaviorDetection.created_at >= floor)
                .order_by(BehaviorDetection.id)).scalars():
            out.append(Trigger(key=f"behaviour:{b.id}", kind="critical_behaviour", title=b.title,
                               device_id=b.device_id, seen_at=b.created_at, link="/behavior",
                               why=TRIGGERS["critical_behaviour"]))
    return out


def responder_alive(d: dict[str, Any], t: datetime) -> bool:
    r = d.get("responder")
    if not r or not r.get("can_act"):
        return False
    return t - datetime.fromisoformat(r["last_seen"]) <= RESPONDER_ALIVE


def evaluate(db: Session, t: datetime | None = None) -> None:
    """Called often. Orders isolation when armed, a responder is running and a new near-certain sign exists."""
    t = t or now()
    settings = get_setting(db, KEY)
    row = _row(db)
    d = _data(row)
    if not settings["armed"]:
        if d["armed_at"] is not None:
            d["armed_at"] = None
            _save(row, d)
        return
    if d["armed_at"] is None:   # armed through the generic settings page: the clock starts now
        d["armed_at"] = t.isoformat()
        _save(row, d)
    if d["state"] != "normal":
        return
    new = [x for x in find_triggers(db, datetime.fromisoformat(d["armed_at"]), settings, t)
           if x.key not in d["handled"]]
    if not new:
        return
    first = new[0]
    d["handled"].extend(x.key for x in new)
    if not responder_alive(d, t):
        _log(db, d, "could_not_act", "system",
             f"{first.title}: the fail-safe is armed but no responder is running on this computer, so nothing "
             "was changed. Disconnect the network cable or Wi-Fi by hand if you believe this is real.", t)
        notify(db, severity="critical", kind="failsafe", force=True, link="/protect",
               title="Fail-safe could not act: disconnect this computer by hand",
               body=f"{first.title}. The responder that cuts the network is not running.",
               dedupe_key=f"failsafe-noact-{first.key}")
        _save(row, d)
        return
    _order(db, d, "isolate", "system", f"Automatic: {first.title}", t, trigger=first)
    notify(db, severity="critical", kind="failsafe", force=True, link="/protect",
           title="Fail-safe is cutting this computer off the network",
           body=f"{first.title}. {first.why} Open Sentinel to review it and to reconnect.",
           dedupe_key=f"failsafe-isolate-{first.key}")
    _save(row, d)


def _order(db: Session, d: dict[str, Any], action: str, by: str, reason: str, t: datetime,
           trigger: Trigger | None = None) -> None:
    d["order_seq"] += 1
    d["order"] = {"id": d["order_seq"], "action": action, "reason": reason, "by": by, "at": t.isoformat(),
                  "trigger": trigger.model_dump(mode="json") if trigger else None}
    d["state"] = {"isolate": "isolate_ordered", "release": "release_ordered", "drill": "drill_ordered"}[action]
    _log(db, d, f"{action}_ordered", by, reason, t)


class Refused(Exception):
    """A request that does not fit the current state, said in plain words."""


def request(db: Session, action: Literal["isolate", "release", "drill"], by: str, reason: str) -> dict[str, Any]:
    """A signed-in person asks for an action."""
    t = now()
    row = _row(db, lock=True)
    d = _data(row)
    allowed = {"isolate": ("normal",), "drill": ("normal",), "release": ("isolated", "isolate_ordered")}[action]
    if d["state"] not in allowed:
        raise Refused({"isolate": "This computer is already isolated or about to be.",
                       "drill": "A drill can only start while the computer is connected normally.",
                       "release": "This computer is not isolated."}[action])
    if not responder_alive(d, t):
        raise Refused("The responder is not running on this computer, so Sentinel cannot change the network. "
                      "Install it with scripts\\install-responder.ps1 (run as administrator)."
                      + (" To reconnect by hand, run scripts\\release-isolation.ps1 as administrator."
                         if action == "release" else ""))
    _order(db, d, action, by, reason.strip()[:300] or "No reason given", t)
    _save(row, d)
    return public(db, t)


def dismiss(db: Session, key: str, by: str) -> None:
    """A person looked at a sign and decided it is not a reason to isolate."""
    row = _row(db, lock=True)
    d = _data(row)
    if key not in d["handled"]:
        d["handled"].append(key)
        _log(db, d, "sign_dismissed", by, key, now())
        _save(row, d)


def set_armed(db: Session, armed: bool, by: str) -> None:
    from .app_settings import set_setting, validated

    t = now()
    settings = get_setting(db, KEY)
    if settings["armed"] == armed:
        return
    set_setting(db, KEY, validated(KEY, {**settings, "armed": armed}))
    row = _row(db, lock=True)
    d = _data(row)
    d["armed_at"] = t.isoformat() if armed else None
    _log(db, d, "armed" if armed else "disarmed", by,
         "Sentinel may now isolate this computer by itself on the listed signs." if armed
         else "Sentinel will not isolate by itself; it will ask.", t)
    _save(row, d)


# ------------------------------------------------------------------ the responder's side

def new_responder_token(db: Session) -> str:
    """Mint the secret the responder presents. Only its hash is stored; the caller writes the token to a file
    that only administrators can read."""
    token = secrets.token_urlsafe(40)
    row = _row(db, lock=True)
    d = _data(row)
    d["token_sha256"] = hashlib.sha256(token.encode()).hexdigest()
    _log(db, d, "responder_enrolled", "local-cli", "A new responder credential was issued.", now())
    _save(row, d)
    return token


def responder_authenticated(db: Session, presented: str) -> bool:
    expected = _data(_row(db)).get("token_sha256")
    if not expected or not presented:
        return False
    return hmac.compare_digest(hashlib.sha256(presented.encode()).hexdigest(), expected)


def responder_poll(db: Session, *, version: str, can_act: bool, problem: str, isolated: bool) -> dict[str, Any] | None:
    """The responder checks in. Returns the order it should carry out, if any."""
    t = now()
    row = _row(db, lock=True)
    d = _data(row)
    d["responder"] = {"last_seen": t.isoformat(), "version": version[:32], "can_act": bool(can_act),
                      "problem": problem[:300], "isolated": bool(isolated)}
    _save(row, d)
    db.flush()
    evaluate(db, t)
    d = _data(_row(db))
    return d["order"] if d["state"].endswith("_ordered") else None


def responder_report(db: Session, *, order_id: int, ok: bool, detail: str) -> None:
    t = now()
    row = _row(db, lock=True)
    d = _data(row)
    order = d.get("order")
    if not order or order["id"] != order_id or not d["state"].endswith("_ordered"):
        return  # a late or repeated report for an order that is no longer current
    action = order["action"]
    detail = detail[:500]
    if ok:
        d["state"] = {"isolate": "isolated", "release": "normal", "drill": "normal"}[action]
        _log(db, d, {"isolate": "isolated", "release": "released", "drill": "drill_passed"}[action], "responder", detail, t)
    else:
        d["state"] = {"isolate": "normal", "release": "isolated", "drill": "normal"}[action]
        _log(db, d, f"{action}_failed", "responder", detail, t)
        notify(db, severity="critical", kind="failsafe", force=True, link="/protect",
               title={"isolate": "Fail-safe FAILED to isolate this computer: disconnect it by hand",
                      "release": "Could not reconnect this computer",
                      "drill": "The fail-safe drill failed"}[action],
               body=detail, dedupe_key=f"failsafe-fail-{order_id}")
    if d["state"] in ("normal", "isolated"):
        d["order"] = None if d["state"] == "normal" else order
    _save(row, d)


def public(db: Session, t: datetime | None = None) -> dict[str, Any]:
    """Everything the dashboard shows about the fail-safe."""
    t = t or now()
    settings = get_setting(db, KEY)
    d = _data(_row(db))
    r = d.get("responder")
    alive = responder_alive(d, t)
    since = datetime.fromisoformat(d["armed_at"]) if d["armed_at"] else t - FRESH
    signs = [x for x in find_triggers(db, since if settings["armed"] else t - FRESH, settings, t)
             if x.key not in d["handled"]]
    if r is None:
        responder = {"installed": False, "running": False, "detail": "Not installed. Without it Sentinel cannot "
                     "change the network; it can only tell you.", "last_seen": None, "version": None}
    else:
        responder = {"installed": True, "running": alive, "last_seen": r["last_seen"], "version": r["version"],
                     "detail": ("Running and able to act." if alive else
                                r.get("problem") or "Installed, but it has not checked in for over a minute.")}
    return {
        "state": d["state"], "armed": settings["armed"], "armed_at": d["armed_at"],
        "on_known_bad_file": settings["on_known_bad_file"],
        "on_critical_behaviour": settings["on_critical_behaviour"],
        "triggers": [{"kind": k, "what": v} for k, v in TRIGGERS.items()],
        "order": d["order"], "responder": responder,
        "signs": [x.model_dump(mode="json") for x in signs],
        "history": list(reversed(d["history"]))[:20],
        "ready": bool(settings["armed"] and alive),
    }
