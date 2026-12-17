"""The overview in plain words, for someone who has never seen a security dashboard.

Everything here is derived from records Sentinel already holds, by fixed rules: no model writes these
sentences and nothing is estimated. The aim is to answer three questions a newcomer has, in order:

1. *Am I OK?* One verdict and one sentence (:func:`verdict`).
2. *Are the basics in place?* Antivirus, firewall, updates and so on, each as working / needs attention /
   not checked (:func:`essentials`). "Not checked" is never shown as a pass.
3. *What do I do next?* The first-run steps (:func:`getting_started`) and what today's vulnerability data
   says about this machine (:func:`whats_new`).
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import (
    Alert,
    BehaviorDetection,
    CheckRun,
    Device,
    FindingRecord,
    IntelSync,
    Scan,
    Schedule,
    SoftwareRecord,
    now,
)
from .app_settings import integration_enabled
from .findings import OPEN
from .scoring import POSTURE_SCAN_TYPES, STALE_AFTER

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
VULN_SOURCES = ("osv", "msrc", "nvd", "kev", "epss")


class Verdict(BaseModel):
    level: Literal["good", "attention", "risk", "unknown"]
    headline: str
    detail: str
    next_step: str
    next_link: str


class Essential(BaseModel):
    key: str
    label: str
    what: str  # one sentence: what this protection is, for someone who has not heard of it
    # "accepted": Sentinel found a problem here and the owner chose to live with it. Never shown as working.
    state: Literal["ok", "problem", "accepted", "unknown"]
    detail: str
    link: str | None = None


class Step(BaseModel):
    key: str
    label: str
    why: str
    done: bool
    link: str


class NewVulnerability(BaseModel):
    finding_id: int
    title: str
    severity: str
    device: str
    software: str | None
    cve_id: str | None
    known_exploited: bool
    first_seen_at: datetime
    published: str | None


class WhatsNew(BaseModel):
    lookups_on: bool
    sources_on: list[str]
    sources_off: list[str]
    last_checked_at: datetime | None  # the most recent successful download from any switched-on source
    days: int
    new_for_you: list[NewVulnerability]
    new_for_you_total: int
    known_exploited_open: int
    catalog_additions: int | None  # entries added to the known-exploited list in the window; None when not loaded
    programs_checked: int
    programs_total: int
    summary: str


class Briefing(BaseModel):
    verdict: Verdict
    essentials: list[Essential]
    getting_started: list[Step]
    setup_complete: bool
    whats_new: WhatsNew


# One row per protection a non-specialist would recognise. ``checks`` are tried in order; the first one that
# applies to the device decides the row. Wording avoids product jargon on purpose.
ESSENTIALS: tuple[dict[str, Any], ...] = (
    {"key": "antivirus", "label": "Antivirus", "checks": ("win.defender.status", "malware.clamav"),
     "what": "Software that blocks known malicious programs."},
    {"key": "firewall", "label": "Firewall", "checks": ("win.firewall.profiles", "linux.firewall"),
     "what": "Stops other devices on the network from connecting to this one uninvited."},
    {"key": "updates", "label": "System updates", "checks": ("win.os.updates", "linux.updates"),
     "what": "Security fixes from the maker of the operating system."},
    {"key": "encryption", "label": "Disk encryption", "checks": ("win.bitlocker",),
     "what": "Keeps your files unreadable if the computer is lost or stolen."},
    {"key": "accounts", "label": "Accounts and passwords",
     "checks": ("win.accounts", "win.password_policy", "linux.accounts"),
     "what": "Who can sign in to this computer and how strong their passwords must be."},
    {"key": "remote", "label": "Remote access", "checks": ("win.rdp", "linux.ssh_config"),
     "what": "Whether, and how safely, this computer can be controlled from another one."},
    {"key": "startup", "label": "Programs that start by themselves", "checks": ("win.startup", "proc.suspicious_locations"),
     "what": "What runs automatically when the computer starts; malware likes to hide here."},
    {"key": "legacy", "label": "Outdated features", "checks": ("win.smb1", "win.wdigest"),
     "what": "Old Windows features that attackers rely on, such as SMB version 1, are switched off."},
    {"key": "kernel", "label": "System self-protection", "checks": ("linux.kernel_hardening",),
     "what": "Built-in Linux protections that make attacks harder are switched on."},
    {"key": "secure_boot", "label": "Secure start-up", "checks": ("win.secureboot",),
     "what": "Checks that the computer starts with software its maker trusts."},
)


def _latest_posture_scans(db: Session, device_ids: list[int]) -> list[Scan]:
    out = []
    for device_id in device_ids:
        scan = db.execute(select(Scan).where(
            Scan.device_id == device_id, Scan.scan_type.in_(POSTURE_SCAN_TYPES),
            Scan.status.in_(("completed", "partial"))).order_by(Scan.completed_at.desc()).limit(1)).scalar_one_or_none()
        if scan is not None:
            out.append(scan)
    return out


def essentials(db: Session, device_ids: list[int]) -> list[Essential]:
    scans = _latest_posture_scans(db, device_ids)
    if not scans:
        return []
    runs: dict[str, list[CheckRun]] = {}
    for run in db.execute(select(CheckRun).where(CheckRun.scan_id.in_([s.id for s in scans]))).scalars():
        runs.setdefault(run.check_id, []).append(run)
    open_by_check: dict[str, list[FindingRecord]] = {}
    for f in db.execute(select(FindingRecord).where(
            FindingRecord.device_id.in_(device_ids), FindingRecord.status.in_(OPEN - {"accepted_risk"}),
            FindingRecord.severity != "info")).scalars():
        open_by_check.setdefault(f.check_id, []).append(f)
    accepted_by_check: dict[str, list[FindingRecord]] = {}
    for f in db.execute(select(FindingRecord).where(
            FindingRecord.device_id.in_(device_ids), FindingRecord.status == "accepted_risk",
            FindingRecord.severity != "info")).scalars():
        accepted_by_check.setdefault(f.check_id, []).append(f)

    rows: list[Essential] = []
    for spec in ESSENTIALS:
        applicable = [r for cid in spec["checks"] for r in runs.get(cid, []) if r.status != "not_applicable"]
        if not applicable:
            continue  # this protection does not exist on these devices (Remote Desktop on Windows Home, say)
        problems = sorted((f for cid in spec["checks"] for f in open_by_check.get(cid, [])),
                          key=lambda f: SEVERITY_RANK.get(f.severity, 0), reverse=True)
        completed = [r for r in applicable if r.status in ("passed", "failed")]
        base = {"key": spec["key"], "label": spec["label"], "what": spec["what"]}
        if problems:
            more = f" (and {len(problems) - 1} more)" if len(problems) > 1 else ""
            rows.append(Essential(state="problem", detail=problems[0].title + more,
                                  link=f"/vulnerabilities/{problems[0].id}", **base))
        elif accepted := sorted((f for cid in spec["checks"] for f in accepted_by_check.get(cid, [])),
                                key=lambda f: SEVERITY_RANK.get(f.severity, 0), reverse=True):
            # The protection is not in place; the owner decided that is acceptable. Saying "working" here
            # would be false, and saying "needs attention" would ignore their decision.
            more = f" (and {len(accepted) - 1} more)" if len(accepted) > 1 else ""
            rows.append(Essential(state="accepted", detail="You chose to accept this: " + accepted[0].title + more,
                                  link=f"/vulnerabilities/{accepted[0].id}", **base))
        elif not completed:
            run = applicable[0]
            if run.requires_elevation or "administrator" in (run.skip_reason or "").lower():
                why = "Not checked yet: this needs an elevated scan (one run with administrator rights)."
            elif run.status in ("error", "timeout"):
                why = "Could not be checked: the check did not finish. Run the scan again."
            else:
                why = "Not checked: " + (run.skip_reason or "the check was skipped.")[:200]
            rows.append(Essential(state="unknown", detail=why, link=f"/scans/{run.scan_id}", **base))
        else:
            rows.append(Essential(state="ok", detail="No problems found in the last scan.", **base))
    return rows


def verdict(db: Session, device_ids: list[int], rows: list[Essential]) -> Verdict:
    if not device_ids:
        return Verdict(level="unknown", headline="No computer is connected yet",
                       detail="Sentinel checks the computers you connect to it. Nothing is connected, so there is "
                              "nothing to report.",
                       next_step="Add this computer", next_link="/devices")
    scans = _latest_posture_scans(db, device_ids)
    if not scans:
        return Verdict(level="unknown", headline="No scan has finished yet",
                       detail="Sentinel has not looked at this computer yet. A full scan takes about a minute and "
                              "changes nothing on the computer.",
                       next_step="Run your first scan", next_link="/scans")
    counts: dict[str, int] = {str(sev): int(n) for sev, n in db.execute(
        select(FindingRecord.severity, func.count(FindingRecord.id)).where(
            FindingRecord.device_id.in_(device_ids), FindingRecord.status.in_(OPEN - {"accepted_risk"}))
        .group_by(FindingRecord.severity)).all()}
    exploited = db.execute(select(func.count(FindingRecord.id)).where(
        FindingRecord.device_id.in_(device_ids), FindingRecord.status.in_(OPEN - {"accepted_risk"}),
        FindingRecord.kev.is_(True))).scalar_one()
    alerts = db.execute(select(func.count(Alert.id)).where(
        Alert.device_id.in_(device_ids), Alert.status.in_(("new", "acknowledged", "investigating")),
        Alert.severity.in_(("high", "critical")))).scalar_one()
    detections = db.execute(select(func.count(BehaviorDetection.id)).where(
        BehaviorDetection.device_id.in_(device_ids), BehaviorDetection.status == "new",
        BehaviorDetection.severity.in_(("high", "critical")))).scalar_one()
    waiting = db.execute(select(func.count(Alert.id)).where(
        Alert.device_id.in_(device_ids), Alert.status.in_(("new", "acknowledged", "investigating")),
        Alert.severity.notin_(("high", "critical")))).scalar_one()
    critical, high, medium = counts.get("critical", 0), counts.get("high", 0), counts.get("medium", 0)
    oldest = min(s.completed_at for s in scans if s.completed_at is not None)
    stale = now() - oldest > STALE_AFTER
    unknown = [r.label.lower() for r in rows if r.state == "unknown"]
    accepted = db.execute(select(func.count(FindingRecord.id)).where(
        FindingRecord.device_id.in_(device_ids), FindingRecord.status == "accepted_risk",
        FindingRecord.severity != "info")).scalar_one()
    urgent = critical + exploited + alerts + detections

    if urgent:
        parts = []
        if critical:
            parts.append(f"{critical} critical problem{'s' if critical != 1 else ''}")
        if exploited:
            parts.append(f"{exploited} weakness{'es' if exploited != 1 else ''} that attackers are known to be using")
        if alerts:
            parts.append(f"{alerts} serious security alert{'s' if alerts != 1 else ''}")
        if detections:
            parts.append(f"{detections} suspicious activit{'ies' if detections != 1 else 'y'} seen on a device")
        link = "/threats" if (alerts or detections) and not (critical or exploited) else "/vulnerabilities"
        return Verdict(level="risk", headline="Something needs your attention now",
                       detail="Sentinel found " + _join(parts) + ". These are the items to look at first; each one "
                              "explains what it is and how to fix it.",
                       next_step="See what to fix first", next_link=link)
    if stale:
        days = (now() - oldest).days
        return Verdict(level="unknown", headline="The last scan is too old to rely on",
                       detail=f"The most recent scan is {days} days old. A computer changes a lot in that time, so "
                              "Sentinel will not call it safe on old information.",
                       next_step="Run a new scan", next_link="/scans")
    if high or medium:
        n = high + medium
        return Verdict(level="attention", headline="A few things are worth fixing",
                       detail=f"Nothing urgent, but {n} thing{'s' if n != 1 else ''} could be safer"
                              + (f", including {high} rated high" if high else "")
                              + ". Each has plain instructions. " + _alerts_note(waiting) + _accepted_note(accepted)
                              + _unknown_note(unknown),
                       next_step="See recommended fixes", next_link="/vulnerabilities")
    return Verdict(level="good", headline="No problems found",
                   detail="The last scan found nothing that needs fixing. That means the things Sentinel checked look "
                          "right; it is not a guarantee that nothing is wrong. "
                          + _alerts_note(waiting) + _accepted_note(accepted) + _unknown_note(unknown),
                   next_step="See what was checked", next_link=f"/scans/{scans[0].id}")


def _alerts_note(waiting: int) -> str:
    """Lower-priority alerts do not change the verdict, but a reader who sees a count on the bell and "no
    problems" in the same glance deserves to be told the two are not in conflict."""
    if not waiting:
        return ""
    return (f"{waiting} lower-priority alert{'s' if waiting != 1 else ''} "
            f"{'are' if waiting != 1 else 'is'} waiting for review under Threat detection. ")


def _accepted_note(accepted: int) -> str:
    if not accepted:
        return ""
    return (f"{accepted} problem{'s' if accepted != 1 else ''} you chose to accept "
            f"{'are' if accepted != 1 else 'is'} not counted here. ")


def _unknown_note(unknown: list[str]) -> str:
    if not unknown:
        return ""
    return f"Not yet checked: {_join(unknown)}."


def _join(parts: list[str]) -> str:
    return parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]


def whats_new(db: Session, device_ids: list[int], days: int = 7) -> WhatsNew:
    on = [s for s in VULN_SOURCES if integration_enabled(db, s)]
    off = [s for s in VULN_SOURCES if s not in on]
    matching_on = any(s in on for s in ("osv", "msrc", "nvd"))
    synced = [row.last_synced_at for s in on if (row := db.get(IntelSync, s)) is not None and row.last_synced_at]
    queue = db.get(IntelSync, "vuln_queue")
    for done in ((queue.data or {}).get("done") or {}).values() if queue is not None else ():
        stamp = done.get("processed_at") if isinstance(done, dict) and done.get("reconciled", True) else None
        if stamp and done.get("device_id") in device_ids:
            try:
                synced.append(datetime.fromisoformat(stamp))
            except ValueError:
                pass
    since = now() - timedelta(days=days)
    base = select(FindingRecord).where(
        FindingRecord.device_id.in_(device_ids), FindingRecord.source == "vuln_matcher",
        FindingRecord.status.in_(OPEN), FindingRecord.first_seen_at >= since)
    fresh = list(db.execute(base.order_by(FindingRecord.kev.desc(), FindingRecord.first_seen_at.desc()).limit(8)).scalars())
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    names = {d.id: d.name for d in db.execute(select(Device).where(Device.id.in_(device_ids))).scalars()}
    exploited = db.execute(select(func.count(FindingRecord.id)).where(
        FindingRecord.device_id.in_(device_ids), FindingRecord.status.in_(OPEN), FindingRecord.kev.is_(True))).scalar_one()
    additions: int | None = None
    kev = db.get(IntelSync, "kev")
    listed = (kev.data or {}).get("cves") if kev is not None else None
    if "kev" in on and isinstance(listed, dict):
        cutoff = since.date().isoformat()
        additions = len([v for v in listed.values()
                         if isinstance(v, list) and v and isinstance(v[0], str) and v[0] >= cutoff])
    present = SoftwareRecord.is_present.is_(True)
    programs = db.execute(select(func.count(SoftwareRecord.id)).where(
        SoftwareRecord.device_id.in_(device_ids), present)).scalar_one()
    checked = db.execute(select(func.count(SoftwareRecord.id)).where(
        SoftwareRecord.device_id.in_(device_ids), present, SoftwareRecord.match_status == "matched")).scalar_one()

    if not matching_on:
        summary = ("Vulnerability lookups are switched off, so Sentinel is not comparing your programs with newly "
                   "published security problems. Turn them on to be told when something you have installed is affected.")
    elif total:
        summary = (f"{total} newly found weakness{'es' if total != 1 else ''} in the last {days} days affect"
                   f"{'s' if total == 1 else ''} software on your devices"
                   + (f"; {exploited} open one{'s are' if exploited != 1 else ' is'} known to be used in real attacks."
                      if exploited else "."))
    elif not programs:
        summary = "Lookups are on. Run a scan so Sentinel knows which programs are installed and can check them."
    else:
        summary = (f"Nothing new in the last {days} days affects the {checked} programs Sentinel could check. "
                   "The comparison is repeated every day against the latest published data, without a new scan.")
    return WhatsNew(
        lookups_on=matching_on, sources_on=on, sources_off=off,
        last_checked_at=max(synced) if synced else None, days=days,
        new_for_you=[NewVulnerability(
            finding_id=f.id, title=f.title, severity=f.severity, device=names.get(f.device_id, "device"),
            software=f.affected_software, cve_id=f.cve_id, known_exploited=bool(f.kev),
            first_seen_at=f.first_seen_at, published=None) for f in fresh],
        new_for_you_total=total, known_exploited_open=exploited, catalog_additions=additions,
        programs_checked=checked, programs_total=programs, summary=summary)


def getting_started(db: Session, device_ids: list[int]) -> list[Step]:
    scanned = bool(_latest_posture_scans(db, device_ids)) if device_ids else False
    lookups = any(integration_enabled(db, s) for s in ("osv", "msrc", "nvd"))
    scheduled = db.execute(select(func.count(Schedule.id)).where(Schedule.enabled.is_(True))).scalar_one() > 0
    elevated = bool(device_ids) and db.execute(select(func.count(Scan.id)).where(
        Scan.device_id.in_(device_ids), Scan.elevated.is_(True), Scan.status.in_(("completed", "partial")))).scalar_one() > 0
    return [
        Step(key="device", label="Connect a computer", done=bool(device_ids), link="/devices",
             why="Sentinel only looks at computers you connect to it. Start with this one."),
        Step(key="scan", label="Run a full scan", done=scanned, link="/scans",
             why="Takes about a minute. It reads settings and changes nothing."),
        Step(key="lookups", label="Turn on vulnerability lookups", done=lookups, link="/integrations",
             why="Lets Sentinel compare your installed programs with security problems published each day. Only "
                 "program names and versions are sent, and every request is logged."),
        Step(key="elevated", label="Run one elevated scan", done=elevated, link="/scans",
             why="A few checks (disk encryption, secure start-up, the security log) need administrator rights."),
        Step(key="schedule", label="Schedule regular scans", done=scheduled, link="/schedules",
             why="So you find out about changes without having to remember to look."),
    ]


def build(db: Session, device_ids: list[int]) -> Briefing:
    rows = essentials(db, device_ids)
    steps = getting_started(db, device_ids)
    return Briefing(verdict=verdict(db, device_ids, rows), essentials=rows, getting_started=steps,
                    setup_complete=all(s.done for s in steps), whats_new=whats_new(db, device_ids))
