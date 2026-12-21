"""What to fix first, and what each fix is worth.

The security score is a published formula (docs/scoring.md): 100 minus a fixed number of points per open
finding. That makes "what would fixing this do to my score?" a subtraction, not a prediction, so it can be
shown next to every recommended action. Nothing here is estimated or modelled.

Order: findings attackers are known to be using come first whatever their severity, then the fixes worth the
most points. Risks the owner accepted go last: they still cost their points, and saying so is the point.

Across several computers the score is the lowest computer's score, so the plan is for that computer: fixing
something on a stronger one would not move the number.
"""

from __future__ import annotations

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Device, FindingRecord
from .scoring import OPEN_STATUSES, WEIGHTS, Severity, counts_toward_score, device_posture, score_from_counts

TOP = 3


class Action(BaseModel):
    finding_id: int
    title: str
    severity: str
    points: int            # what the score formula deducts for this finding today
    known_exploited: bool
    accepted: bool         # you chose to live with it; it still costs its points
    fix_available: bool    # a fixed version is published, so the fix is "update it"
    why_first: str         # one plain sentence


class ImprovementPlan(BaseModel):
    device_id: int | None
    device_name: str | None
    score_now: int | None      # None while the score is withheld (not enough checks completed, or stale)
    raw_now: int
    score_after_top: int       # after the first TOP actions
    score_after_all: int
    top: int
    actions: list[Action]
    other_devices: int         # computers that are not the weakest and so not in this plan
    note: str


def _points(f: FindingRecord) -> int:
    return WEIGHTS[Severity(f.severity)]


def _why(f: FindingRecord, points: int) -> str:
    if f.status == "accepted_risk":
        return f"You accepted this risk. It still costs {points} point{'s' if points != 1 else ''}."
    if f.kev:
        return "Attackers are known to be using this weakness right now."
    if f.fixed_version:
        return f"An update that fixes it is available. Worth {points} point{'s' if points != 1 else ''}."
    return f"Worth {points} point{'s' if points != 1 else ''} on the score."


def plan(db: Session, device_ids: list[int], min_coverage: float) -> ImprovementPlan:
    if not device_ids:
        return ImprovementPlan(device_id=None, device_name=None, score_now=None, raw_now=100, score_after_top=100,
                               score_after_all=100, top=TOP, actions=[], other_devices=0,
                               note="No computer is connected yet.")
    postures = {d: device_posture(db, d, min_coverage) for d in device_ids}
    weakest = min(device_ids, key=lambda d: (postures[d].raw_score, d))
    posture = postures[weakest]
    device = db.get(Device, weakest)

    counted = [f for f in db.execute(select(FindingRecord).where(
        FindingRecord.device_id == weakest, FindingRecord.status.in_(OPEN_STATUSES))).scalars()
        if counts_toward_score(f)]
    ranked = sorted(counted, key=lambda f: (f.status == "accepted_risk", not f.kev, -_points(f),
                                            -(f.epss or 0.0), f.id))

    def after(n: int) -> int:
        counts = dict(posture.counts)
        for f in ranked[:n]:
            counts[f.severity] -= 1
        return score_from_counts(counts)

    if not ranked:
        note = "Nothing open is costing points on this computer."
    elif posture.incomplete:
        note = ("The score is withheld until enough checks complete, so these are shown against what it would "
                "be from the findings alone.")
    else:
        note = "Each number is what the published score formula deducts for that finding. Nothing is estimated."
    return ImprovementPlan(
        device_id=weakest, device_name=device.name if device else None, score_now=posture.score,
        raw_now=posture.raw_score, score_after_top=after(TOP), score_after_all=after(len(ranked)), top=TOP,
        actions=[Action(finding_id=f.id, title=f.title, severity=f.severity, points=_points(f),
                        known_exploited=bool(f.kev), accepted=f.status == "accepted_risk",
                        fix_available=bool(f.fixed_version), why_first=_why(f, _points(f)))
                 for f in ranked[:25]],
        other_devices=len(device_ids) - 1, note=note)
