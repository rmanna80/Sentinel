"""Routine deletion of rows that have stopped being useful (audit finding DA-10).

Separate from log and metric retention because these are different promises. What is removed here:

* the record of outbound requests, after ``outbound_request_days``;
* notifications that have been **read**, after ``read_notification_days`` (unread ones are kept);
* behavioural detections that were **dismissed** and have not recurred for ``dismissed_detection_days``;
* sign-in sessions that have expired, and enrolment codes that were used or expired over 30 days ago. These
  two are not configurable: the rows cannot be used for anything and only take space.

What is never removed here: the audit log, scans, findings, evidence, open or acknowledged detections.
A setting of 0 means keep forever. Evidence and old scan detail are the largest tables and are still kept
without limit; pruning them safely needs findings to say which evidence they still depend on.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta

from sqlalchemy import Delete, delete, or_
from sqlalchemy.orm import Session

from ..models import BehaviorDetection, EnrollmentCode, Notification, OutboundRequest, UserSession, now
from .app_settings import get_setting

log = logging.getLogger(__name__)
SPENT_CODE_DAYS = 30


def _days(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def apply_housekeeping(db: Session, now_: datetime | None = None) -> dict[str, int]:
    t = now_ or now()
    settings = get_setting(db, "retention") or {}

    def purge(statement: Delete) -> int:
        result = db.execute(statement.execution_options(synchronize_session=False))
        return int(getattr(result, "rowcount", 0) or 0)

    removed = {"outbound_requests": 0, "notifications": 0, "detections": 0, "sessions": 0, "enrollment_codes": 0}
    if days := _days(settings.get("outbound_request_days")):
        removed["outbound_requests"] = purge(delete(OutboundRequest).where(OutboundRequest.ts < t - timedelta(days=days)))
    if days := _days(settings.get("read_notification_days")):
        removed["notifications"] = purge(delete(Notification).where(
            Notification.read_at.is_not(None), Notification.read_at < t - timedelta(days=days)))
    if days := _days(settings.get("dismissed_detection_days")):
        removed["detections"] = purge(delete(BehaviorDetection).where(
            BehaviorDetection.status == "dismissed", BehaviorDetection.last_ts < t - timedelta(days=days)))
    removed["sessions"] = purge(delete(UserSession).where(UserSession.expires_at < t))
    spent = t - timedelta(days=SPENT_CODE_DAYS)
    removed["enrollment_codes"] = purge(delete(EnrollmentCode).where(
        or_(EnrollmentCode.used_at < spent, EnrollmentCode.expires_at < spent)))
    if any(removed.values()):
        log.info("housekeeping removed %s", removed)
    return removed
