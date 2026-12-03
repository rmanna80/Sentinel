"""Housekeeping removes only rows that have stopped being useful (audit DA-10)."""

from __future__ import annotations

from datetime import timedelta

from sentinel_server.db import session_scope
from sentinel_server.models import (
    AuditEntry,
    BehaviorDetection,
    EnrollmentCode,
    Notification,
    OutboundRequest,
    User,
    UserSession,
    now,
)
from sentinel_server.services.app_settings import set_setting
from sentinel_server.services.housekeeping import apply_housekeeping
from sqlalchemy import func, select


def _detection(key: str, status: str, last_days_ago: int) -> BehaviorDetection:
    when = now() - timedelta(days=last_days_ago)
    return BehaviorDetection(rule_id="r.x", title="t", dedup_key=key, status=status, first_ts=when, last_ts=when)


def _seed(db) -> None:
    old, recent = now() - timedelta(days=400), now() - timedelta(days=5)
    user_id = db.execute(select(User.id)).scalars().first()
    for ts in (old, recent):
        db.add(OutboundRequest(ts=ts, integration="osv", method="POST", host="api.osv.dev", path="/v1/query",
                               purpose="test", status_code=200))
    db.add(Notification(severity="high", kind="finding", title="read long ago", read_at=old, created_at=old))
    db.add(Notification(severity="high", kind="finding", title="read recently", read_at=recent, created_at=old))
    db.add(Notification(severity="high", kind="finding", title="old but never read", created_at=old))
    db.add_all([_detection("d1", "dismissed", 400), _detection("d2", "dismissed", 5), _detection("d3", "new", 400),
                _detection("d4", "acknowledged", 400)])
    db.add(UserSession(user_id=user_id, token_hash="a" * 64, csrf_token="c" * 64, expires_at=now() - timedelta(hours=1)))
    db.add(EnrollmentCode(code_hash="b" * 64, expires_at=old, created_at=old))
    db.add(EnrollmentCode(code_hash="c" * 64, expires_at=now() + timedelta(minutes=10)))
    db.flush()


def test_only_spent_rows_are_removed_and_the_rest_survive(browser):
    with session_scope() as db:
        sessions_before = db.execute(select(func.count(UserSession.id))).scalar_one()
        audit_before = db.execute(select(func.count(AuditEntry.id))).scalar_one()
        _seed(db)
        removed = apply_housekeeping(db)
        assert removed == {"outbound_requests": 1, "notifications": 1, "detections": 1, "sessions": 1, "enrollment_codes": 1}
        assert {n.title for n in db.execute(select(Notification)).scalars()} == {"read recently", "old but never read"}
        assert {d.dedup_key for d in db.execute(select(BehaviorDetection)).scalars()} == {"d2", "d3", "d4"}
        assert db.execute(select(func.count(UserSession.id))).scalar_one() == sessions_before  # the live one stays
        assert db.execute(select(func.count(EnrollmentCode.id))).scalar_one() == 1
        assert db.execute(select(func.count(AuditEntry.id))).scalar_one() == audit_before  # never touched
        assert apply_housekeeping(db) == dict.fromkeys(removed, 0)  # nothing more to do
    assert browser.get("/api/devices").status_code == 200  # still signed in


def test_zero_means_keep_forever(browser):
    with session_scope() as db:
        set_setting(db, "retention", {"log_event_days": 90, "metric_days": 90, "outbound_request_days": 0,
                                      "read_notification_days": 0, "dismissed_detection_days": 0})
        _seed(db)
        removed = apply_housekeeping(db)
        assert (removed["outbound_requests"], removed["notifications"], removed["detections"]) == (0, 0, 0)
        assert removed["sessions"] == 1 and removed["enrollment_codes"] == 1  # these two are not optional


def test_retention_settings_accept_the_new_fields_and_refuse_nonsense(browser):
    assert browser.put("/api/settings/retention", json={"outbound_request_days": 30}).status_code == 200
    assert browser.get("/api/settings").json()["retention"]["outbound_request_days"] == 30
    assert browser.put("/api/settings/retention", json={"read_notification_days": -1}).status_code == 422
    assert browser.put("/api/settings/retention", json={"dismissed_detection_days": "soon"}).status_code == 422
