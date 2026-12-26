"""The always-on pieces through the dashboard's own API: backups, restore with approval, the team, autopilot."""

from __future__ import annotations

import time
from pathlib import Path

from sentinel_server.db import session_scope
from sentinel_server.models import AuditEntry, Schedule
from sentinel_server.phases import protect


def _wait_for_backup(browser, count: int) -> dict:
    for _ in range(100):
        s = browser.get("/api/protect/backups").json()
        if not s["running"] and s["count"] >= count:
            return s
        time.sleep(0.05)
    raise AssertionError("the backup did not finish")


def _configure(browser, tmp_path: Path, **over) -> dict:
    cases = tmp_path / "Cases"
    cases.mkdir(exist_ok=True)
    (cases / "report.txt").write_text("v1")
    body = {"enabled": True, "every_hours": 6, "keep": 5, "destination": str(tmp_path / "usb" / "backups"),
            "folders": [str(cases)], "max_file_mb": 50, **over}
    resp = browser.put("/api/protect/backups/settings", json=body)
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_backups_are_off_by_default(browser):
    s = browser.get("/api/protect/backups").json()
    assert s["settings"]["enabled"] is False and s["count"] == 0 and s["next_at"] is None


def test_configure_run_and_restore_with_approval(browser, tmp_path):
    _configure(browser, tmp_path)
    assert browser.post("/api/protect/backups/run").status_code == 202
    s = _wait_for_backup(browser, 1)
    snap = s["snapshots"][0]
    assert snap["database"] and snap["files"] == 1 and s["last_error"] is None and s["last_ok_at"]
    (tmp_path / "Cases" / "report.txt").write_text("ruined")

    url = f"/api/protect/backups/{snap['id']}/restore"
    assert browser.post(url, json={"folder_index": 0}).status_code == 422                 # no approval, no restore
    assert browser.post(url, json={"folder_index": 0, "confirm": "yes"}).status_code == 422
    done = browser.post(url, json={"folder_index": 0, "confirm": "restore"})
    assert done.status_code == 200, done.text
    restored = Path(done.json()["restored_to"])
    assert (restored / "report.txt").read_text() == "v1"
    assert (tmp_path / "Cases" / "report.txt").read_text() == "ruined"                      # the original is untouched
    assert browser.post(url, json={"folder_index": 0, "confirm": "restore"}).status_code == 409
    with session_scope() as db:
        actions = {a.action for a in db.query(AuditEntry).filter(AuditEntry.action.like("backup.%"))}
        assert {"backup.configured", "backup.created", "backup.restored"} <= actions


def test_bad_folders_and_destinations_are_refused_with_the_reason(browser, tmp_path):
    for over, text in (({"folders": [str(tmp_path / "missing")]}, "does not exist"),
                       ({"folders": ["relative"]}, "not a full path"),
                       ({"destination": "relative/dest"}, "full path")):
        cases = tmp_path / "Cases"
        cases.mkdir(exist_ok=True)
        body = {"enabled": True, "every_hours": 6, "keep": 5, "destination": str(tmp_path / "usb"),
                "folders": [str(cases)], "max_file_mb": 50, **over}
        resp = browser.put("/api/protect/backups/settings", json=body)
        assert resp.status_code == 422 and text in resp.json()["detail"], resp.text


def test_same_drive_is_called_out(browser, tmp_path):
    _configure(browser, tmp_path)
    browser.post("/api/protect/backups/run")
    s = _wait_for_backup(browser, 1)
    assert any("same drive" in w for w in s["warnings"])       # the test's folders all live on one disk


def test_a_backup_becomes_due_on_schedule_and_only_when_enabled(browser, tmp_path):
    with session_scope() as db:
        assert protect._backup_due(db, protect.now()) is False
    _configure(browser, tmp_path)
    with session_scope() as db:
        assert protect._backup_due(db, protect.now()) is True     # never run yet
    browser.post("/api/protect/backups/run")
    _wait_for_backup(browser, 1)
    with session_scope() as db:
        t = protect.now()
        assert protect._backup_due(db, t) is False
        assert protect._backup_due(db, t + protect.timedelta(hours=7)) is True


def test_the_team_reports_what_is_really_running(make_agent, browser):
    make_agent([])
    team = {m["key"]: m for m in browser.get("/api/protect/team").json()}
    assert list(team) == ["watcher", "scanner", "hunter", "investigator", "backup", "responder"]
    assert team["scanner"]["state"] == "off" and team["scanner"]["fix"] == "/schedules"
    assert team["hunter"]["state"] == "off" and team["backup"]["state"] == "off"
    assert team["responder"]["state"] == "off" and "Not installed" in team["responder"]["detail"]
    assert team["investigator"]["state"] == "working"


def test_autopilot_schedules_checks_once_and_leaves_existing_schedules_alone(make_agent, browser):
    make_agent([])
    first = browser.post("/api/protect/autopilot").json()["created"]
    assert len(first) == 2 and any("Hourly" in n for n in first) and any("Daily" in n for n in first)
    assert browser.post("/api/protect/autopilot").json()["created"] == []
    with session_scope() as db:
        rows = list(db.query(Schedule))
        assert len(rows) == 2 and all(s.enabled and s.next_run_at is not None for s in rows)
    team = {m["key"]: m for m in browser.get("/api/protect/team").json()}
    assert team["scanner"]["state"] == "working"


def test_nothing_here_is_reachable_without_signing_in(anon):
    for method, path in (("get", "/api/protect/backups"), ("get", "/api/protect/failsafe"), ("get", "/api/protect/team"),
                         ("post", "/api/protect/failsafe/isolate"), ("post", "/api/protect/autopilot")):
        assert getattr(anon, method)(path).status_code in (401, 403), path
