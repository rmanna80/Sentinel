"""Settings are checked against a schema before they are stored, so a bad value cannot break pages later."""

from __future__ import annotations

import pytest

BAD = [
    ("field_data", {"own_ssids": [1, None]}),
    ("field_data", {"own_bssids": "aa:bb"}),
    ("notifications", {"timezone": 7}),
    ("notifications", {"timezone": "Mars/Olympus"}),
    ("notifications", {"quiet_hours_enabled": "yes"}),
    ("notifications", {"smtp_port": "abc"}),
    ("notifications", {"smtp_port": 70000}),
    ("notifications", {"smtp_host": ["x"]}),
    ("notifications", {"quiet_start": "25:00"}),
    ("notifications", {"min_severity": "urgent"}),
    ("retention", {"log_event_days": -5}),
    ("retention", {"metric_days": "1e9"}),
    ("integrations", {"osv": {"enabled": "true"}}),
    ("integrations", {"osv": {"enabled": False, "blob": "x" * 1000}}),
    ("integrations", {"hackernews": {"enabled": True, "refresh_hours": 0}}),
    ("integrations", {"ollama": {"enabled": True, "url": "http://127.0.0.1:11434", "model": "has space"}}),
]


@pytest.mark.parametrize(("group", "body"), BAD)
def test_bad_values_are_refused_and_nothing_is_stored(browser, group, body):
    before = browser.get("/api/settings").json()[group]
    r = browser.put(f"/api/settings/{group}", json=body)
    assert r.status_code == 422, r.text
    assert browser.get("/api/settings").json()[group] == before


def test_pages_that_read_settings_still_work_after_a_refused_update(browser):
    browser.put("/api/settings/field_data", json={"own_ssids": [1, None]})
    assert browser.get("/api/field/known-networks").status_code == 200
    assert browser.get("/api/field/summary").status_code == 200


def test_partial_updates_keep_the_other_fields(browser):
    r = browser.put("/api/settings/integrations", json={"hackernews": {"enabled": True}})
    assert r.status_code == 200, r.text
    hn = r.json()["hackernews"]
    assert hn == {"enabled": True, "min_points": 20, "refresh_hours": 6}
    r = browser.put("/api/settings/notifications", json={"min_severity": "medium", "timezone": "Europe/Rome"})
    assert r.status_code == 200 and r.json()["quiet_start"] == "22:00"
    r = browser.put("/api/settings/retention", json={"log_event_days": 30})
    assert r.status_code == 200 and r.json() == {
        "log_event_days": 30, "metric_days": 90, "outbound_request_days": 180, "read_notification_days": 180,
        "dismissed_detection_days": 365}


def test_unknown_group_and_unknown_field_are_refused(browser):
    assert browser.put("/api/settings/nope", json={}).status_code == 404
    assert browser.put("/api/settings/retention", json={"other": 1}).status_code == 422
