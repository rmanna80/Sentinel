"""The plain-language overview: verdict, essentials, first steps, what's new. All derived by fixed rules."""

from __future__ import annotations

from datetime import timedelta

from sentinel_server.db import session_scope
from sentinel_server.models import Alert, FindingRecord, Scan, now

from .test_assistant import CHECKS, fixture


def _briefing(browser, **params):
    r = browser.get("/api/dashboard/briefing", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def test_before_anything_is_connected_it_says_so_and_points_at_the_first_step(browser, anon):
    b = _briefing(browser)
    assert b["verdict"]["level"] == "unknown" and b["verdict"]["next_link"] == "/devices"
    assert b["essentials"] == [] and not b["setup_complete"]
    assert [s["key"] for s in b["getting_started"]] == ["device", "scan", "lookups", "elevated", "schedule"]
    assert not any(s["done"] for s in b["getting_started"])
    assert b["whats_new"]["lookups_on"] is False and "switched off" in b["whats_new"]["summary"]
    anon.cookies.clear()
    assert anon.get("/api/dashboard/briefing").status_code == 401


def test_a_connected_but_unscanned_computer_is_not_called_safe(make_agent, browser):
    make_agent(CHECKS)
    b = _briefing(browser)
    assert b["verdict"]["level"] == "unknown" and b["verdict"]["headline"] == "No scan has finished yet"
    steps = {s["key"]: s["done"] for s in b["getting_started"]}
    assert steps["device"] and not steps["scan"]


def test_essentials_show_working_broken_and_not_checked_differently(make_agent, browser):
    agent = make_agent(CHECKS)
    agent.scan(fixture(public_enabled=False))  # the firewall's Public profile is off
    b = _briefing(browser, device_id=agent.device_id)
    rows = {e["key"]: e for e in b["essentials"]}
    assert rows["firewall"]["state"] == "problem" and rows["firewall"]["link"].startswith("/vulnerabilities/")
    assert "firewall" in rows["firewall"]["detail"].lower()
    assert all(e["what"] and e["label"] for e in b["essentials"])
    assert b["verdict"]["level"] in ("attention", "risk")
    assert {s["key"]: s["done"] for s in b["getting_started"]}["scan"] is True

    agent.scan(fixture(public_enabled=True))  # fixed
    after = {e["key"]: e for e in _briefing(browser, device_id=agent.device_id)["essentials"]}
    assert after["firewall"]["state"] == "ok"


def test_a_check_that_could_not_run_is_unknown_never_ok(make_agent, browser):
    from sentinel_agent.checks.windows.bitlocker import BitLockerEncryption

    agent = make_agent([*CHECKS, BitLockerEncryption])
    agent.scan(fixture(public_enabled=True))  # not elevated: disk encryption cannot be read
    rows = {e["key"]: e for e in _briefing(browser)["essentials"]}
    assert rows["encryption"]["state"] == "unknown" and "elevated scan" in rows["encryption"]["detail"]
    b = _briefing(browser)
    assert "disk encryption" in b["verdict"]["detail"].lower()  # the verdict names what it could not check


def test_verdict_levels_follow_what_is_open(make_agent, browser):
    agent = make_agent(CHECKS)
    agent.scan(fixture(public_enabled=True))
    assert _briefing(browser)["verdict"]["level"] == "good"
    assert "not a guarantee" in _briefing(browser)["verdict"]["detail"]

    with session_scope() as db:
        db.add(Alert(device_id=agent.device_id, rule_id="r", title="Defender found malware", severity="high",
                     status="new", detected_at=now(), dedupe_key="k1", description="d", confidence="high",
                     kind="verified", first_event_at=now(), last_event_at=now()))
    risk = _briefing(browser)["verdict"]
    assert risk["level"] == "risk" and "1 serious security alert" in risk["detail"] and risk["next_link"] == "/threats"

    with session_scope() as db:
        db.query(Alert).delete()
        for scan in db.query(Scan).all():
            scan.completed_at = now() - timedelta(days=45)
    stale = _briefing(browser)["verdict"]
    assert stale["level"] == "unknown" and "45 days old" in stale["detail"]


def test_whats_new_lists_recent_vulnerability_findings_known_exploited_first(make_agent, browser, monkeypatch):
    from sentinel_server.services import app_settings

    for name in ("osv", "kev"):
        monkeypatch.setitem(app_settings.DEFAULTS["integrations"], name, {"enabled": True})
    agent = make_agent(CHECKS)
    agent.scan(fixture(public_enabled=True))
    with session_scope() as db:
        def finding(key, title, kev, days_ago):
            seen = now() - timedelta(days=days_ago)
            db.add(FindingRecord(device_id=agent.device_id, check_id="win.software.inventory", rule_id="vuln.osv",
                                 subject_key=key, title=title, severity="high", confidence="high", finding_kind="verified",
                                 category="vulnerability", source="vuln_matcher", status="new", kev=kev, cve_id=key,
                                 affected_software="7-Zip 19.00", first_seen_at=seen, last_seen_at=seen,
                                 fingerprint=key.replace("-", "").ljust(64, "0"), impact="i", remediation="r"))
        finding("CVE-2026-0001", "7-Zip: old", False, 40)
        finding("CVE-2026-0002", "7-Zip: this week", False, 2)
        finding("CVE-2026-0003", "7-Zip: exploited", True, 1)
    w = _briefing(browser)["whats_new"]
    assert w["lookups_on"] and w["sources_on"] == ["osv", "kev"] and "nvd" in w["sources_off"]
    assert [v["cve_id"] for v in w["new_for_you"]] == ["CVE-2026-0003", "CVE-2026-0002"]  # the 40-day-old one is not new
    assert w["new_for_you_total"] == 2 and w["known_exploited_open"] == 1
    assert "2 newly found weaknesses" in w["summary"] and "known to be used in real attacks" in w["summary"]
    assert _briefing(browser)["verdict"]["level"] == "risk"  # a known-exploited weakness is urgent


def test_an_accepted_risk_is_shown_as_accepted_never_as_working(make_agent, browser):
    """Accepting a risk is the owner's decision about a real problem. The protection is still not in place, so
    the tile must not say "Working", and the verdict must say what it left out."""
    agent = make_agent(CHECKS)
    agent.scan(fixture(public_enabled=False))
    with session_scope() as db:
        for f in db.query(FindingRecord).filter(FindingRecord.check_id == "win.firewall.profiles"):
            f.status = "accepted_risk"
    b = _briefing(browser, device_id=agent.device_id)
    firewall = {e["key"]: e for e in b["essentials"]}["firewall"]
    assert firewall["state"] == "accepted"
    assert firewall["detail"].startswith("You chose to accept this: ")
    assert firewall["link"].startswith("/vulnerabilities/")
    assert "you chose to accept" in b["verdict"]["detail"] and "not counted" in b["verdict"]["detail"]


def test_lower_priority_alerts_are_mentioned_without_changing_the_verdict(make_agent, browser):
    agent = make_agent(CHECKS)
    agent.scan(fixture(public_enabled=True))
    assert "alert" not in _briefing(browser)["verdict"]["detail"]
    with session_scope() as db:
        for n in range(2):
            db.add(Alert(device_id=agent.device_id, rule_id="r", title="New service installed", severity="low",
                         status="new", detected_at=now(), dedupe_key=f"low{n}", description="d", confidence="high",
                         kind="verified", first_event_at=now(), last_event_at=now()))
    v = _briefing(browser)["verdict"]
    assert v["level"] == "good"
    assert "2 lower-priority alerts are waiting for review" in v["detail"]
