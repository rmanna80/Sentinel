"""End to end: the real agent runner reports through the API; findings dedupe, resolve and reopen."""

from sentinel_agent.checks.common.resources import ResourceDiagnostics
from sentinel_agent.checks.windows.firewall import FIREWALL_PROFILES, FirewallProfiles
from sentinel_agent.checks.windows.uac import UacConfiguration
from sentinel_agent.testing import ps_json
from sentinel_core.models import DataMode

CHECKS = [FirewallProfiles, UacConfiguration, ResourceDiagnostics]


def firewall(public_enabled: bool) -> dict:
    return {
        "commands": {FIREWALL_PROFILES.name: ps_json([
            {"Name": "Domain", "Enabled": "True", "DefaultInboundAction": "NotConfigured"},
            {"Name": "Private", "Enabled": "True", "DefaultInboundAction": "NotConfigured"},
            {"Name": "Public", "Enabled": "True" if public_enabled else "False", "DefaultInboundAction": "Block"},
        ])},
        "registry": {},  # UAC reads nothing -> skipped, which must not resolve anything
        "system": {"cpu_percent": 5, "memory": {"total": 1, "available": 1, "percent": 40},
                   "disks": [], "boot_time": 0},
    }


def _open_firewall_findings(browser, device_id):
    items = browser.get("/api/findings", params={"device_id": device_id, "status": "all"}).json()["items"]
    return [f for f in items if f["rule_id"] == "win.firewall.profile_disabled"]


def test_finding_created_resolved_and_reopened(make_agent, browser):
    agent = make_agent(CHECKS)
    scan1 = agent.scan(firewall(public_enabled=False))
    assert scan1["status"] == "completed"
    runs = {r["check_id"]: r for r in scan1["check_runs"]}
    assert runs["win.firewall.profiles"]["status"] == "failed"
    assert runs["win.uac"]["status"] == "skipped"
    [f] = _open_firewall_findings(browser, agent.device_id)
    assert f["status"] == "new" and f["severity"] == "high"

    # same problem again: same finding, not a duplicate
    agent.scan(firewall(public_enabled=False))
    assert len(_open_firewall_findings(browser, agent.device_id)) == 1

    # a user cannot simply mark it resolved
    r = browser.patch(f"/api/findings/{f['id']}", json={"status": "resolved"})
    assert r.status_code == 409

    # fixed on the machine: a passing re-run resolves it, with verification recorded
    agent.scan(firewall(public_enabled=True))
    [f] = _open_firewall_findings(browser, agent.device_id)
    assert f["status"] == "resolved" and f["verified_resolved_at"]

    # and it comes back as reopened if the problem returns
    agent.scan(firewall(public_enabled=False))
    [f] = _open_firewall_findings(browser, agent.device_id)
    assert f["status"] == "reopened" and f["reopened_count"] == 1

    detail = browser.get(f"/api/findings/{f['id']}").json()
    assert {e["to_status"] for e in detail["events"]} >= {"new", "resolved", "reopened"}
    assert detail["observations"][0]["evidence"][0]["source"] == "Get-NetFirewallProfile"


def test_a_failed_check_never_resolves_a_finding(make_agent, browser):
    agent = make_agent(CHECKS)
    agent.scan(firewall(public_enabled=False))
    broken = firewall(public_enabled=True)
    broken["commands"][FIREWALL_PROFILES.name] = {"error": "failed", "message": "Get-NetFirewallProfile failed"}
    scan = agent.scan(broken)
    assert scan["status"] == "partial"
    [f] = _open_firewall_findings(browser, agent.device_id)
    assert f["status"] == "new"


def test_score_coverage_and_incomplete_marking(make_agent, browser):
    agent = make_agent(CHECKS)
    agent.scan(firewall(public_enabled=False))
    overview = browser.get("/api/dashboard/overview").json()
    # 2 of 3 applicable checks completed (UAC skipped): 67% coverage < 75% -> Incomplete, no number
    assert overview["checks_applicable"] == 3 and overview["checks_completed"] == 2
    assert overview["incomplete"] is True and overview["score"] is None
    assert overview["raw_score"] == 100 - 8
    assert overview["threat_level"] == "high"


def test_scan_diff_and_export(make_agent, browser):
    agent = make_agent(CHECKS)
    s1 = agent.scan(firewall(public_enabled=False))
    s2 = agent.scan(firewall(public_enabled=True))
    diff = browser.get(f"/api/scans/{s2['id']}/diff", params={"against": s1["id"]}).json()
    assert [f["rule_id"] for f in diff["resolved"]] == ["win.firewall.profile_disabled"]
    assert diff["new"] == []
    export = browser.get(f"/api/scans/{s1['id']}/export").json()
    assert export["data_mode"] == "live"
    assert any(r["check_id"] == "win.firewall.profiles" and r["evidence"] for r in export["check_runs"])


def test_verify_queues_a_rerun_of_only_that_check(make_agent, browser):
    agent = make_agent(CHECKS)
    agent.scan(firewall(public_enabled=False))
    [f] = _open_firewall_findings(browser, agent.device_id)
    scan = browser.post(f"/api/findings/{f['id']}/verify").json()
    assert scan["scan_type"] == "custom" and scan["check_ids"] == ["win.firewall.profiles"]


def test_cancel_running_scan(make_agent, browser):
    agent = make_agent(CHECKS)
    r = browser.post("/api/scans", json={"device_id": agent.device_id, "scan_type": "posture"})
    scan_id = r.json()["id"]
    assert browser.post(f"/api/scans/{scan_id}/cancel").json()["status"] == "cancelled"
    assert agent.client.next_job() is None


def test_fixture_data_is_refused_in_production(make_agent, browser, production):
    agent = make_agent(CHECKS)
    browser.post("/api/scans", json={"device_id": agent.device_id, "scan_type": "posture"})
    import httpx
    import pytest

    with pytest.raises(httpx.HTTPStatusError):
        agent.run_next(firewall(public_enabled=False), data_mode=DataMode.FIXTURE)
    scans = browser.get("/api/scans").json()["items"]
    assert scans[0]["status"] == "failed" and "Fixture" in scans[0]["error"]


def test_elevated_scans_wait_for_an_elevated_agent(make_agent, browser):
    agent = make_agent(CHECKS)
    browser.post("/api/scans", json={"device_id": agent.device_id, "scan_type": "posture", "elevated": True})
    assert agent.client.next_job(elevated=False) is None
    assert agent.client.next_job(elevated=True) is not None


def _queue(browser, device_id: int, **kw) -> int:
    r = browser.post("/api/scans", json={"device_id": device_id, "scan_type": "posture", **kw})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_stop_all_ends_waiting_scans_and_leaves_finished_ones_alone(make_agent, browser):
    agent = make_agent(CHECKS)
    done = agent.scan(firewall(public_enabled=True))            # a finished scan must be left alone
    waiting = [_queue(browser, agent.device_id), _queue(browser, agent.device_id, elevated=True)]
    out = browser.post("/api/scans/cancel-all")
    assert out.status_code == 200, out.text
    body = out.json()
    assert body == {"stopped": 2, "stopping": 0, "scan_ids": waiting}
    for scan_id in waiting:
        assert browser.get(f"/api/scans/{scan_id}").json()["status"] in ("cancelled",)
    assert browser.get(f"/api/scans/{done['id']}").json()["status"] == done["status"]
    assert agent.client.next_job() is None and agent.client.next_job(elevated=True) is None
    assert browser.post("/api/scans/cancel-all").json() == {"stopped": 0, "stopping": 0, "scan_ids": []}


def test_stop_all_can_be_limited_to_one_computer_and_needs_a_signed_in_person(make_agent, browser, app):
    from fastapi.testclient import TestClient

    agent = make_agent(CHECKS)
    scan_id = _queue(browser, agent.device_id)
    assert browser.post("/api/scans/cancel-all", params={"device_id": agent.device_id + 99}).json()["stopped"] == 0
    assert browser.get(f"/api/scans/{scan_id}").json()["status"] == "queued"
    with TestClient(app) as stranger:
        assert stranger.post("/api/scans/cancel-all").status_code in (401, 403)
    assert browser.get(f"/api/scans/{scan_id}").json()["status"] == "queued"
    assert browser.post("/api/scans/cancel-all", params={"device_id": agent.device_id}).json()["stopped"] == 1


def test_stop_all_tells_a_running_scan_to_stop_and_records_who_asked(make_agent, browser):
    agent = make_agent(CHECKS)
    running = _queue(browser, agent.device_id)
    assert agent.client.next_job() is not None                  # the agent has taken it: now running
    waiting = _queue(browser, agent.device_id)
    body = browser.post("/api/scans/cancel-all").json()
    assert body == {"stopped": 1, "stopping": 1, "scan_ids": [waiting, running]}
    scan = browser.get(f"/api/scans/{running}").json()
    assert scan["status"] == "running" and scan["cancel_requested"] is True
    entries = browser.get("/api/audit", params={"action": "scan.cancel_all"}).json()["items"]
    assert len(entries) == 1
