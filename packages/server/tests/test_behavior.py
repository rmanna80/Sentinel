"""Behavioural detection ingestion (device) and the triage API (user)."""

from __future__ import annotations

from datetime import timedelta

from sentinel_detect import Engine, StreamBuilder

EXPLORER = r"C:\Windows\explorer.exe"
PWSH = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
WINWORD = r"C:\Program Files\Microsoft Office\root\Office16\winword.exe"
RUN_KEY = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"


def _detections():
    b = StreamBuilder()
    b.process_create("W", WINWORD, parent_guid="E", parent_image=EXPLORER)
    b.process_create("P", PWSH, parent_guid="W", parent_image=WINWORD, command_line="powershell -enc AAA")
    b.network_connect("P", "8.8.8.8", 443, image=PWSH)
    b.registry_set("P", RUN_KEY, "Updater", value="x", image=PWSH)
    dets = Engine().feed_stream(b.events)
    assert {d.rule_id for d in dets} >= {"intrusion.suspicious_exec_chain", "exec.office_spawns_interpreter"}
    return dets


def test_ingest_list_and_summary(make_agent, browser):
    agent = make_agent([])
    agent.client.send_detections(_detections())

    page = browser.get("/api/behavior/detections").json()
    assert page["total"] == 3
    severities = {d["severity"] for d in page["items"]}
    assert "critical" in severities
    # every stored detection is tied to the device that reported it
    assert all(d["device_id"] == agent.device_id for d in page["items"])

    summary = browser.get("/api/behavior/summary").json()
    assert summary["total"] == 3 and summary["new"] == 3
    assert summary["by_severity"]["critical"] >= 1 and summary["by_severity"]["high"] >= 1
    assert summary["hosts"] == 1
    assert any(r["rule_id"] == "intrusion.suspicious_exec_chain" for r in summary["top_rules"])


def test_repeated_behaviour_upserts_and_counts(make_agent, browser):
    agent = make_agent([])
    dets = _detections()
    agent.client.send_detections(dets)
    # same dedup keys, seen again later (an identical re-send is a redelivery and is not counted: see below)
    agent.client.send_detections([d.model_copy(update={"last_ts": d.last_ts + timedelta(hours=2)}) for d in dets])
    page = browser.get("/api/behavior/detections").json()
    assert page["total"] == 3  # not six: upserted
    assert all(d["count"] == 2 for d in page["items"])


def test_detail_carries_evidence(make_agent, browser):
    agent = make_agent([])
    agent.client.send_detections(_detections())
    chain = next(d for d in browser.get("/api/behavior/detections").json()["items"]
                 if d["rule_id"] == "intrusion.suspicious_exec_chain")
    detail = browser.get(f"/api/behavior/detections/{chain['id']}").json()
    assert len(detail["events"]) == 3  # the three triggering events travel as evidence
    assert detail["process_tree"] and detail["explanation"]


def test_dismiss_hides_from_default_view(make_agent, browser):
    agent = make_agent([])
    agent.client.send_detections(_detections())
    first = browser.get("/api/behavior/detections").json()["items"][0]
    r = browser.patch(f"/api/behavior/detections/{first['id']}", json={"status": "dismissed"})
    assert r.status_code == 200 and r.json()["status"] == "dismissed"
    assert browser.get("/api/behavior/detections").json()["total"] == 2  # default hides dismissed
    assert browser.get("/api/behavior/detections", params={"status": "all"}).json()["total"] == 3
    assert browser.get("/api/behavior/summary").json()["dismissed"] == 1


def test_detections_require_authentication(anon):
    assert anon.get("/api/behavior/detections").status_code == 401
    assert anon.post("/api/agent/detections", json=[]).status_code == 401  # device token required


# ------------------------------------------------------- delivery and triage (audit D-04, D-12, D-23, AG-09)


def _later(detections, **delta):
    from datetime import timedelta

    return [d.model_copy(update={"last_ts": d.last_ts + timedelta(**delta)}) for d in detections]


def test_redelivery_of_the_same_detections_changes_nothing(make_agent, browser):
    agent = make_agent([])
    dets = _detections()
    agent.client.send_detections(dets)
    agent.client.send_detections(dets)  # the agent was not sure the first send arrived
    page = browser.get("/api/behavior/detections").json()
    assert page["total"] == 3 and all(d["count"] == 1 for d in page["items"])


def test_dismissed_detection_returns_after_a_long_silence_but_not_for_a_quick_repeat(make_agent, browser):
    agent = make_agent([])
    dets = _detections()
    agent.client.send_detections(dets)
    for item in browser.get("/api/behavior/detections").json()["items"]:
        browser.patch(f"/api/behavior/detections/{item['id']}", json={"status": "dismissed"})
    assert browser.get("/api/behavior/detections").json()["total"] == 0
    unread = browser.get("/api/notifications/unread-count").json()

    agent.client.send_detections(_later(dets, minutes=30))  # still the same episode
    assert browser.get("/api/behavior/detections").json()["total"] == 0

    agent.client.send_detections(_later(dets, days=30))  # the behaviour is back a month later
    page = browser.get("/api/behavior/detections").json()
    assert page["total"] == 3 and {d["status"] for d in page["items"]} == {"new"}
    assert all(d["count"] == 3 for d in page["items"])
    assert browser.get("/api/notifications/unread-count").json() != unread  # and the user is told again


def test_too_many_detections_in_one_request_are_refused_not_silently_cut(make_agent, browser):
    import httpx
    import pytest

    agent = make_agent([])
    one = _detections()[0]
    batch = [one.model_copy(update={"dedup_key": f"k{i}"}).model_dump(mode="json") for i in range(501)]
    with pytest.raises(httpx.HTTPStatusError) as exc:
        agent.client._request("POST", "/api/agent/detections", json=batch, retries=1).raise_for_status()
    assert exc.value.response.status_code == 413
    assert browser.get("/api/behavior/detections").json()["total"] == 0
    # the agent's own sender splits large sets into batches the server accepts
    agent.client.send_detections([one.model_copy(update={"dedup_key": f"k{i}"}) for i in range(501)])
    assert browser.get("/api/behavior/detections", params={"limit": 1}).json()["total"] == 501


def test_stored_evidence_is_bounded_and_redacted(make_agent, browser):
    agent = make_agent([])
    det = _detections()[0]
    noisy = det.events[0].model_copy(update={"command_line": "tool --password Hunter2xyz " + "A" * 7000})
    big = det.model_copy(update={"events": [noisy] * 400, "dedup_key": "big"})
    agent.client._request("POST", "/api/agent/detections", json=[big.model_dump(mode="json")], retries=1).raise_for_status()
    item = next(d for d in browser.get("/api/behavior/detections").json()["items"])
    detail = browser.get(f"/api/behavior/detections/{item['id']}").json()
    assert 1 <= len(detail["events"]) <= 50
    assert "Hunter2xyz" not in str(detail)


def test_timestamp_without_a_zone_is_accepted_as_utc(make_agent, browser):
    agent = make_agent([])
    body = _detections()[0].model_dump(mode="json")
    body["first_ts"] = body["last_ts"] = "2026-06-01T12:00:00"
    agent.client._request("POST", "/api/agent/detections", json=[body], retries=1).raise_for_status()
    assert browser.get("/api/behavior/detections").json()["total"] == 1
