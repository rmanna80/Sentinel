"""Sentinel X tells the server how it is doing, and the server says so in plain words."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sentinel_core.telemetry import SensorStatus
from sentinel_server.db import session_scope
from sentinel_server.models import Device, now


def _status(**kw) -> SensorStatus:
    base = {"collector": "sysmon", "cycle_at": datetime.now(UTC), "ok": True, "events": 40,
            "newest_event_at": datetime.now(UTC) - timedelta(seconds=20), "waiting": 0, "rules": 16}
    return SensorStatus(**{**base, **kw})


def _sensor(browser, device_id):
    return next(s for s in browser.get("/api/behavior/sensors").json() if s["device_id"] == device_id)


def test_a_device_that_never_reported_is_off_not_healthy(make_agent, browser, anon):
    agent = make_agent([])
    view = _sensor(browser, agent.device_id)
    assert view["state"] == "off" and "telemetry switched on" in view["explanation"]
    anon.cookies.clear()
    assert anon.get("/api/behavior/sensors").status_code == 401
    assert anon.post("/api/agent/sensor", json=_status().model_dump(mode="json")).status_code == 401


def test_each_condition_gets_its_own_state_and_sentence(make_agent, browser):
    agent = make_agent([])
    send = agent.client.send_sensor_status

    send(_status())
    assert _sensor(browser, agent.device_id)["state"] == "ok"

    send(_status(rule_errors=3, dropped_future_events=1))
    ok = _sensor(browser, agent.device_id)
    assert ok["state"] == "ok" and "3 event(s) made a rule fail" in ok["explanation"]

    send(_status(waiting=4))
    assert _sensor(browser, agent.device_id)["state"] == "waiting"

    send(_status(newest_event_at=datetime.now(UTC) - timedelta(minutes=42)))
    behind = _sensor(browser, agent.device_id)
    assert behind["state"] == "behind" and "42 minutes ago" in behind["explanation"]

    send(_status(ok=False, events=0, error="Sysmon does not appear to be installed --password Hunter2xyz"))
    err = _sensor(browser, agent.device_id)
    assert err["state"] == "error" and "Sysmon does not appear" in err["explanation"]
    assert "Hunter2xyz" not in err["explanation"]  # the reason is redacted like everything else from a device

    with session_scope() as db:  # no report for a long time: silent, whatever the last one said
        db.get(Device, agent.device_id).sensor_status_at = now() - timedelta(hours=3)
    silent = _sensor(browser, agent.device_id)
    assert silent["state"] == "silent" and "Nothing on this device is being watched" in silent["explanation"]


def test_a_quiet_machine_is_not_reported_as_behind(make_agent, browser):
    agent = make_agent([])
    agent.client.send_sensor_status(_status(events=0, newest_event_at=datetime.now(UTC) - timedelta(hours=2)))
    assert _sensor(browser, agent.device_id)["state"] == "ok"  # no new events is not the same as a backlog


def test_malformed_reports_are_refused(make_agent, browser):
    agent = make_agent([])
    import httpx

    def post(body) -> int:
        try:
            return agent.client._request("POST", "/api/agent/sensor", json=body, retries=1).status_code
        except httpx.HTTPStatusError as exc:
            return exc.response.status_code

    good = _status().model_dump(mode="json")
    assert post({**good, "events": -1}) == 422 and post({**good, "collector": "x" * 99}) == 422
    assert post({"ok": True}) == 422 and post({**good, "error": "e" * 400}) == 422
    assert _sensor(browser, agent.device_id)["state"] == "off"


def test_agent_reports_after_a_cycle_and_when_the_collector_fails(monkeypatch):
    from sentinel_agent import cli
    from sentinel_agent.telemetry.collector import CollectorError
    from sentinel_agent.testing import windows_host
    from sentinel_detect import Engine, StreamBuilder

    sent: list[SensorStatus] = []

    class Client:
        def send_sensor_status(self, status):
            sent.append(status)

        def send_detections(self, detections):
            pass

    class State:
        def commit(self):
            pass

    b = StreamBuilder()
    b.process_create("E", r"C:\\Windows\\explorer.exe")
    events = b.events

    class Good:
        def collect(self):
            return events

    class Broken:
        def collect(self):
            raise CollectorError("Sysmon does not appear to be installed")

    engine = Engine()
    monkeypatch.setattr(cli, "_live_collector", lambda host, config, audit_state: (Good(), State()))
    cli._telemetry_step(Client(), engine, windows_host(), None)
    assert sent[-1].ok and sent[-1].events == 1 and sent[-1].collector == "sysmon" and sent[-1].rules == len(engine.rules)
    assert sent[-1].newest_event_at == events[0].ts and sent[-1].baseline_ready is None

    monkeypatch.setattr(cli, "_live_collector", lambda host, config, audit_state: (Broken(), State()))
    cli._telemetry_step(Client(), engine, windows_host(), None)
    assert not sent[-1].ok and "Sysmon" in sent[-1].error and sent[-1].events == 0
