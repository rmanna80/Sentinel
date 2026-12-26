"""The fail-safe's rules: off until armed, only on the listed signs, only on new ones, never without a responder,
never releasing by itself, and everything recorded."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sentinel_server import cli
from sentinel_server.db import session_scope
from sentinel_server.models import Alert, AuditEntry, BehaviorDetection, Notification, now
from sentinel_server.services import failsafe


def _alert(device_id: int, *, rule="det.ioc_hash_match", confidence="high", minutes_ago=0, key="a") -> int:
    with session_scope() as db:
        t = now() - timedelta(minutes=minutes_ago)
        a = Alert(device_id=device_id, rule_id=rule, title="Known-bad file found", severity="high", status="new",
                  detected_at=t, dedupe_key=f"fs-{key}", description="d", confidence=confidence, kind="verified",
                  first_event_at=t, last_event_at=t)
        db.add(a)
        db.flush()
        return a.id


@pytest.fixture
def responder(browser, tmp_path, capsys):
    """An enrolled responder that checks in the way the real one does."""
    out = tmp_path / "token"
    assert cli.main(["responder-token", "--out", str(out)]) == 0
    capsys.readouterr()
    headers = {"Authorization": f"Bearer {out.read_text().strip()}"}

    class R:
        def poll(self, can_act=True, isolated=False):
            resp = browser.client.post("/api/protect/responder/poll", headers=headers,
                                json={"version": "0.1.0", "can_act": can_act, "problem": "", "isolated": isolated})
            assert resp.status_code == 200, resp.text
            return resp.json()["order"]

        def report(self, order, ok=True, detail="Switched off 1 network adapter: Wi-Fi."):
            assert browser.client.post("/api/protect/responder/report", headers=headers,
                                json={"order_id": order["id"], "ok": ok, "detail": detail}).status_code == 204

    return R()


def status(browser) -> dict:
    return browser.get("/api/protect/failsafe").json()


def arm(browser, armed=True) -> dict:
    resp = browser.put("/api/protect/failsafe/settings", json={"armed": armed})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_it_is_off_until_armed_and_shows_the_sign_without_acting(make_agent, browser, responder):
    agent = make_agent([])
    assert status(browser)["armed"] is False
    _alert(agent.device_id)
    assert responder.poll() is None                       # not armed: nothing is ordered
    s = status(browser)
    assert s["state"] == "normal" and [x["kind"] for x in s["signs"]] == ["known_bad_file"]


def test_armed_it_isolates_on_a_new_near_certain_sign_and_records_everything(make_agent, browser, responder):
    agent = make_agent([])
    responder.poll()
    assert arm(browser)["ready"] is True
    _alert(agent.device_id)
    order = responder.poll()
    assert order == {"id": 1, "action": "isolate"}          # a name and a number: nothing else crosses over
    assert status(browser)["state"] == "isolate_ordered"
    responder.report(order)
    s = status(browser)
    assert s["state"] == "isolated" and s["history"][0]["event"] == "isolated"
    with session_scope() as db:
        actions = [a.action for a in db.query(AuditEntry).filter(AuditEntry.action.like("failsafe.%"))]
        assert {"failsafe.armed", "failsafe.isolate_ordered", "failsafe.isolated"} <= set(actions)
        assert db.query(Notification).filter(Notification.kind == "failsafe").count() == 1


def test_it_never_releases_by_itself_only_a_person_does(make_agent, browser, responder):
    agent = make_agent([])
    responder.poll()
    arm(browser)
    _alert(agent.device_id)
    responder.report(responder.poll())
    for _ in range(3):
        assert responder.poll(isolated=True) is None        # nothing tells it to reconnect
    assert status(browser)["state"] == "isolated"
    assert browser.post("/api/protect/failsafe/release", json={"reason": "False alarm, checked with IT"}).status_code == 200
    order = responder.poll(isolated=True)
    assert order["action"] == "release"
    responder.report(order, detail="Switched 1 network adapter back on.")
    s = status(browser)
    assert s["state"] == "normal" and s["history"][0]["event"] == "released"
    assert responder.poll() is None                          # the same alert does not fire it a second time


@pytest.mark.parametrize("kwargs", [
    {"rule": "det.bruteforce_success", "confidence": "medium"},   # a heuristic: asks a person
    {"rule": "det.ioc_hash_match", "confidence": "medium"},
    {"minutes_ago": 90},                                           # stale: history, not an emergency
])
def test_only_the_listed_fresh_high_confidence_signs_fire_it(make_agent, browser, responder, kwargs):
    agent = make_agent([])
    responder.poll()
    arm(browser)
    _alert(agent.device_id, **kwargs)
    assert responder.poll() is None and status(browser)["state"] == "normal"


def test_a_sign_from_before_arming_never_fires_it(make_agent, browser, responder):
    agent = make_agent([])
    _alert(agent.device_id, minutes_ago=5)
    responder.poll()
    arm(browser)
    assert responder.poll() is None and status(browser)["state"] == "normal"


def test_a_critical_high_confidence_behaviour_detection_fires_it_and_lesser_ones_do_not(make_agent, browser, responder):
    agent = make_agent([])
    responder.poll()
    arm(browser)

    def detection(severity, confidence, key):
        with session_scope() as db:
            db.add(BehaviorDetection(device_id=agent.device_id, rule_id="x.rule", title="Ransomware-like file changes",
                                     severity=severity, confidence=confidence, dedup_key=key, first_ts=now(), last_ts=now()))

    detection("high", "high", "k1")
    detection("critical", "medium", "k2")
    assert responder.poll() is None
    detection("critical", "high", "k3")
    assert responder.poll()["action"] == "isolate"


def test_armed_with_no_responder_it_says_it_could_not_act_and_orders_nothing(make_agent, browser):
    agent = make_agent([])
    arm(browser)
    _alert(agent.device_id)
    with session_scope() as db:
        failsafe.evaluate(db)
    s = status(browser)
    assert s["state"] == "normal" and s["ready"] is False and s["history"][0]["event"] == "could_not_act"
    assert "by hand" in s["history"][0]["detail"]
    with session_scope() as db:
        note = db.query(Notification).filter(Notification.kind == "failsafe").one()
        assert "could not act" in note.title


def test_a_person_can_isolate_drill_and_dismiss_and_impossible_requests_are_refused(make_agent, browser, responder):
    agent = make_agent([])
    assert browser.post("/api/protect/failsafe/isolate", json={}).status_code == 409    # no responder yet
    responder.poll()
    assert browser.post("/api/protect/failsafe/release", json={}).status_code == 409    # not isolated
    assert browser.post("/api/protect/failsafe/drill").status_code == 200
    order = responder.poll()
    assert order["action"] == "drill"
    assert browser.post("/api/protect/failsafe/isolate", json={}).status_code == 409    # busy
    responder.report(order, detail="Drill passed.")
    assert status(browser)["history"][0]["event"] == "drill_passed"
    key = f"alert:{_alert(agent.device_id)}"
    assert browser.post("/api/protect/failsafe/dismiss", json={"key": key}).status_code == 200
    arm(browser)
    assert responder.poll() is None and status(browser)["signs"] == []


def test_a_failed_isolation_goes_back_to_normal_and_shouts(make_agent, browser, responder):
    agent = make_agent([])
    responder.poll()
    arm(browser)
    _alert(agent.device_id)
    responder.report(responder.poll(), ok=False, detail="No adapter could be switched off. Wi-Fi: Access is denied")
    s = status(browser)
    assert s["state"] == "normal" and s["history"][0]["event"] == "isolate_failed"
    with session_scope() as db:
        titles = [n.title for n in db.query(Notification).filter(Notification.kind == "failsafe")]
        assert any("FAILED to isolate" in t and "by hand" in t for t in titles)


def test_the_responder_endpoints_need_the_credential_and_only_its_hash_is_stored(browser, responder, tmp_path):
    body = {"version": "0", "can_act": True, "problem": "", "isolated": False}
    post = browser.client.post
    assert post("/api/protect/responder/poll", json=body).status_code == 401
    assert post("/api/protect/responder/poll", json=body, headers={"Authorization": "Bearer nope"}).status_code == 401
    token = (tmp_path / "token").read_text().strip()
    with session_scope() as db:
        from sentinel_server.models import IntelSync

        stored = str(db.get(IntelSync, "failsafe").data)
        assert token not in stored and "token_sha256" in stored


def test_the_ai_assistant_has_no_way_to_reach_the_failsafe_or_backups():
    """The model explains; it never acts. No assistant tool may name anything in the protection module."""
    from pathlib import Path

    import sentinel_server.phases.assistant as assistant
    import sentinel_server.services.assistant_tools as tools

    for module in (assistant, tools):
        text = Path(module.__file__).read_text(encoding="utf-8")
        for forbidden in ("failsafe", "backups", "phases.protect", "responder", "isolate"):
            assert forbidden not in text, f"{module.__name__} mentions {forbidden}"
