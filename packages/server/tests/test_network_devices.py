"""Sentinel Net: the inventory of devices each computer has seen on its own network."""

from __future__ import annotations

import json

from sentinel_agent.checks.common.neighbors import NetworkNeighbors
from sentinel_agent.testing import linux_host


def _table(*rows: tuple[str, str]) -> dict:
    neigh = [{"dst": ip, "dev": "eth0", "lladdr": mac, "state": ["REACHABLE"]} for ip, mac in rows]
    return {"commands": {"ip.neigh": {"stdout": json.dumps(neigh)},
                         "ip.route_default": {"stdout": json.dumps([{"gateway": "192.168.1.1"}])},
                         "ip.route6_default": {"stdout": "[]"}}}


ROUTER, PI, PHONE = ("192.168.1.1", "3c:84:6a:11:22:33"), ("192.168.1.20", "b8:27:eb:aa:bb:cc"), \
    ("192.168.1.37", "da:a1:19:0c:5e:42")


def _devices(browser, device_id):
    r = browser.get("/api/network/devices", params={"device_id": device_id})
    assert r.status_code == 200, r.text
    return r.json()


def _notices(browser):
    body = browser.get("/api/notifications").json()
    return [n for n in (body["items"] if isinstance(body, dict) else body) if n["kind"] == "network"]


def test_first_reading_is_a_quiet_baseline_and_later_devices_are_announced(make_agent, browser):
    agent = make_agent([NetworkNeighbors], linux_host())
    assert agent.scan(_table(ROUTER, PI))["status"] == "completed"
    page = _devices(browser, agent.device_id)
    assert page["total"] == 2 and page["new_unreviewed"] == 0 and _notices(browser) == []
    router = next(d for d in page["items"] if d["mac"] == ROUTER[1])
    assert router["is_gateway"] and router["in_baseline"] and not router["randomized"] and router["ips"] == ["192.168.1.1"]
    assert "not proof" in page["limits"]

    agent.scan(_table(ROUTER, PI, PHONE))
    page = _devices(browser, agent.device_id)
    assert page["total"] == 3 and page["new_unreviewed"] == 1
    phone = next(d for d in page["items"] if d["mac"] == PHONE[1])
    assert phone["randomized"] and not phone["in_baseline"] and phone["times_seen"] == 1
    assert next(d for d in page["items"] if d["mac"] == PI[1])["times_seen"] == 2
    (notice,) = _notices(browser)
    assert "192.168.1.37" in notice["title"] and "random" in notice["body"]  # says it may be a known phone

    agent.scan(_table(ROUTER, PI, PHONE))  # seen again: no second notification
    assert len(_notices(browser)) == 1


def test_a_device_keeps_its_history_when_its_address_changes_and_when_it_is_absent(make_agent, browser):
    agent = make_agent([NetworkNeighbors], linux_host())
    agent.scan(_table(ROUTER, PI))
    agent.scan(_table(ROUTER, ("192.168.1.77", PI[1])))
    pi = next(d for d in _devices(browser, agent.device_id)["items"] if d["mac"] == PI[1])
    assert pi["ips"] == ["192.168.1.77", "192.168.1.20"]
    agent.scan(_table(ROUTER))  # the Pi is not in the table this time: it stays listed, with its last-seen time
    page = _devices(browser, agent.device_id)
    assert page["total"] == 2 and next(d for d in page["items"] if d["mac"] == PI[1])["times_seen"] == 2


def test_owner_can_name_and_trust_a_device_and_it_is_audited(make_agent, browser):
    agent = make_agent([NetworkNeighbors], linux_host())
    agent.scan(_table(ROUTER))
    agent.scan(_table(ROUTER, PHONE))
    phone = next(d for d in _devices(browser, agent.device_id)["items"] if d["mac"] == PHONE[1])
    r = browser.patch(f"/api/network/devices/{phone['id']}", json={"label": "  Sam's   phone ", "trusted": True})
    assert r.status_code == 200 and r.json()["label"] == "Sam's phone" and r.json()["trusted"] is True
    assert _devices(browser, agent.device_id)["new_unreviewed"] == 0
    assert browser.patch(f"/api/network/devices/{phone['id']}", json={"label": "x" * 121}).status_code == 422
    assert browser.patch(f"/api/network/devices/{phone['id']}", json={"mac": "00:00:00:00:00:00"}).status_code == 422
    assert browser.patch("/api/network/devices/999999", json={"trusted": True}).status_code == 404
    actions = [e["action"] for e in browser.get("/api/audit", params={"limit": 20}).json()["items"]]
    assert "network.device_updated" in actions


def test_new_device_notices_can_be_switched_off(make_agent, browser):
    assert browser.put("/api/settings/notifications", json={"new_network_devices": False}).status_code == 200
    agent = make_agent([NetworkNeighbors], linux_host())
    agent.scan(_table(ROUTER))
    agent.scan(_table(ROUTER, PHONE))
    assert _notices(browser) == [] and _devices(browser, agent.device_id)["new_unreviewed"] == 1


def test_inventory_is_bounded_and_requires_sign_in(make_agent, browser, anon, monkeypatch):
    from sentinel_server.services import ingest

    monkeypatch.setattr(ingest, "MAX_NETWORK_DEVICES_PER_OBSERVER", 5)
    agent = make_agent([NetworkNeighbors], linux_host())
    flood = [(f"10.0.{i // 250}.{i % 250 + 1}", f"02:00:00:00:{i // 256:02x}:{i % 256:02x}") for i in range(300)]
    agent.scan(_table(*flood))
    assert _devices(browser, agent.device_id)["total"] == 5
    assert browser.get("/api/network/devices", params={"device_id": 424242}).status_code == 404
    anon.cookies.clear()
    assert anon.get("/api/network/devices", params={"device_id": agent.device_id}).status_code == 401
