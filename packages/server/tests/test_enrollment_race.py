"""An enrollment code enrolls exactly one device, even when several agents present it at the same instant."""

from __future__ import annotations

import threading

from sentinel_agent.testing import windows_host
from sentinel_server.db import session_scope
from sentinel_server.models import Device
from sqlalchemy import func, select


def test_parallel_enrollments_with_one_code_create_one_device(app, browser):
    code = browser.post("/api/devices/enrollment-codes").json()["code"]
    body = {"code": code, "host": windows_host().model_dump(mode="json")}
    results: list[int] = []
    barrier = threading.Barrier(8)

    def attempt() -> None:
        barrier.wait()
        results.append(browser.client.post("/api/agent/enroll", json=body).status_code)

    threads = [threading.Thread(target=attempt) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results) == [200] + [403] * 7
    with session_scope() as db:
        assert db.execute(select(func.count(Device.id))).scalar_one() == 1


def test_used_code_is_refused_afterwards(app, browser):
    code = browser.post("/api/devices/enrollment-codes").json()["code"]
    body = {"code": code, "host": windows_host().model_dump(mode="json")}
    assert browser.client.post("/api/agent/enroll", json=body).status_code == 200
    assert browser.client.post("/api/agent/enroll", json=body).status_code == 403
