"""SQLite has one writer. These tests pin the two guards that keep one slow transaction from locking everyone out."""

from __future__ import annotations

import logging
import threading

import httpx
import pytest
from sentinel_server import audit
from sentinel_server import db as dbmod
from sentinel_server.db import session_scope
from sentinel_server.integrations import http
from sentinel_server.models import AuditEntry, IntelSync
from sqlalchemy import select
from sqlalchemy.exc import OperationalError


def _ok(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={})


@pytest.mark.expects_lock_breach
def test_outbound_request_under_the_write_lock_is_caught(app, monkeypatch) -> None:
    monkeypatch.setattr(http, "_transport", httpx.MockTransport(_ok))
    with session_scope() as db:
        http.request("kev", "GET", "https://example.org/a", purpose="t", payload_summary="none")  # reads only: fine
        db.add(IntelSync(source="lock-test", status="never", data={}))
        db.flush()  # from here this thread holds the write lock
        with pytest.raises(AssertionError, match="open database write transaction"):
            http.request("kev", "GET", "https://example.org/b", purpose="t", payload_summary="none")
    http.request("kev", "GET", "https://example.org/c", purpose="t", payload_summary="none")  # committed: fine again


@pytest.mark.expects_lock_breach
def test_outside_production_it_warns_instead_of_failing(app, monkeypatch, caplog) -> None:
    monkeypatch.setattr(http, "_transport", httpx.MockTransport(_ok))
    monkeypatch.setattr(http, "STRICT_WRITE_LOCK", False)
    with session_scope() as db, caplog.at_level(logging.WARNING):
        db.add(IntelSync(source="lock-test", status="never", data={}))
        db.flush()
        http.check_no_write_lock("an outbound request to example.org (kev)")
    assert "example.org" in caplog.text and "INSERT INTO intel_sync" in caplog.text


def test_another_threads_transaction_does_not_count(app) -> None:
    seen: list[str | None] = []
    with session_scope() as db:
        db.add(IntelSync(source="lock-test", status="never", data={}))
        db.flush()
        worker = threading.Thread(target=lambda: seen.append(dbmod.write_lock_held_by_this_thread()))
        worker.start()
        worker.join()
        assert dbmod.write_lock_held_by_this_thread() is not None
    assert seen == [None]
    assert dbmod.write_lock_held_by_this_thread() is None


def test_a_long_write_transaction_is_named_in_the_log(app, monkeypatch, caplog) -> None:
    monkeypatch.setattr(dbmod, "SLOW_WRITE_SECONDS", 0.0)
    with caplog.at_level(logging.WARNING, logger="sentinel_server.db"), session_scope() as db:
        db.add(IntelSync(source="lock-test", status="never", data={}))
    assert "write transaction stayed open" in caplog.text and "INSERT INTO intel_sync" in caplog.text


def _unsealed(db) -> int:
    return len(list(db.execute(select(AuditEntry.id).where(AuditEntry.seq.is_(None))).scalars()))


def test_releasing_a_savepoint_does_not_seal_under_the_open_transaction(app, monkeypatch) -> None:
    """The lockout this file exists for: an audit entry written inside a savepoint (opening an incident while
    logs are ingested) used to start sealing when the savepoint was released. Sealing takes the write lock on a
    second connection, the surrounding transaction still held it, and every write waited 30 seconds."""
    calls: list[bool] = []
    real = audit.seal
    monkeypatch.setattr(audit, "seal", lambda *a, **k: (calls.append(True), real(*a, **k))[1])
    with session_scope() as db:
        with db.begin_nested():
            audit.record(db, "system", "incident.opened", "incident", 1)
        assert calls == []  # the autouse fixture also fails this test if a second connection tried to write
        with db.begin_nested():
            db.add(IntelSync(source="lock-test", status="never", data={}))
        assert calls == []
    assert calls == [True]
    with session_scope() as db:
        assert _unsealed(db) == 0


def test_sealing_asked_for_inside_a_write_transaction_is_postponed_not_deadlocked(app) -> None:
    with session_scope() as db:
        audit.record(db, "system", "test.entry")
        db.flush()
        assert audit.seal() == 0  # returns at once instead of waiting 30 s for its own thread
    with session_scope() as db:
        assert _unsealed(db) == 0  # sealed by the commit that followed


def test_a_busy_database_answers_503_with_retry_after_not_500(app, anon) -> None:
    def busy():
        raise OperationalError("UPDATE devices SET last_seen_at=?", {}, Exception("database is locked"))
        yield

    def broken():
        raise OperationalError("SELECT 1", {}, Exception("no such table: devices"))
        yield

    login = {"username": "nobody", "password": "x" * 12}
    app.dependency_overrides[dbmod.get_db] = busy
    resp = anon.post("/api/auth/login", json=login)
    assert resp.status_code == 503
    assert resp.headers["retry-after"] == "5"
    assert "try again" in resp.json()["detail"]
    app.dependency_overrides[dbmod.get_db] = broken  # any other database error is still an error
    assert anon.post("/api/auth/login", json=login).status_code == 500
