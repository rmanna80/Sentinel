"""The score says what it does not cover (audit DA-03, DA-04)."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sentinel_server.db import session_scope
from sentinel_server.models import CheckRun, Device, Scan, SoftwareRecord, now
from sentinel_server.services.scoring import device_posture, fleet_posture


@pytest.fixture
def db(app):
    with session_scope() as session:
        yield session


def _device(db, name="pc"):
    d = Device(name=name, hostname=name, os_family="windows", os_name="Windows 11", os_version="24H2",
               arch="x64", agent_version="0", token_hash=name * 8)
    db.add(d)
    db.flush()
    return d


def _scan(db, device, *, age_days=0, status="completed", checks=4):
    done = now() - timedelta(days=age_days)
    s = Scan(device_id=device.id, scan_type="posture", status=status, requested_at=done, completed_at=done)
    db.add(s)
    db.flush()
    for i in range(checks):
        db.add(CheckRun(scan_id=s.id, check_id=f"c{i}", check_version="1", title="t", category="c", status="passed"))
    db.flush()
    return s


def test_fresh_clean_scan_scores_without_caveats(db):
    d = _device(db)
    _scan(db, d)
    p = device_posture(db, d.id, 0.75)
    assert p.score == 100 and not p.incomplete and not p.stale and p.caveats == []


def test_an_old_scan_is_not_shown_as_a_current_score(db):
    d = _device(db)
    _scan(db, d, age_days=400)
    p = device_posture(db, d.id, 0.75)
    assert p.score is None and p.incomplete and p.stale
    assert "400 days old" in p.caveats[0]


def test_failed_scans_after_the_basis_scan_are_reported(db):
    d = _device(db)
    _scan(db, d, age_days=3)
    for _ in range(2):
        _scan(db, d, age_days=1, status="failed", checks=0)
    p = device_posture(db, d.id, 0.75)
    assert p.score == 100 and any("2 newer posture scan(s) failed" in c for c in p.caveats)


def test_software_never_matched_against_vulnerability_data_is_called_out(db):
    d = _device(db)
    scan = _scan(db, d)
    for i in range(300):
        db.add(SoftwareRecord(device_id=d.id, name=f"pkg{i}", version="1", ecosystem="pypi", source="pip",
                              last_scan_id=scan.id, match_status=("pending", "error", "no_source")[i % 3]))
    db.add(SoftwareRecord(device_id=d.id, name="gone", version="1", ecosystem="pypi", source="pip",
                          is_present=False, match_status="pending"))
    db.flush()
    p = device_posture(db, d.id, 0.75)
    assert p.score == 100  # the posture number stands, with its limit stated next to it
    assert any(c.startswith("300 of 300 installed programs have not been checked") for c in p.caveats)
    fleet = fleet_posture(db, [d.id, _device(db, "other").id], 0.75)
    assert any("1 device(s) have installed programs that have not been checked" in c for c in fleet.caveats)
