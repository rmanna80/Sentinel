"""Two things borrowed from the wider field, held to Sentinel's own rule that nothing is estimated or implied:
what each fix is worth on the score, and how scan results line up with CISA's published goals."""

from __future__ import annotations

from sentinel_server.db import session_scope
from sentinel_server.models import FindingRecord
from sentinel_server.services import baseline

from .test_assistant import CHECKS, fixture


def _get(browser, path: str) -> dict:
    resp = browser.get(path)
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_every_goal_is_listed_once_and_only_checks_that_exist_are_cited():
    from sentinel_agent.checks import ALL_CHECKS

    ids = [g.id for g in baseline.GOALS]
    assert len(ids) == len(set(ids)) == 38
    real = {c.id for c in ALL_CHECKS} | {"vuln.matcher"}
    for g in baseline.GOALS:
        assert set(g.checks) <= real, g.id
        assert set(g.only) <= set(g.checks), g.id
        # exactly one way of being answered
        assert sum([bool(g.checks), bool(g.ask), g.ot_only, g.planned]) == 1, g.id


def test_baseline_never_says_met_and_marks_what_a_person_must_answer(make_agent, browser):
    agent = make_agent(CHECKS)
    agent.scan(fixture(public_enabled=False))
    b = _get(browser, "/api/dashboard/baseline")
    assert "not a compliance assessment" in b["disclaimer"]
    assert b["source_url"].startswith("https://www.cisa.gov/")
    rows = {r["id"]: r for r in b["goals"]}
    assert {r["state"] for r in b["goals"]} <= {"gap", "accepted", "no_gap", "not_checked", "not_covered", "person"}
    assert rows["2.W"]["state"] == "gap" and rows["2.W"]["findings"]        # the firewall profile is off
    assert rows["2.R"]["state"] == "person" and "backup" in rows["2.R"]["detail"].lower()
    assert rows["2.N"]["state"] == "not_covered"
    assert rows["2.X"]["state"] == "person" and rows["2.X"]["ot_only"]
    assert rows["1.E"]["state"] == "not_checked"                           # lookups are off
    assert rows["2.T"]["state"] == "not_checked"                           # the log checks did not run
    assert sum(b["counts"].values()) == 38


def test_an_accepted_problem_is_accepted_in_the_baseline_too_not_no_gap(make_agent, browser):
    agent = make_agent(CHECKS)
    agent.scan(fixture(public_enabled=False))
    with session_scope() as db:
        for f in db.query(FindingRecord).filter(FindingRecord.check_id == "win.firewall.profiles"):
            f.status = "accepted_risk"
    row = {r["id"]: r for r in _get(browser, "/api/dashboard/baseline")["goals"]}["2.W"]
    assert row["state"] == "accepted" and row["detail"].startswith("You chose to accept this")


def test_no_device_means_nothing_is_claimed(browser):
    b = _get(browser, "/api/dashboard/baseline")
    assert b["counts"]["no_gap"] == 0 and b["counts"]["gap"] == 0


def test_improvement_points_are_the_score_formula_and_add_up(make_agent, browser):
    agent = make_agent(CHECKS)
    agent.scan(fixture(public_enabled=False))
    p = _get(browser, "/api/dashboard/improvements")
    overview = _get(browser, "/api/dashboard/overview")
    assert p["actions"], "the fixture has open findings"
    worth = {"critical": 20, "high": 8, "medium": 3, "low": 1}
    assert all(a["points"] == worth[a["severity"]] for a in p["actions"])
    assert p["raw_now"] == overview["raw_score"]
    assert p["score_after_all"] == min(100, p["raw_now"] + sum(a["points"] for a in p["actions"])) == 100
    assert p["raw_now"] <= p["score_after_top"] <= p["score_after_all"]
    assert p["score_after_top"] == p["raw_now"] + sum(a["points"] for a in p["actions"][:3])


def test_accepted_risks_go_last_and_say_they_still_cost_points(make_agent, browser):
    agent = make_agent(CHECKS)
    agent.scan(fixture(public_enabled=False))
    with session_scope() as db:
        f = db.query(FindingRecord).filter(FindingRecord.check_id == "win.firewall.profiles").first()
        f.status = "accepted_risk"
        accepted_id = f.id
    actions = _get(browser, "/api/dashboard/improvements")["actions"]
    assert actions[-1]["finding_id"] == accepted_id and actions[-1]["accepted"]
    assert "still costs" in actions[-1]["why_first"]


def test_improvements_with_no_device(browser):
    p = _get(browser, "/api/dashboard/improvements")
    assert p["actions"] == [] and p["device_id"] is None


def test_no_gap_needs_every_related_check_to_have_completed(make_agent, browser):
    """UAC ran and passed, but the accounts check for the same goal did not run: that is not "no gap"."""
    agent = make_agent(CHECKS)
    agent.scan(fixture(public_enabled=True))
    rows = {r["id"]: r for r in _get(browser, "/api/dashboard/baseline")["goals"]}
    assert rows["2.W"]["state"] in {"not_checked", "gap"}  # most of its checks were not in this scan
    for r in rows.values():
        if r["state"] == "no_gap":
            assert "did not complete" not in r["detail"]
