"""Statistical baselines: robust scoring, drift, cold start, persistence, and the held-out evaluation."""

from __future__ import annotations

import random
import statistics
from datetime import UTC, datetime, timedelta

import pytest
from sentinel_detect import Engine, StreamBuilder, SuppressionList, default_corpus
from sentinel_detect.baseline import Ewma, PairBaseline, RareProcessPair, robust_score
from sentinel_detect.lab import evaluate_pair_baseline

T0 = datetime(2026, 1, 1, tzinfo=UTC)
EXPLORER = r"C:\Windows\explorer.exe"
PWSH = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
EXCEL = r"C:\Program Files\Microsoft Office\root\Office16\excel.exe"
NOTEPAD = r"C:\Windows\System32\notepad.exe"


def test_an_outlier_in_the_history_does_not_hide_the_next_one():
    rng = random.Random(7)
    history = [20 + rng.gauss(0, 2) for _ in range(200)] + [95.0, 97.0, 99.0]  # three earlier spikes
    robust = robust_score(90.0, history)
    mean, std = statistics.fmean(history), statistics.pstdev(history)
    assert robust.confident and robust.z > 20  # the median and MAD still see 90 as far outside normal
    assert (90.0 - mean) / std < robust.z / 3  # mean and standard deviation were stretched by those spikes
    assert abs(robust_score(21.0, history).z) < 2


def test_cold_start_and_flat_history_are_handled():
    assert robust_score(5.0, []).confident is False and robust_score(5.0, []).z == 0
    assert robust_score(50.0, [50.0] * 10).confident is False  # ten samples say very little
    flat = robust_score(50.5, [50.0] * 100)
    assert flat.confident and abs(flat.z) < 1  # a flat history does not make a small wobble enormous
    assert robust_score(80.0, [50.0] * 100).z > 10


def test_ewma_follows_a_lasting_change_but_not_a_single_spike():
    rng = random.Random(3)
    base = Ewma(alpha=0.05)
    for _ in range(200):
        base.update(30 + rng.gauss(0, 1))
    assert base.score(90.0).z > 10  # a spike stands out ...
    base.update(90.0)
    assert base.score(31.0).confident and abs(base.score(31.0).z) < 3  # ... and one spike does not move normal
    for _ in range(200):
        base.update(60 + rng.gauss(0, 1))  # the level really changed (new workload)
    assert abs(base.score(60.0).z) < 2 and base.score(30.0).z < -3
    with pytest.raises(ValueError):
        Ewma(alpha=0)


def _engine(baseline: PairBaseline) -> Engine:
    return Engine(rules=[RareProcessPair(baseline)], suppressions=SuppressionList([]))


def _starts(parent: str, child: str, n: int, start: datetime, guid: str = "p") -> list:
    b = StreamBuilder(start=start, step=timedelta(minutes=5))
    for i in range(n):
        b.process_create(f"{guid}{i}", child, parent_guid="E", parent_image=parent)
    return b.events


def test_nothing_is_reported_until_the_device_has_been_learned():
    baseline = PairBaseline(min_events=50, min_span=timedelta(days=1))
    engine = _engine(baseline)
    assert engine.feed_stream(_starts(EXCEL, PWSH, 1, T0)) == []  # day one: no baseline, so nothing is "rare"
    assert engine.feed_stream(_starts(EXPLORER, NOTEPAD, 60, T0)) == [] and not baseline.ready  # enough events, too short
    engine.feed_stream(_starts(EXPLORER, NOTEPAD, 5, T0 + timedelta(days=2), "q"))
    assert baseline.ready


def test_a_new_pairing_with_a_code_runner_is_reported_once_and_ordinary_new_software_is_not():
    baseline = PairBaseline(min_events=10, min_span=timedelta(hours=1))
    engine = _engine(baseline)
    engine.feed_stream(_starts(EXPLORER, PWSH, 20, T0))  # the user opens PowerShell from Explorer all the time
    later = T0 + timedelta(days=1)
    assert engine.feed_stream(_starts(EXPLORER, PWSH, 3, later, "a")) == []  # known pairing
    assert engine.feed_stream(_starts(EXPLORER, r"C:\Program Files\NewApp\newapp.exe", 3, later, "b")) == []  # not a code runner
    (first,) = engine.feed_stream(_starts(EXCEL, PWSH, 1, later, "c"))
    assert first.rule_id == "baseline.rare_process_pair" and first.severity.value == "low"
    assert "has never started" in first.explanation and "not a known attack pattern" in first.explanation
    assert engine.feed_stream(_starts(EXCEL, PWSH, 5, later + timedelta(hours=2), "d")) == []  # learned: reported once


def test_baseline_survives_a_restart_and_rejects_a_damaged_file():
    baseline = PairBaseline(min_events=10, min_span=timedelta(hours=1))
    engine = _engine(baseline)
    engine.feed_stream(_starts(EXPLORER, PWSH, 20, T0))
    saved = engine.snapshot()

    fresh = PairBaseline(min_events=10, min_span=timedelta(hours=1))
    resumed = _engine(fresh)
    resumed.restore(saved)
    assert fresh.ready and fresh.seen("explorer.exe", "powershell.exe") == 20  # not back to cold start
    for bad in (None, 5, {"version": 99}, {"version": 1, "events": "x"}, {"version": 1, "events": -1},
                {"version": 1, "events": 3, "first": "2026-01-01T00:00:00", "pairs": []}):  # no time zone
        assert PairBaseline().load_state(bad) is False
    partial = PairBaseline()
    assert partial.load_state({"version": 1, "events": 2, "pairs": [["a", "b", 2], ["a"], ["x", 5, 1], ["c", "d", -1]]})
    assert partial.counts == {("a", "b"): 2.0}


def test_old_habits_fade_and_memory_is_bounded():
    baseline = PairBaseline(min_events=0, min_span=timedelta(0), decay_every=100, max_pairs=5)
    baseline.observe("old.exe", "cmd.exe", T0)
    for i in range(400):
        baseline.observe("explorer.exe", "notepad.exe", T0 + timedelta(minutes=i))
    assert baseline.seen("old.exe", "cmd.exe") == 0  # seen once, long ago: forgotten, so it would be reported again
    for i in range(50):
        baseline.observe(f"p{i}.exe", "c.exe", T0)
    assert len(baseline.counts) <= 5
    generation = baseline.generation
    baseline.reset()
    assert baseline.events == 0 and not baseline.counts and baseline.generation == generation + 1


def test_held_out_evaluation_never_scores_a_scenario_it_learned_from():
    result = evaluate_pair_baseline(default_corpus())
    assert result["benign_held_out"] >= 15 and result["malicious"] >= 20
    assert 0 < result["malicious_flagged"] < result["malicious"]  # a partial signal, and reported as one
    # The published figures: if a change moves them, the documentation has to move with them.
    assert (result["malicious_flagged"], result["benign_flagged"]) == (11, 5)
    assert "not real-world accuracy" in result["caveat"]
