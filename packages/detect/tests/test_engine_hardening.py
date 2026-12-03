"""The engine must keep running whatever the telemetry contains (December 2026 audit, D-01/03/07/10/22)."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta

import pytest
from sentinel_core.telemetry import EventKind, TelemetryEvent
from sentinel_detect import Engine, ProcessTree, StreamBuilder, SuppressionList
from sentinel_detect.rules import Rule

EXPLORER = r"C:\Windows\explorer.exe"
PWSH = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
WINWORD = r"C:\Program Files\Microsoft Office\root\Office16\winword.exe"
RUN_KEY = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
PAD = "A" * 8100  # the collectors allow command lines up to 8,192 characters


def _engine(**kw) -> Engine:
    return Engine(suppressions=SuppressionList([]), **kw)


@pytest.mark.parametrize("build", [
    lambda b: (b.process_create("W", WINWORD, parent_guid="E", parent_image=EXPLORER),
               b.process_create("P", PWSH, parent_guid="W", parent_image=WINWORD, command_line="powershell -enc " + PAD)),
    lambda b: (b.process_create("P", PWSH, parent_guid="E", parent_image=EXPLORER),
               b.registry_set("P", RUN_KEY + "\\" + "k" * 900, "Updater", value="x", image=PWSH)),
    lambda b: (b.process_create("V", r"C:\Windows\System32\vssadmin.exe", parent_guid="E", parent_image=EXPLORER,
                                command_line="vssadmin delete shadows /all /quiet " + PAD),),
])
def test_over_long_fields_still_produce_a_detection(build):
    b = StreamBuilder()
    build(b)
    engine = _engine()
    detections = engine.feed_stream(b.events)
    assert detections, "the padded event must still be detected, not crash the rule"
    assert not engine.rule_errors
    for d in detections:
        assert len(d.explanation) <= 8000 and len(d.summary) <= 1000 and len(d.dedup_key) <= 512


def test_long_dedup_keys_stay_distinct_and_stable():
    def key_for(suffix: str) -> str:
        b = StreamBuilder()
        b.process_create("P", PWSH, parent_guid="E", parent_image=EXPLORER)
        b.registry_set("P", RUN_KEY + "\\" + "k" * 900 + suffix, "Updater", value="x", image=PWSH)
        return next(d.dedup_key for d in _engine().feed_stream(b.events) if d.rule_id == "persist.autorun_registry")

    assert key_for("a") == key_for("a") and key_for("a") != key_for("b")


def test_a_failing_rule_does_not_stop_the_other_rules_or_the_stream():
    class Broken(Rule):
        id = "test.broken"

        def observe(self, event, tree, emit):
            raise RuntimeError("boom")

    from sentinel_detect import default_rules

    engine = _engine(rules=[Broken(), *default_rules()])
    b = StreamBuilder()
    b.process_create("W", WINWORD, parent_guid="E", parent_image=EXPLORER)
    b.process_create("P", PWSH, parent_guid="W", parent_image=WINWORD)
    detections = engine.feed_stream(b.events)
    assert any(d.rule_id == "exec.office_spawns_interpreter" for d in detections)
    assert engine.rule_errors["test.broken"] == len(b.events)


def test_full_tree_stays_fast_when_nothing_ever_exits():
    # The steady state of a long-running sensor whose collector reports no exits. Eviction used to copy and
    # scan every key on each insert: about 16 creates a second at 200,000 nodes.
    tree = ProcessTree(max_nodes=20_000)
    base = datetime(2026, 1, 1, tzinfo=UTC)

    def create(i: int) -> TelemetryEvent:
        return TelemetryEvent(kind=EventKind.PROCESS_CREATE, ts=base + timedelta(seconds=i), host="H", seq=i,
                              pid=i % 60000, process_guid=f"g{i}", image=r"C:\a.exe", parent_guid=f"g{i - 1}")

    for i in range(20_000):
        tree.ingest(create(i))
    start = time.perf_counter()
    for i in range(20_000, 30_000):
        tree.ingest(create(i))
    per_second = 10_000 / (time.perf_counter() - start)
    assert len(tree) == 20_000
    assert per_second > 5_000, f"{per_second:.0f} creates/s on a full tree"
    assert tree.get("g0") is None and tree.get("g29999") is not None  # oldest dropped, newest kept


def test_exited_processes_are_evicted_before_live_ones_without_scanning():
    tree = ProcessTree(max_nodes=4)
    b = StreamBuilder()
    for guid in ("live1", "gone1", "live2", "gone2"):
        b.process_create(guid, r"C:\x.exe")
    b.process_exit("gone1")
    b.process_exit("gone2")
    b.process_create("new1", r"C:\x.exe")
    b.process_create("new2", r"C:\x.exe")
    for e in b.events:
        tree.ingest(e)
    assert {g for g in ("live1", "live2", "new1", "new2") if tree.get(g)} == {"live1", "live2", "new1", "new2"}
    assert tree.get("gone1") is None and tree.get("gone2") is None


def test_tree_remembers_a_bounded_command_line():
    tree = ProcessTree()
    b = StreamBuilder()
    b.process_create("P", PWSH, command_line="x" * 8000)
    node = tree.ingest(b.events[0])
    assert len(node.command_line) == 2048


def test_event_stamped_far_in_the_future_cannot_expire_in_flight_state():
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    engine = _engine(clock=lambda: now)
    b = StreamBuilder(start=now - timedelta(minutes=5))
    b.process_create("W", WINWORD, parent_guid="E", parent_image=EXPLORER)
    b.process_create("P", PWSH, parent_guid="W", parent_image=WINWORD)
    b.network_connect("P", "8.8.8.8", 443, image=PWSH)
    for e in b.events:
        engine.feed(e)
    poison = StreamBuilder(start=datetime(2099, 1, 1, tzinfo=UTC))
    poison.process_create("X", EXPLORER)
    assert engine.feed(poison.events[0]) == [] and engine.dropped_future_events == 1
    tamper = StreamBuilder(start=now - timedelta(minutes=4))
    tamper.registry_set("P", RUN_KEY, "Updater", value="x", image=PWSH)
    fired = engine.feed(tamper.events[0])
    assert any(d.rule_id == "intrusion.suspicious_exec_chain" for d in fired)  # the chain survived the bad timestamp


def test_old_recordings_still_replay():
    b = StreamBuilder(start=datetime(2019, 5, 1, tzinfo=UTC))
    b.process_create("W", WINWORD, parent_guid="E", parent_image=EXPLORER)
    b.process_create("P", PWSH, parent_guid="W", parent_image=WINWORD)
    assert _engine().feed_stream(b.events)


def test_dedup_map_is_pruned():
    engine = _engine(dedup_window=timedelta(minutes=1))
    base = datetime(2026, 1, 1, tzinfo=UTC)
    for i in range(3000):
        b = StreamBuilder(start=base + timedelta(minutes=2 * i))
        b.process_create(f"W{i}", WINWORD, parent_guid="E", parent_image=EXPLORER)
        b.process_create(f"P{i}", PWSH, parent_guid=f"W{i}", parent_image=WINWORD)
        for e in b.events:
            engine.feed(e)
    assert len(engine._last_emit) < 1500  # far fewer than the 3,000 keys it has seen


def test_an_empty_custom_tree_is_used_not_replaced():
    tree = ProcessTree(max_nodes=7)
    assert Engine(tree=tree).tree is tree


def test_naive_timestamps_are_taken_as_utc():
    e = TelemetryEvent(kind=EventKind.PROCESS_CREATE, ts=datetime(2026, 1, 1, 12, 0), host="H", seq=0, pid=1,
                       process_guid="g", image=EXPLORER)
    assert e.ts.tzinfo is UTC
    assert _engine().feed(e) == []


# --------------------------------------------------------------------------- Sigma matching cost (audit D-06)


def test_sigma_wildcards_match_like_a_glob_and_stay_fast_on_hostile_input():
    import time

    from sentinel_detect.sigma import _string_test

    is_match = _string_test(None, r"c:\users\\*\appdata\\*.exe", cased=False)  # \\* = a backslash, then a wildcard
    assert is_match(r"c:\users\ana\appdata\local\x.exe") and not is_match(r"c:\users\ana\appdata\x.dll")
    assert _string_test("contains", "a?c", False)("xxabcxx") and not _string_test("contains", "a?c", False)("ac")
    assert _string_test("startswith", "ab*d", False)("abXXd-tail")
    assert not _string_test("endswith", "ab*d", False)("abXXd-tail")
    assert _string_test(None, r"100\*", False)("100*") and not _string_test(None, r"100\*", False)("1000")
    assert _string_test(None, "a*", False)("a\nb")  # a wildcard crosses newlines, as before

    start = time.perf_counter()
    assert not _string_test(None, r"*\\*\\*\\*\\*.zzz", False)("\\" * 8000)  # this took seconds as a regular expression
    assert not _string_test("contains", "* -e* * -n* * -w* *x", False)(" -e -n -w " * 800)
    assert time.perf_counter() - start < 1.0


def test_sigma_refuses_a_regex_that_repeats_a_repeating_group():
    import pytest
    from sentinel_detect.sigma import SigmaUnsupported, _value_test

    with pytest.raises(SigmaUnsupported, match="repeats"):
        _value_test(["re"], r"(\w+\s?)+\.ps1$")
    assert _value_test(["re"], r"\\temp\\[a-z]{8}\.exe$")((None, r"c:\temp\abcdefgh.exe", None))
