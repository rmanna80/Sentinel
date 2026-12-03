"""Sentinel X keeps its memory across an agent restart (audit D-11)."""

from __future__ import annotations

import json
import stat
import sys

from sentinel_agent.telemetry import persist
from sentinel_agent.telemetry.auditd import AuditState
from sentinel_agent.telemetry.pump import correlate, deliver, outbox
from sentinel_detect import Engine, StreamBuilder

EXPLORER = r"C:\Windows\explorer.exe"
PWSH = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
WINWORD = r"C:\Program Files\Microsoft Office\root\Office16\winword.exe"


class Once:
    def __init__(self, events):
        self.events = events

    def collect(self):
        events, self.events = self.events, []
        return events


class Sink:
    def __init__(self):
        self.got = []

    def send_detections(self, detections):
        self.got.extend(detections)


def _before_restart():
    b = StreamBuilder()
    b.process_create("W", WINWORD, parent_guid="E", parent_image=EXPLORER)
    b.process_create("P", PWSH, parent_guid="W", parent_image=WINWORD,
                     command_line="powershell -enc AAA --password Hunter2xyz")
    return b


def test_undelivered_detections_and_ancestry_survive_a_restart(tmp_path):
    path = tmp_path / persist.FILE_NAME
    first = Engine()
    b = _before_restart()
    assert correlate(Once(b.events), first) >= 1  # the server is down: nothing is delivered
    persist.save(path, first)
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert "Hunter2xyz" not in path.read_text()  # command lines are redacted before they reach the disk

    second = Engine()  # the agent starts again
    restored = persist.load(path, second)
    assert restored["processes"] == 2 and restored["outbox"] == len(outbox(first)) >= 1
    sink = Sink()
    assert {d.rule_id for d in deliver(second, sink)} == {d.rule_id for d in outbox(first)}

    # a process that started before the restart still has its ancestry afterwards
    assert [n.image_name for n in second.tree.ancestry("P")] == ["powershell.exe", "winword.exe"]
    restored_cmd = second.tree.get("P").command_line  # kept, with the secret removed (it was once lost entirely)
    assert restored_cmd is not None and restored_cmd.startswith("powershell -enc AAA") and "Hunter2xyz" not in restored_cmd
    # and what was already reported is not reported a second time when the same events are seen again
    assert correlate(Once(b.events), second) == 0


def test_linux_pid_identities_survive_a_restart(tmp_path):
    path = tmp_path / persist.FILE_NAME
    state = AuditState()
    state.started(100, 7, "/usr/sbin/nginx")
    state.seq = 41
    persist.save(path, Engine(), state)
    again = AuditState()
    assert persist.load(path, Engine(), again)["pids"] == 1
    assert again.identity(100) == "lx:100:7" and again.images[100] == "/usr/sbin/nginx" and again.seq == 41


def test_a_damaged_or_hostile_state_file_never_stops_the_agent(tmp_path):
    path = tmp_path / persist.FILE_NAME
    for content in ("", "{", "[" * 100_000, "null", '{"format": 99}', '{"format": 1, "engine": 5, "outbox": 5}',
                    json.dumps({"format": 1, "engine": {"version": 1, "tree": [{"g": 5}, "x", {"g": "ok", "p": -1}],
                                                        "reported": {"k": "not a date", "k2": 4}},
                                "outbox": [{"rule_id": "x"}, 7], "audit": {"seq": "x", "pids": [[1], "y", [-1, "g", ""]]}})):
        path.write_text(content)
        engine = Engine()
        assert persist.load(path, engine, AuditState()) == {"processes": 0, "reported": 0, "outbox": 0, "pids": 0}
        assert len(engine.tree) == 0 and outbox(engine) == []
    assert persist.load(tmp_path / "missing.json", Engine()) == {"processes": 0, "reported": 0, "outbox": 0, "pids": 0}


def test_run_loop_saves_before_moving_the_cursor_and_keeps_detections_when_the_server_is_down(tmp_path, monkeypatch):
    from sentinel_agent import cli

    order: list[str] = []

    class State:
        def commit(self):
            order.append("cursor")

    class Down:
        def send_detections(self, detections):
            raise ConnectionError("down")

    b = _before_restart()
    monkeypatch.setattr(cli, "_live_collector", lambda host, config, audit_state: (Once(b.events), State()))
    engine = Engine()
    memory = cli._TelemetryMemory(tmp_path / persist.FILE_NAME)
    real_save = memory.save
    monkeypatch.setattr(memory, "save", lambda *a, **k: (order.append("save"), real_save(*a, **k))[1])
    cli._telemetry_step(Down(), engine, None, None, None, memory)  # must not raise
    assert order == ["save", "cursor"] and len(outbox(engine)) >= 1
    resumed = Engine()
    assert persist.load(memory.path, resumed)["outbox"] == len(outbox(engine))
