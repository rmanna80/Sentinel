"""The run-loop telemetry step: collect -> correlate (persistent engine) -> ship."""

from __future__ import annotations

from datetime import UTC, datetime

from sentinel_agent.telemetry.pump import run_cycle
from sentinel_detect import Engine, StreamBuilder

EXPLORER = r"C:\Windows\explorer.exe"
PWSH = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
WINWORD = r"C:\Program Files\Microsoft Office\root\Office16\winword.exe"
RUN_KEY = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"


class StubCollector:
    def __init__(self, events):
        self._events = events

    def collect(self):
        return self._events


class StubClient:
    def __init__(self):
        self.shipped = []

    def send_detections(self, detections):
        self.shipped.extend(detections)


def test_run_cycle_ships_detections():
    b = StreamBuilder()
    b.process_create("W", WINWORD, parent_guid="E", parent_image=EXPLORER)
    b.process_create("P", PWSH, parent_guid="W", parent_image=WINWORD, command_line="powershell -enc AAA")
    b.network_connect("P", "8.8.8.8", 443, image=PWSH)
    b.registry_set("P", RUN_KEY, "Updater", value="x", image=PWSH)
    client = StubClient()
    dets = run_cycle(StubCollector(b.events), Engine(), client)
    assert any(d.rule_id == "intrusion.suspicious_exec_chain" for d in dets)
    assert client.shipped == dets


def test_run_cycle_is_silent_on_benign():
    b = StreamBuilder()
    b.process_create("E", EXPLORER)
    b.process_create("P", PWSH, parent_guid="E", parent_image=EXPLORER, command_line="Get-Process")
    client = StubClient()
    assert run_cycle(StubCollector(b.events), Engine(), client) == []
    assert client.shipped == []


def test_engine_state_persists_across_cycles():
    # The chain spans two collect() calls; only a long-lived engine can correlate across them.
    engine, client = Engine(), StubClient()

    c1 = StreamBuilder(start=datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC))
    c1.process_create("W", WINWORD, parent_guid="E", parent_image=EXPLORER)
    c1.process_create("P", PWSH, parent_guid="W", parent_image=WINWORD)
    c1.network_connect("P", "8.8.8.8", 443, image=PWSH)
    assert not any(d.rule_id == "intrusion.suspicious_exec_chain"
                   for d in run_cycle(StubCollector(c1.events), engine, client))  # no tamper yet

    c2 = StreamBuilder(start=datetime(2026, 1, 1, 12, 0, 30, tzinfo=UTC))  # within the window
    c2.registry_set("P", RUN_KEY, "Updater", value="x", image=PWSH)
    run_cycle(StubCollector(c2.events), engine, client)
    assert any(d.rule_id == "intrusion.suspicious_exec_chain" for d in client.shipped)


# --------------------------------------------------------------------------- delivery (audit D-02, AG-09)


class FlakyClient(StubClient):
    """Fails the first ``failures`` sends, the way a restarting server does."""

    def __init__(self, failures: int):
        super().__init__()
        self.failures = failures

    def send_detections(self, detections):
        if self.failures > 0:
            self.failures -= 1
            raise ConnectionError("server unreachable")
        super().send_detections(detections)


def _chain_events():
    b = StreamBuilder()
    b.process_create("W", WINWORD, parent_guid="E", parent_image=EXPLORER)
    b.process_create("P", PWSH, parent_guid="W", parent_image=WINWORD, command_line="powershell -enc AAA")
    b.network_connect("P", "8.8.8.8", 443, image=PWSH)
    b.registry_set("P", RUN_KEY, "Updater", value="x", image=PWSH)
    return b.events


def test_detections_survive_a_failed_send_and_are_delivered_on_the_next_cycle():
    import pytest
    from sentinel_agent.telemetry.pump import outbox

    engine, client = Engine(), FlakyClient(failures=1)
    events = _chain_events()
    with pytest.raises(ConnectionError):
        run_cycle(StubCollector(events), engine, client)  # the cursor is not advanced, so ...
    assert client.shipped == [] and len(outbox(engine)) == 3
    shipped = run_cycle(StubCollector(events), engine, client)  # ... the same events are read again
    # The engine has already reported these and stays quiet the second time. Without the outbox nothing
    # would ever be sent: this is the case that used to lose a CRITICAL detection for good.
    assert {d.rule_id for d in shipped} >= {"intrusion.suspicious_exec_chain", "exec.office_spawns_interpreter"}
    assert client.shipped == shipped and outbox(engine) == []


def test_outbox_is_bounded_while_the_server_is_down(monkeypatch):
    from sentinel_agent.telemetry import pump

    monkeypatch.setattr(pump, "MAX_OUTBOX", 2)
    engine, client = Engine(), FlakyClient(failures=10)
    try:
        run_cycle(StubCollector(_chain_events()), engine, client)
    except ConnectionError:
        pass
    assert len(pump.outbox(engine)) == 2


def test_secrets_in_command_lines_are_redacted_before_a_detection_is_sent():
    b = StreamBuilder()
    b.process_create("W", WINWORD, parent_guid="E", parent_image=EXPLORER)
    b.process_create("P", PWSH, parent_guid="W", parent_image=WINWORD,
                     command_line="powershell -c curl -H 'Authorization: Bearer abcdefgh12345678' --password Hunter2xyz")
    client = StubClient()
    run_cycle(StubCollector(b.events), Engine(), client)
    sent = "".join(d.model_dump_json() for d in client.shipped)
    assert client.shipped and "Hunter2xyz" not in sent and "abcdefgh12345678" not in sent
    assert "REDACTED" in sent
