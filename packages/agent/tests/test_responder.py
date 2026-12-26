"""The responder may change a computer, so every property it promises is pinned here with a fake PowerShell."""

from __future__ import annotations

import json

import httpx
import pytest
from sentinel_agent import responder as r


class FakeWindows:
    """Stands in for PowerShell: remembers which adapters are on and every script it was given."""

    def __init__(self, adapters=("Wi-Fi", "Ethernet 2"), fail_disable=(), fail_enable=()):
        self.on = list(adapters)
        self.off: list[str] = []
        self.scripts: list[str] = []
        self.fail_disable, self.fail_enable = set(fail_disable), set(fail_enable)

    def __call__(self, script: str) -> tuple[int, str]:
        self.scripts.append(script)
        if script.startswith("Get-NetAdapter"):
            return 0, json.dumps(self.on[0] if len(self.on) == 1 else self.on) if self.on else ""
        verb, name = script.split(" -Name ")[0], script.split("'")[1]
        if verb == "Disable-NetAdapter":
            if name in self.fail_disable:
                return 1, "Access is denied"
            self.on.remove(name)
            self.off.append(name)
            return 0, ""
        if verb == "Enable-NetAdapter":
            if name in self.fail_enable:
                return 1, "device not ready"
            if name in self.off:   # switching on an adapter that is already on is harmless, as on Windows
                self.off.remove(name)
                self.on.append(name)
            return 0, ""
        raise AssertionError(f"the responder ran something it has no business running: {script}")


def make(tmp_path, **kw):
    win = FakeWindows(**kw)
    naps: list[float] = []
    return r.Responder(tmp_path, run=win, sleep=naps.append), win, naps


def test_isolate_writes_down_the_adapters_before_switching_any_off_and_release_restores_exactly_those(tmp_path):
    rsp, win, _ = make(tmp_path)
    seen_record_before_first_disable = []
    real = win.__call__

    def watch(script):
        if script.startswith("Disable-NetAdapter") and not seen_record_before_first_disable:
            seen_record_before_first_disable.append(rsp.record.exists())
        return real(script)

    rsp.run = watch
    ok, detail = rsp.isolate()
    assert ok and "2 network adapters" in detail and win.on == [] and rsp.isolated()
    assert seen_record_before_first_disable == [True]
    assert json.loads(rsp.record.read_text())["adapters"] == ["Wi-Fi", "Ethernet 2"]
    ok, detail = rsp.release()
    assert ok and sorted(win.on) == ["Ethernet 2", "Wi-Fi"] and not rsp.isolated()


def test_only_three_kinds_of_script_are_ever_run(tmp_path):
    rsp, win, _ = make(tmp_path)
    rsp.drill()
    allowed = ("Get-NetAdapter", "Disable-NetAdapter -Name '", "Enable-NetAdapter -Name '")
    assert all(s.startswith(allowed) for s in win.scripts)


@pytest.mark.parametrize("action", ["shutdown", "run", "delete", "isolate; rm -rf /", "", "ISOLATE"])
def test_anything_but_the_three_actions_is_refused_and_nothing_runs(tmp_path, action):
    rsp, win, _ = make(tmp_path)
    ok, detail = rsp.carry_out(action)
    assert not ok and "Refused" in detail and win.scripts == []


def test_adapter_names_that_could_break_out_of_the_command_are_never_used(tmp_path):
    rsp, win, _ = make(tmp_path, adapters=("Wi-Fi", "x'; Remove-Item C:\\ -Recurse; '", "a`b", "$(calc)"))
    ok, _ = rsp.isolate()
    assert ok and json.loads(rsp.record.read_text())["adapters"] == ["Wi-Fi"]
    assert not any("Remove-Item" in s or "calc" in s for s in win.scripts if not s.startswith("Get-NetAdapter"))


def test_a_drill_reconnects_even_when_the_wait_is_interrupted(tmp_path):
    win = FakeWindows()

    def interrupted(_seconds):
        raise KeyboardInterrupt

    rsp = r.Responder(tmp_path, run=win, sleep=interrupted)
    with pytest.raises(KeyboardInterrupt):
        rsp.drill()
    assert sorted(win.on) == ["Ethernet 2", "Wi-Fi"] and not rsp.isolated()


def test_a_drill_waits_sixty_seconds_and_reports_both_halves(tmp_path):
    rsp, win, naps = make(tmp_path)
    ok, detail = rsp.drill()
    assert ok and naps == [60] and "Drill passed" in detail and "back on" in detail and win.off == []


def test_partial_isolation_is_reported_as_a_failure_naming_what_is_still_on(tmp_path):
    rsp, win, _ = make(tmp_path, fail_disable=("Ethernet 2",))
    ok, detail = rsp.isolate()
    assert not ok and "STILL ON" in detail and "Ethernet 2" in detail
    assert rsp.isolated()          # the record stays, so what was switched off can be switched back on
    assert rsp.release()[0] and "Wi-Fi" in win.on


def test_a_failed_release_keeps_the_record_and_points_to_the_manual_script(tmp_path):
    rsp, _, _ = make(tmp_path, fail_enable=("Wi-Fi",))
    rsp.isolate()
    ok, detail = rsp.release()
    assert not ok and "release-isolation.ps1" in detail and rsp.isolated()


def test_isolating_twice_and_releasing_when_connected_are_harmless(tmp_path):
    rsp, win, _ = make(tmp_path)
    assert rsp.release() == (True, "Not isolated; nothing to switch back on.")
    rsp.isolate()
    count = len(win.scripts)
    assert rsp.isolate() == (True, "Already isolated.") and len(win.scripts) == count


def _server(orders, seen):
    def handle(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.path, request.headers.get("authorization"), json.loads(request.content)))
        if request.url.path.endswith("/poll"):
            return httpx.Response(200, json={"order": orders.pop(0) if orders else None})
        return httpx.Response(204)

    return httpx.Client(transport=httpx.MockTransport(handle))


def test_it_refuses_to_talk_to_anything_but_this_computer(tmp_path, capsys):
    rsp, _, _ = make(tmp_path)
    for url in ("http://192.168.1.7:8765", "https://example.org", "http://127.0.0.1.evil.test:80", "http://localhost:8765"):
        assert r.serve(url, rsp, once=True) == 2
    assert "this computer" in capsys.readouterr().err


def test_an_order_is_carried_out_and_reported_with_the_credential(tmp_path, monkeypatch):
    rsp, win, _ = make(tmp_path)
    (tmp_path / "token").write_text("s3cret\n")
    monkeypatch.setattr(rsp, "can_act", lambda: (True, ""))
    seen: list = []
    r.serve("http://127.0.0.1:8765", rsp, once=True, client=_server([{"id": 4, "action": "isolate"}], seen))
    assert win.on == [] and [p for p, _, _ in seen] == ["/api/protect/responder/poll", "/api/protect/responder/report"]
    assert all(auth == "Bearer s3cret" for _, auth, _ in seen)
    assert seen[1][2]["order_id"] == 4 and seen[1][2]["ok"] is True


def test_without_rights_or_a_credential_it_reports_why_and_acts_on_nothing(tmp_path, monkeypatch):
    rsp, win, _ = make(tmp_path)
    monkeypatch.setattr(rsp, "can_act", lambda: (True, ""))
    seen: list = []
    r.serve("http://127.0.0.1:8765", rsp, once=True, client=_server([{"id": 1, "action": "isolate"}], seen))
    assert win.scripts == [] and seen[0][2]["can_act"] is False and "credential" in seen[0][2]["problem"]


def test_the_read_only_agent_gained_no_command_that_changes_anything():
    """The responder is a separate program. Nothing it runs is in the agent's own command table."""
    from sentinel_agent.checks import ALL_CHECKS

    for check in ALL_CHECKS:
        for spec in check.commands:
            text = " ".join((spec.executable, *map(str, spec.args))).lower()
            assert "disable-netadapter" not in text and "enable-netadapter" not in text, check.id
