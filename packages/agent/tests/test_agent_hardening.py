"""Regression tests for the agent-boundary findings of the December 2026 audit (docs/audit/SECURITY_AUDIT.md)."""

from __future__ import annotations

import http.server
import os
import sys
import threading
import time

import pytest
from pydantic import ValidationError
from sentinel_agent import cli, safe_commands
from sentinel_agent.checks.network.headers import HeaderParams
from sentinel_agent.checks.network.nmap import NmapParams
from sentinel_agent.config import AgentConfig
from sentinel_agent.registry import default_registry
from sentinel_agent.safe_commands import CommandFailed, CommandTimedOut, SafeCommandRunner
from sentinel_agent.testing import windows_host
from sentinel_agent.transport import ServerClient
from sentinel_core.commands import CommandParamError, CommandSpec, ParamKind, validate_param, validate_target

# --------------------------------------------------------------------------- targets (AG-03, AG-04, AG-17)

NMAP_RANGES = ["0-255.0-255.0-255.0-255", "10.0-255.0-255.1-254", "169.254.169.254-254", "169.254.169-169.254",
               "192.168.1.1-254", "2130706433", "0177.0.0.1", "1.2.3.4.5", "fe80::1%eth0"]


@pytest.mark.parametrize("target", NMAP_RANGES)
def test_nmap_range_syntax_is_not_a_hostname(target):
    with pytest.raises(CommandParamError):
        validate_target(target)
    with pytest.raises(ValidationError):
        NmapParams(targets=[target])


@pytest.mark.parametrize(("target", "canonical"), [
    ("nas", "nas"), ("Router.Local.", "router.local"), ("printer-2.lan", "printer-2.lan"),
    ("192.168.1.0/24", "192.168.1.0/24"), ("10.0.0.5", "10.0.0.5"), ("xn--bcher-kva.example", "xn--bcher-kva.example"),
])
def test_ordinary_targets_still_validate(target, canonical):
    assert validate_target(target) == canonical


def test_validators_do_not_accept_a_trailing_newline():
    with pytest.raises(CommandParamError):
        validate_param(ParamKind.PORT_LIST, "22,80\n")
    with pytest.raises(CommandParamError):
        validate_param(ParamKind.JOURNAL_CURSOR, "s=abc;i=1\n")


@pytest.mark.parametrize("url", [
    "http://169\u3002254\u3002169\u3002254/",  # ideographic full stops: IDNA maps them to dots
    "http://0\u30020\u30020\u30020:8080/",
    "http://169.254.169.254/latest/meta-data/",
    "http://0-255.0-255.0-255.0-255/",
])
def test_header_check_refuses_hosts_that_resolve_to_blocked_addresses(url):
    with pytest.raises(ValidationError):
        HeaderParams(urls=[url])


def test_header_check_still_accepts_normal_urls():
    assert HeaderParams(urls=["https://example.com/", "http://192.168.1.10:8080/x"]).urls


# --------------------------------------------------------------------------- output cap (AG-05)


@pytest.fixture
def fake_resolve(monkeypatch):
    monkeypatch.setattr(safe_commands, "resolve", lambda name: {"python": sys.executable}[name])


FLOOD = CommandSpec("t.flood", "python", ("-c", "import sys\nwhile True: sys.stdout.write('x' * 65536)"),
                    timeout=30, max_output_bytes=1_000_000)
STDERR_FLOOD = CommandSpec("t.errflood", "python",
                           ("-c", "import sys\nfor _ in range(400): sys.stderr.write('e' * 65536)\nprint('done')"),
                           timeout=30)
QUIET_FOREVER = CommandSpec("t.quiet", "python", ("-c", "import time; time.sleep(60)"), timeout=0.5)


def test_output_cap_stops_the_program_while_it_is_still_writing(fake_resolve):
    if os.name == "posix":
        import resource

        before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    start = time.monotonic()
    with pytest.raises(CommandFailed, match="more than 1000000 bytes"):
        SafeCommandRunner([FLOOD]).run(FLOOD)
    assert time.monotonic() - start < 10  # killed at the cap, long before the 30 s timeout
    if os.name == "posix":
        grown_mb = (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before) / 1024
        assert grown_mb < 100  # it used to buffer gigabytes before looking at the cap


def test_large_stderr_is_drained_and_truncated_not_buffered(fake_resolve):
    result = SafeCommandRunner([STDERR_FLOOD]).run(STDERR_FLOOD)  # 26 MB of stderr must not block or bloat
    assert result.stdout.strip() == "done" and len(result.stderr) <= 4000


def test_timeout_still_applies_to_a_silent_program(fake_resolve):
    start = time.monotonic()
    with pytest.raises(CommandTimedOut):
        SafeCommandRunner([QUIET_FOREVER]).run(QUIET_FOREVER)
    assert time.monotonic() - start < 5


# --------------------------------------------------------------------------- proxy (AG-02)


def test_loopback_traffic_never_goes_through_a_proxy_from_the_environment(monkeypatch):
    seen: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    proxy = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    try:
        for var in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
            monkeypatch.setenv(var, f"http://127.0.0.1:{proxy.server_address[1]}")
        monkeypatch.delenv("NO_PROXY", raising=False)
        monkeypatch.delenv("no_proxy", raising=False)
        client = ServerClient("http://127.0.0.1:9", "device-token", timeout=1)  # port 9: nothing listens
        with pytest.raises(Exception):  # noqa: B017 - a connection error, never a proxied request
            client._request("GET", "/api/agent/jobs/next", retries=1)
    finally:
        proxy.shutdown()
    assert seen == []  # the proxy never saw the request (or the bearer token in it)


# --------------------------------------------------------------------------- elevated run limits (AG-06, AG-15)


def test_elevated_run_ignores_user_folder_lists_and_drops_target_taking_checks():
    config = AgentConfig(server_url="http://127.0.0.1:8765", malware_scan_paths=["C:\\Users\\x"],
                         project_paths=["C:\\dev\\p"], sigma_rule_paths=["C:\\rules"], telemetry_enabled=True)
    full = default_registry()
    limited_config, limited = cli.elevated_limits(config, full)
    assert limited_config.malware_scan_paths == [] and limited_config.project_paths == []
    assert limited_config.sigma_rule_paths == [] and limited_config.telemetry_enabled is False
    assert config.project_paths == ["C:\\dev\\p"]  # the caller's settings object is untouched
    dropped = {type(c).id for c in full} - {type(c).id for c in limited}
    assert dropped and all(type(full.get(i)).profiles & {"network", "malware"} for i in dropped)
    assert all(not (type(c).profiles & {"network", "malware"}) for c in limited)
    assert any(type(c).requires_elevation for c in limited)  # the admin-only checks are still there


def test_run_refuses_a_settings_file_pointing_plain_http_at_another_host(monkeypatch, capsys):
    AgentConfig(server_url="http://collector.example.com:80", device_id=1).save()
    monkeypatch.setattr(cli, "load_token", lambda url: "token")
    monkeypatch.setattr(cli, "current_host", lambda: windows_host())
    assert cli.main(["run", "--once"]) == 2
    assert "not usable" in capsys.readouterr().err


# --------------------------------------------------------------------------- file reads (audit AG-16), startup (AG-18)


def _live(config):
    from sentinel_agent.config import MemoryState
    from sentinel_agent.context import LiveContext
    from sentinel_agent.safe_commands import SafeCommandRunner
    from sentinel_agent.testing import linux_host

    return LiveContext(linux_host(), SafeCommandRunner([]), MemoryState(), config, lambda: False)


def test_private_key_files_are_never_opened_whatever_they_are_called(tmp_path):
    import pytest
    from sentinel_agent.context import PathNotAllowed, is_key_material_name

    project = tmp_path / "proj"
    project.mkdir()
    ctx = _live({"project_paths": [str(project)]})
    for name in ("id_rsa", "id_ed25519", "key.pem.bak", "server.key.old", "client.pfx", "deploy_key"):
        (project / name).write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n")
        assert is_key_material_name(name)
        with pytest.raises(PathNotAllowed):
            ctx.read_text(str(project / name))
    (project / "settings.py").write_bytes(b"DEBUG = True\n")
    assert ctx.read_text(str(project / "settings.py")) == "DEBUG = True\n"
    assert not is_key_material_name("id_rsa.pub") and not is_key_material_name("keyboard.py")


def test_a_single_file_read_root_does_not_admit_its_neighbours():
    import sys

    import pytest
    from sentinel_agent.context import PathNotAllowed

    if sys.platform == "win32":
        pytest.skip("POSIX read roots")
    with pytest.raises(PathNotAllowed):
        _live({})._allowed("/usr/lib/os-release-evil")


def test_agent_waits_for_a_server_that_is_still_starting():
    import httpx
    import pytest
    from sentinel_agent.cli import _hello_when_ready

    class Starting:
        def __init__(self, failures):
            self.failures, self.calls = failures, 0

        def hello(self, host, catalog):
            self.calls += 1
            if self.calls <= self.failures:
                raise httpx.ConnectError("refused")

    waits: list[float] = []
    client = Starting(failures=3)
    _hello_when_ready(client, None, [], wait=60, sleep=waits.append)
    assert client.calls == 4 and waits == [2.0, 4.0, 8.0]
    with pytest.raises(httpx.ConnectError):  # gives up cleanly; cmd_run turns this into a one-line message
        _hello_when_ready(Starting(failures=99), None, [], wait=0, sleep=waits.append)


def test_a_server_that_answers_with_an_error_is_not_reported_as_not_answering():
    import httpx
    from sentinel_agent.cli import _refusal_message

    url = "http://127.0.0.1:8765"
    busy = _refusal_message(url, httpx.Response(503, json={"detail": "Sentinel is busy saving other data."}))
    assert "HTTP 503" in busy and "busy saving other data" in busy and "did not answer" not in busy
    mismatch = _refusal_message(url, httpx.Response(422, json={"detail": [{"msg": "field required"}]}))
    assert "HTTP 422" in mismatch and "different versions" in mismatch
    plain = _refusal_message(url, httpx.Response(403, text="nope"))
    assert "HTTP 403" in plain and "It said" not in plain
