"""Checks added in December 2026: SMB 1, WDigest, AutoPlay, Remote Assistance, Linux kernel settings."""

from __future__ import annotations

from sentinel_agent.checks.linux.kernel import SETTINGS, KernelHardening
from sentinel_agent.checks.windows import legacy
from sentinel_agent.context import registry_key
from sentinel_agent.testing import FixtureContext, linux_host, windows_host


def _win(values: dict[tuple[str, str, str], object]) -> FixtureContext:
    registry = {registry_key(hive, path, name, None if hive == "HKCU" else "64"): v
                for (hive, path, name), v in values.items()}
    return FixtureContext(windows_host(), {"registry": registry})


def _rules(out) -> dict[str, str]:
    return {f.rule_id: f.severity.value for f in out.findings}


def test_a_default_windows_install_raises_only_the_autoplay_note():
    ctx = _win({})  # nothing set: every value is absent, as on a clean Windows 11
    assert legacy.SmbVersion1().run(ctx).findings == []
    assert legacy.WDigestCredentials().run(ctx).findings == []
    assert legacy.RemoteAssistance().run(ctx).findings == []
    assert _rules(legacy.AutoPlay().run(ctx)) == {"win.autoplay.enabled": "low"}  # on by default, and it says so
    assert "Windows default" in legacy.AutoPlay().run(ctx).findings[0].impact


def test_smb1_server_and_client_are_reported_separately():
    on = _win({("HKLM", legacy.SMB_SERVER_KEY, "SMB1"): 1, ("HKLM", legacy.SMB1_CLIENT_KEY, "Start"): 2})
    assert _rules(legacy.SmbVersion1().run(on)) == {"win.smb1.server_enabled": "high", "win.smb1.client_installed": "low"}
    off = _win({("HKLM", legacy.SMB_SERVER_KEY, "SMB1"): 0, ("HKLM", legacy.SMB1_CLIENT_KEY, "Start"): 4})
    out = legacy.SmbVersion1().run(off)
    assert out.findings == [] and out.evidence[0].content["server_SMB1"] == 0  # the evidence is kept either way


def test_wdigest_cleartext_is_high_and_says_it_may_mean_compromise():
    out = legacy.WDigestCredentials().run(_win({("HKLM", legacy.WDIGEST_KEY, "UseLogonCredential"): 1}))
    (f,) = out.findings
    assert f.severity.value == "high" and "sign of compromise" in f.impact and "change your passwords" in f.remediation
    assert legacy.WDigestCredentials().run(_win({("HKLM", legacy.WDIGEST_KEY, "UseLogonCredential"): 0})).findings == []
    assert legacy.WDigestCredentials().run(_win({("HKLM", legacy.WDIGEST_KEY, "UseLogonCredential"): "junk"})).findings == []


def test_autoplay_is_quiet_when_the_user_or_a_policy_turned_it_off():
    assert legacy.AutoPlay().run(_win({("HKCU", legacy.AUTOPLAY_USER_KEY, "DisableAutoplay"): 1})).findings == []
    assert legacy.AutoPlay().run(_win({("HKLM", legacy.AUTORUN_POLICY_KEY, "NoDriveTypeAutoRun"): 255})).findings == []
    assert legacy.AutoPlay().run(_win({("HKLM", legacy.AUTORUN_POLICY_KEY, "NoDriveTypeAutoRun"): 145})).findings  # partial


def test_remote_assistance_names_full_control_when_it_is_allowed():
    view = legacy.RemoteAssistance().run(_win({("HKLM", legacy.REMOTE_ASSISTANCE_KEY, "fAllowToGetHelp"): 1}))
    assert view.findings[0].title == "Remote Assistance invitations are allowed"
    full = legacy.RemoteAssistance().run(_win({("HKLM", legacy.REMOTE_ASSISTANCE_KEY, "fAllowToGetHelp"): 1,
                                               ("HKLM", legacy.REMOTE_ASSISTANCE_KEY, "fAllowFullControl"): 1}))
    assert full.findings[0].title.endswith("with full control") and "fake 'technical support'" in full.findings[0].impact
    assert legacy.RemoteAssistance().run(_win({("HKLM", legacy.REMOTE_ASSISTANCE_KEY, "fAllowToGetHelp"): 0})).findings == []


def _linux(values: dict[str, str]) -> FixtureContext:
    return FixtureContext(linux_host(), {"files": {f"/proc/sys/{k}": v + "\n" for k, v in values.items()}})


GOOD = {"kernel/randomize_va_space": "2", "net/ipv4/tcp_syncookies": "1", "fs/protected_symlinks": "1",
        "fs/protected_hardlinks": "1", "net/ipv4/conf/all/accept_redirects": "0",
        "net/ipv4/conf/all/accept_source_route": "0", "kernel/kptr_restrict": "1", "kernel/dmesg_restrict": "1"}


def test_kernel_settings_good_bad_and_unreadable():
    assert set(GOOD) == {s[0] for s in SETTINGS}
    assert KernelHardening().run(_linux(GOOD)).findings == []
    bad = KernelHardening().run(_linux({**GOOD, "kernel/randomize_va_space": "0",
                                        "net/ipv4/conf/all/accept_redirects": "1"}))
    assert _rules(bad) == {"linux.kernel.kernel.randomize_va_space": "medium",
                           "linux.kernel.net.ipv4.conf.all.accept_redirects": "low"}
    assert "kernel.randomize_va_space = 2" in bad.findings[0].remediation
    # a container or old kernel that hides a value: recorded as unreadable, never reported as a problem
    partial = KernelHardening().run(_linux({"kernel/randomize_va_space": "2"}))
    assert partial.findings == [] and partial.evidence[0].content["values"]["kernel/dmesg_restrict"] is None


def test_every_command_a_check_module_defines_is_on_that_modules_allowlist():
    """A check that runs a command it never declared is refused by the agent at run time. Fixture-driven tests
    do not go through the allowlist, so `net.neighbors` shipped that way and failed on every real computer."""
    import sys

    from sentinel_agent import checks as registry
    from sentinel_core.commands import CommandSpec

    classes = list(registry.ALL_CHECKS)
    assert len(classes) > 30
    missing = []
    for module_name in sorted({c.__module__ for c in classes}):
        module = sys.modules[module_name]
        declared = [spec for c in classes if c.__module__ == module_name for spec in c.commands]
        for name, value in vars(module).items():
            if isinstance(value, CommandSpec) and value not in declared:
                missing.append(f"{module_name}.{name}")
    assert missing == []


def test_every_program_a_check_runs_is_one_the_agent_can_locate():
    """Declaring a command is one gate; the agent also only starts programs from a fixed list of names and
    places. `net.neighbors` declared `arp` and `route` while neither was on the Windows list, so the check was
    skipped as "arp.exe did not run" on every Windows computer."""
    from sentinel_agent import checks as registry
    from sentinel_agent.executables import LINUX_TOOLS, WINDOWS_TOOLS
    from sentinel_core.models import Platform

    # Programs that exist on only one system, named by a check that covers both.
    only_on = {"arp": Platform.WINDOWS, "route": Platform.WINDOWS, "powershell": Platform.WINDOWS,
               "ip": Platform.LINUX, "resolvectl": Platform.LINUX}
    allowed = {Platform.WINDOWS: WINDOWS_TOOLS, Platform.LINUX: LINUX_TOOLS}
    missing = []
    for check in registry.ALL_CHECKS:
        for spec in check.commands:
            for platform in check.platforms:
                if only_on.get(spec.executable, platform) is not platform:
                    continue
                if spec.executable not in allowed[platform]:
                    missing.append(f"{check.id}: {spec.executable} on {platform.value}")
    assert missing == []
