"""Kernel self-protection settings, read from /proc/sys.

These are switches in the Linux kernel that make whole classes of attack harder. Mainstream distributions turn
them on; a value that is off was usually changed by a tuning guide or a container setup script, and the
finding says what the setting does so the reader can decide. Reading /proc/sys needs no special rights and
changes nothing.
"""

from __future__ import annotations

from sentinel_core.checks import Check, CheckContext
from sentinel_core.models import CheckOutput, Platform, Severity

from .._util import finding

# path under /proc/sys, values that are fine, severity, what it is, how to fix
SETTINGS: tuple[tuple[str, frozenset[str], Severity, str, str], ...] = (
    ("kernel/randomize_va_space", frozenset({"2"}), Severity.MEDIUM,
     "Address space layout randomisation is not fully on. It places a program's memory at unpredictable addresses, "
     "which makes many memory-corruption attacks unreliable.", "kernel.randomize_va_space = 2"),
    ("net/ipv4/tcp_syncookies", frozenset({"1", "2"}), Severity.LOW,
     "SYN cookies are off. They keep the system answering during a flood of half-open connections.",
     "net.ipv4.tcp_syncookies = 1"),
    ("fs/protected_symlinks", frozenset({"1"}), Severity.LOW,
     "Symlink protection is off. It stops a classic trick where a link planted in a shared folder such as /tmp "
     "redirects a privileged program to another file.", "fs.protected_symlinks = 1"),
    ("fs/protected_hardlinks", frozenset({"1"}), Severity.LOW,
     "Hard-link protection is off. It stops users from creating links to files they cannot read or write, which "
     "is used to trick privileged programs.", "fs.protected_hardlinks = 1"),
    ("net/ipv4/conf/all/accept_redirects", frozenset({"0"}), Severity.LOW,
     "The system accepts ICMP redirects. Another device on the network can use them to send this computer's "
     "traffic through itself.", "net.ipv4.conf.all.accept_redirects = 0"),
    ("net/ipv4/conf/all/accept_source_route", frozenset({"0"}), Severity.LOW,
     "The system accepts source-routed packets, which let the sender choose the path and get around filtering.",
     "net.ipv4.conf.all.accept_source_route = 0"),
    ("kernel/kptr_restrict", frozenset({"1", "2"}), Severity.LOW,
     "Kernel memory addresses are shown to ordinary users, which makes kernel exploits easier to write.",
     "kernel.kptr_restrict = 1"),
    ("kernel/dmesg_restrict", frozenset({"1"}), Severity.LOW,
     "Any user can read the kernel log, which can reveal memory addresses and hardware details useful to an attacker.",
     "kernel.dmesg_restrict = 1"),
)


class KernelHardening(Check):
    id = "linux.kernel_hardening"
    version = "1"
    title = "Kernel self-protection settings are on"
    category = "configuration"
    platforms = frozenset({Platform.LINUX})
    data_collected = "Eight kernel settings read from /proc/sys (for example kernel/randomize_va_space)"

    def run(self, ctx: CheckContext) -> CheckOutput:
        values: dict[str, str | None] = {}
        for path, *_ in SETTINGS:
            try:
                values[path] = ctx.read_text(f"/proc/sys/{path}", 64).strip() or None
            except Exception:  # absent on this kernel, hidden in a container, or not readable
                values[path] = None
        evidence = [ctx.evidence("file", "/proc/sys", {
            "values": values,
            "note": "A value shown as null could not be read on this system (older kernel or a container) and is "
                    "not reported as a problem.",
        })]
        findings = []
        for path, fine, severity, what, fix in SETTINGS:
            value = values[path]
            if value is None or value in fine:
                continue
            name = path.replace("/", ".")
            findings.append(finding(
                f"linux.kernel.{name}", f"sysctl:{name}",
                f"Kernel setting {name} is {value}",
                severity, what,
                f"Create /etc/sysctl.d/90-sentinel-hardening.conf containing the line '{fix}', then run "
                "'sudo sysctl --system'. Check first that nothing you run depends on the current value.",
                references=["https://www.kernel.org/doc/html/latest/admin-guide/sysctl/"],
            ))
        return CheckOutput(evidence=evidence, findings=findings)
