"""Old or convenience features that attackers rely on: SMB version 1, WDigest, AutoPlay, Remote Assistance.

Each check reads one or two registry values and nothing else. All four are settings that are safe by default
on a current Windows installation, so a finding here means something (an old upgrade path, a "fix" copied
from the internet, or an intruder) changed it. The finding text says which is likely and how to undo it.
"""

from __future__ import annotations

from sentinel_core.checks import Check, CheckContext
from sentinel_core.models import CheckOutput, Confidence, Platform, Severity

from .._util import as_int, finding

WINDOWS = frozenset({Platform.WINDOWS})

SMB_SERVER_KEY = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
SMB1_CLIENT_KEY = r"SYSTEM\CurrentControlSet\Services\mrxsmb10"
WDIGEST_KEY = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
AUTOPLAY_USER_KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers"
AUTORUN_POLICY_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
REMOTE_ASSISTANCE_KEY = r"SYSTEM\CurrentControlSet\Control\Remote Assistance"


class SmbVersion1(Check):
    id = "win.smb1"
    version = "1"
    title = "The outdated SMB version 1 file-sharing protocol is off"
    category = "configuration"
    platforms = WINDOWS
    data_collected = "The SMB1 value of the file-sharing service and the start type of the SMB 1 client driver"

    def run(self, ctx: CheckContext) -> CheckOutput:
        server = ctx.read_registry("HKLM", SMB_SERVER_KEY, "SMB1", view="64")
        client_start = ctx.read_registry("HKLM", SMB1_CLIENT_KEY, "Start", view="64")
        evidence = [ctx.evidence("registry_value", f"HKLM\\{SMB_SERVER_KEY}; HKLM\\{SMB1_CLIENT_KEY}", {
            "server_SMB1": server, "client_driver_Start": client_start,
            "meaning": "Server: SMB1 = 1 means this computer accepts SMB 1 connections; 0 means it does not; absent "
                       "means the Windows default, which is off on Windows 10 version 1709 and later. Client driver: "
                       "Start 2 or 3 means the SMB 1 client is installed and can load; 4 or absent means it cannot.",
        })]
        findings = []
        if as_int(server) == 1:
            findings.append(finding(
                "win.smb1.server_enabled", "smb1:server",
                "This computer accepts connections over the outdated SMB version 1 protocol",
                Severity.HIGH,
                "SMB version 1 is the 1980s file-sharing protocol that the WannaCry and NotPetya outbreaks spread "
                "through. It has no protection against tampering, and Microsoft has removed it from current Windows. "
                "With it switched on, another infected device on the same network can attack this one directly.",
                "Open an administrator PowerShell window and run: "
                "Set-SmbServerConfiguration -EnableSMB1Protocol $false. Then restart. Only very old devices (some "
                "printers and network drives from before 2010) need SMB 1; replace or update those instead.",
                references=["https://learn.microsoft.com/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3"],
            ))
        if as_int(client_start) in (0, 1, 2, 3):
            findings.append(finding(
                "win.smb1.client_installed", "smb1:client",
                "The outdated SMB version 1 client is installed",
                Severity.LOW,
                "This computer can still connect to file shares using SMB version 1. If it is tricked into "
                "connecting to a hostile share, the old protocol's weaknesses can be used against it.",
                "In Windows Features (search for 'Turn Windows features on or off'), clear 'SMB 1.0/CIFS File Sharing "
                "Support' and restart. Leave it only if you depend on a very old network drive or printer.",
                references=["https://learn.microsoft.com/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3"],
            ))
        return CheckOutput(evidence=evidence, findings=findings)


class WDigestCredentials(Check):
    id = "win.wdigest"
    version = "1"
    title = "Windows does not keep sign-in passwords in memory as plain text"
    category = "configuration"
    platforms = WINDOWS
    data_collected = "The UseLogonCredential value of the WDigest registry key"

    def run(self, ctx: CheckContext) -> CheckOutput:
        value = ctx.read_registry("HKLM", WDIGEST_KEY, "UseLogonCredential", view="64")
        evidence = [ctx.evidence("registry_value", f"HKLM\\{WDIGEST_KEY}", {
            "UseLogonCredential": value,
            "meaning": "1 = Windows keeps a readable copy of each signed-in user's password in memory. 0 or absent = "
                       "it does not (the default since Windows 8.1).",
        })]
        findings = []
        if as_int(value) == 1:
            findings.append(finding(
                "win.wdigest.cleartext", "wdigest:UseLogonCredential",
                "Windows is set to keep sign-in passwords in memory as plain text",
                Severity.HIGH,
                "With this setting, the actual password of everyone who signs in is held in memory where any "
                "program with administrator rights can read it. Windows has had this off by default for over ten "
                "years. Almost nothing legitimate turns it on; intruders do, so that they can collect passwords "
                "the next time someone signs in. Treat it as a possible sign of compromise.",
                "In an administrator PowerShell window run: Set-ItemProperty -Path "
                r"'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name UseLogonCredential -Value 0 "
                "and sign out. If you did not set this yourself, also change your passwords from another device and "
                "run a full antivirus scan.",
                confidence=Confidence.HIGH,
                references=["https://learn.microsoft.com/troubleshoot/windows-server/windows-security/kb2871997-credential-protection"],
            ))
        return CheckOutput(evidence=evidence, findings=findings)


class AutoPlay(Check):
    id = "win.autoplay"
    version = "1"
    title = "Programs on USB drives do not start by themselves"
    category = "configuration"
    platforms = WINDOWS
    data_collected = "The AutoPlay setting of the signed-in user and the machine-wide AutoRun policy value"

    def run(self, ctx: CheckContext) -> CheckOutput:
        disabled = ctx.read_registry("HKCU", AUTOPLAY_USER_KEY, "DisableAutoplay")
        policy = ctx.read_registry("HKLM", AUTORUN_POLICY_KEY, "NoDriveTypeAutoRun", view="64")
        policy_n = as_int(policy)
        all_drives_blocked = policy_n is not None and (policy_n & 0xFF) == 0xFF
        evidence = [ctx.evidence("registry_value", f"HKCU\\{AUTOPLAY_USER_KEY}; HKLM\\{AUTORUN_POLICY_KEY}", {
            "DisableAutoplay": disabled, "NoDriveTypeAutoRun_policy": policy,
            "meaning": "DisableAutoplay 1 = the user turned AutoPlay off; 0 or absent = AutoPlay is on (the Windows "
                       "default). NoDriveTypeAutoRun 255 = a policy blocks automatic actions for every drive type.",
        })]
        findings = []
        if as_int(disabled) != 1 and not all_drives_blocked:
            findings.append(finding(
                "win.autoplay.enabled", "autoplay:user",
                "AutoPlay is on for USB drives and other removable media",
                Severity.LOW,
                "When a USB drive or memory card is plugged in, Windows offers to open or run what is on it, and "
                "can be set to do so without asking. Infected USB drives are still a common way for malware to "
                "move between computers. This is the Windows default, so it does not mean anything is wrong.",
                "Open Settings > Bluetooth & devices > AutoPlay and switch 'Use AutoPlay for all media and devices' "
                "off. You can still open a drive yourself from File Explorer.",
                references=["https://support.microsoft.com/windows/autoplay-settings-in-windows"],
            ))
        return CheckOutput(evidence=evidence, findings=findings)


class RemoteAssistance(Check):
    id = "win.remote_assistance"
    version = "1"
    title = "Remote Assistance invitations are off unless you need them"
    category = "configuration"
    platforms = WINDOWS
    data_collected = "The fAllowToGetHelp and fAllowFullControl values of the Remote Assistance registry key"

    def run(self, ctx: CheckContext) -> CheckOutput:
        allow = ctx.read_registry("HKLM", REMOTE_ASSISTANCE_KEY, "fAllowToGetHelp", view="64")
        full = ctx.read_registry("HKLM", REMOTE_ASSISTANCE_KEY, "fAllowFullControl", view="64")
        evidence = [ctx.evidence("registry_value", f"HKLM\\{REMOTE_ASSISTANCE_KEY}", {
            "fAllowToGetHelp": allow, "fAllowFullControl": full,
            "meaning": "fAllowToGetHelp 1 = someone you invite can view this screen. fAllowFullControl 1 = they can "
                       "also control the mouse and keyboard. Nobody can connect without an invitation you send.",
        })]
        findings = []
        if as_int(allow) == 1:
            control = as_int(full) == 1
            findings.append(finding(
                "win.remote_assistance.enabled", "remote_assistance:invitations",
                "Remote Assistance invitations are allowed" + (" with full control" if control else ""),
                Severity.LOW,
                "This computer can send an invitation that lets another person see the screen"
                + (" and control it" if control else "") + ". It cannot be used without an invitation, so this is "
                "not an open door, but it is the feature that fake 'technical support' callers talk people into "
                "using. If you never ask for help this way, switching it off removes the option.",
                "Search for 'Allow Remote Assistance invitations to be sent from this computer', open it, and clear "
                "'Allow Remote Assistance connections to this computer'.",
                references=["https://support.microsoft.com/windows/solve-pc-problems-over-a-remote-connection"],
            ))
        return CheckOutput(evidence=evidence, findings=findings)
