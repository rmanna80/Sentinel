"""How this computer's scan results line up with a published security baseline.

The baseline is CISA's Cross-Sector Cybersecurity Performance Goals (version 1.0.1, March 2023): a short
list of practices the U.S. Cybersecurity and Infrastructure Security Agency recommends to organisations of
any size, written to be achievable without a security team. It is a United States Government work. Goal
identifiers and names below are CISA's; every other sentence is Sentinel's own wording.

What this is NOT: a compliance assessment, an audit or a certification. Most goals are about an
organisation (who is in charge, whether staff are trained, whether backups are tested), and software on one
computer cannot see those. For the goals that do touch a computer's settings, Sentinel checks PART of the
goal on the computers it scans. Every row therefore says which part, and uses one of six honest states:

  gap          a check tied to this goal found a problem that is still open
  accepted     the only problems found are ones the owner chose to accept
  no_gap       EVERY tied check that applies completed and found nothing (in the part Sentinel checks)
  not_checked  one or more tied checks have not run, were skipped, or need an elevated scan
  not_covered  a computer-level goal Sentinel has no check for yet
  person       outside what software on a computer can see: a person has to answer

"no_gap" is deliberately not called "met".
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel
from sentinel_core.models import CheckStatus
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import CheckRun, Device, FindingRecord, Scan
from .findings import OPEN
from .scoring import POSTURE_SCAN_TYPES

SOURCE_NAME = "CISA Cross-Sector Cybersecurity Performance Goals"
SOURCE_VERSION = "1.0.1 (March 2023)"
SOURCE_URL = "https://www.cisa.gov/cybersecurity-performance-goals-cpgs"

State = Literal["gap", "accepted", "no_gap", "not_checked", "not_covered", "person"]


class _Goal(BaseModel):
    id: str
    name: str                       # CISA's name for the goal
    plain: str                      # what it asks for, in Sentinel's words
    checks: tuple[str, ...] = ()    # check ids whose findings bear on it
    # For a check listed here, ONLY these findings bear on the goal, and they count even at "info" severity
    # because for this goal they are the very thing it asks about (an everyday account that is also an
    # administrator). Checks not listed contribute every finding that is more than informational.
    only: dict[str, tuple[str, ...]] = {}
    covers: str = ""                # which part of the goal those checks look at
    ask: str = ""                   # for "person" goals: the question to answer
    ot_only: bool = False           # applies only to industrial control equipment
    planned: bool = False           # computer-level, no check yet


GOALS: tuple[_Goal, ...] = (
    _Goal(id="1.A", name="Asset Inventory",
          plain="Know every computer, device and program you have.",
          checks=("win.software.inventory", "win.os.inventory", "linux.packages", "net.neighbors"),
          covers="Lists the programs on each scanned computer and the devices it has seen on its own network. "
                 "It cannot list equipment it has never exchanged traffic with."),
    _Goal(id="1.B", name="Organizational Cybersecurity Leadership",
          plain="One named person is responsible for security.",
          ask="Who is the one person responsible for cybersecurity here? Is that written down?"),
    _Goal(id="1.C", name="OT Cybersecurity Leadership", plain="One named person is responsible for the security "
          "of industrial control equipment.", ot_only=True),
    _Goal(id="1.D", name="Improving IT and OT Cybersecurity Relationships",
          plain="The people who run office IT and industrial equipment work together.", ot_only=True),
    _Goal(id="1.E", name="Mitigating Known Vulnerabilities",
          plain="Fix weaknesses that attackers are already using.",
          checks=("vuln.matcher",),
          covers="Compares installed programs with CISA's list of weaknesses known to be used in attacks. It "
                 "covers only programs Sentinel can identify exactly, and does not know which computers are "
                 "reachable from the internet."),
    _Goal(id="1.F", name="Third-Party Validation of Cybersecurity Control Effectiveness",
          plain="Someone outside the organisation tests the defences.",
          ask="When did an outside party last test your defences, and what did they find?"),
    _Goal(id="1.G", name="Supply Chain Incident Reporting",
          plain="Suppliers must tell you promptly when they have a security incident.",
          ask="Do your contracts require suppliers to report security incidents to you?"),
    _Goal(id="1.H", name="Supply Chain Vulnerability Disclosure",
          plain="Suppliers must tell you promptly about weaknesses in what they sold you.",
          ask="Do your contracts require suppliers to report vulnerabilities in their products?"),
    _Goal(id="1.I", name="Vendor/Supplier Cybersecurity Requirements",
          plain="Security is weighed when choosing what to buy and from whom.",
          ask="Is security part of how you choose products and suppliers?"),
    _Goal(id="2.A", name="Changing Default Passwords",
          plain="Factory passwords are changed before anything is put on the network.",
          ask="Have the factory passwords been changed on the router, cameras, printers and other equipment?"),
    _Goal(id="2.B", name="Minimum Password Strength",
          plain="Passwords are long enough to resist guessing.",
          checks=("win.accounts",),
          only={"win.accounts": ("win.accounts.password_not_required",)},
          covers="Flags local accounts that can sign in with no password at all. It does not see passwords, "
                 "does not measure their length, and does not cover online accounts."),
    _Goal(id="2.C", name="Unique Credentials",
          plain="No password is reused between systems.",
          ask="Is every password different, and kept in a password manager?"),
    _Goal(id="2.D", name="Revoking Credentials for Departing Employees",
          plain="People lose all access on the day they leave.",
          ask="When someone leaves, is every account and key of theirs turned off that day?"),
    _Goal(id="2.E", name="Separating User and Privileged Accounts",
          plain="Everyday work is not done from an administrator account.",
          checks=("win.accounts", "win.uac", "linux.accounts"),
          only={"win.accounts": ("win.accounts.daily_admin", "win.accounts.many_admins",
                                 "win.accounts.builtin_admin_enabled")},
          covers="Looks at which local accounts are administrators and whether the account used day to day "
                 "is one of them."),
    _Goal(id="2.F", name="Network Segmentation",
          plain="Industrial equipment is separated from the office network.", ot_only=True),
    _Goal(id="2.G", name="Detection of Unsuccessful (Automated) Login Attempts",
          plain="Repeated wrong passwords are noticed and the account locks.",
          checks=("win.password_policy", "win.logs.security", "linux.logs.auth"),
          only={"win.password_policy": ("win.password_policy.no_lockout",)},
          covers="Checks that accounts lock after repeated wrong passwords and that failed sign-ins are being "
                 "collected, which Sentinel's detection rules then watch."),
    _Goal(id="2.H", name="Phishing-Resistant Multifactor Authentication (MFA)",
          plain="Signing in needs something more than a password.",
          ask="Is a second sign-in step (an app, a key) turned on for email, remote access and administrator accounts?"),
    _Goal(id="2.I", name="Basic Cybersecurity Training",
          plain="Everyone gets regular security training.",
          ask="When did staff last have security training?"),
    _Goal(id="2.J", name="OT Cybersecurity Training",
          plain="People who run industrial equipment get specialised training.", ot_only=True),
    _Goal(id="2.K", name="Strong and Agile Encryption",
          plain="Connections are encrypted with current methods.",
          checks=("win.wifi_security", "win.smb1"),
          covers="Checks the Wi-Fi network's security and that the outdated SMB 1 file-sharing protocol is off. "
                 "It does not inspect the encryption other programs use."),
    _Goal(id="2.L", name="Secure Sensitive Data",
          plain="Sensitive data and passwords are never stored where anyone can read them.",
          checks=("win.bitlocker", "win.wdigest", "win.lsa_protection"),
          covers="Checks that the system drive is encrypted and that Windows is not keeping sign-in passwords "
                 "in readable form. It does not look inside your documents."),
    _Goal(id="2.M", name="Email Security",
          plain="Email is protected against forgery and interception.",
          ask="Are SPF, DKIM and DMARC set up for your email domain? Your email provider can tell you."),
    _Goal(id="2.N", name="Disable Macros by Default",
          plain="Office documents cannot run embedded programs unless someone approves it.", planned=True),
    _Goal(id="2.O", name="Document Device Configurations",
          plain="How each device is set up is written down.",
          ask="Is the setup of your important devices documented and kept up to date?"),
    _Goal(id="2.P", name="Document Network Topology",
          plain="There is an accurate map of the network.",
          ask="Do you have a current diagram of your network?"),
    _Goal(id="2.Q", name="Hardware and Software Approval Process",
          plain="Only approved programs and equipment get installed.",
          ask="Does someone approve new software and hardware before it is installed?"),
    _Goal(id="2.R", name="System Backups",
          plain="Important data is backed up regularly and restoring it has been tested.",
          ask="When was the last backup, and when did you last test restoring from one?"),
    _Goal(id="2.S", name="Incident Response (IR) Plans",
          plain="There is a written, practised plan for a security incident.",
          ask="Is there a written plan for a security incident, and has it been practised?"),
    _Goal(id="2.T", name="Log Collection",
          plain="Security logs are collected so an attack can be seen and investigated.",
          checks=("win.logs.security", "win.logs.system", "win.logs.defender", "linux.logs.auth"),
          covers="Collects sign-in, system and antivirus events from each scanned computer. It does not "
                 "collect logs from the router, firewall or other equipment."),
    _Goal(id="2.U", name="Secure Log Storage",
          plain="Logs are kept centrally where an attacker cannot alter them.",
          ask="Are logs kept somewhere other than the computer that produced them, and for how long?"),
    _Goal(id="2.V", name="Prohibit Connection of Unauthorized Devices",
          plain="Unapproved USB drives and devices cannot simply be plugged in and run.",
          checks=("win.autoplay",),
          covers="Checks that programs on USB drives do not start by themselves. It does not block USB drives."),
    _Goal(id="2.W", name="No Exploitable Services on the Internet",
          plain="Nothing risky is left listening for connections.",
          checks=("net.listening", "win.rdp", "win.remote_assistance", "win.smb1", "win.firewall.profiles",
                  "linux.firewall", "linux.ssh_config"),
          covers="Lists services listening on each scanned computer and checks the firewall and remote-access "
                 "settings. It sees the computer, not the router, so it cannot say what the internet can reach."),
    _Goal(id="2.X", name="Limit OT Connections to Public Internet",
          plain="Industrial equipment is kept off the public internet.", ot_only=True),
    _Goal(id="3.A", name="Detecting Relevant Threats and TTPs",
          plain="You can detect the kinds of attack that are likely against you.",
          checks=("win.defender.status", "win.startup", "proc.suspicious_locations", "net.unusual_outbound"),
          covers="Checks that antivirus is on and current, and looks for programs and connections that behave "
                 "like known attack techniques. It is not a monitored security service."),
    _Goal(id="4.A", name="Incident Reporting",
          plain="You know who to report a security incident to, and how.",
          ask="Do you know how to report an incident to CISA and to anyone else you are required to tell?"),
    _Goal(id="4.B", name="Vulnerability Disclosure/Reporting",
          plain="Someone who finds a weakness in your systems has a way to tell you.",
          ask="Is there a published way for outsiders to report a security problem to you?"),
    _Goal(id="4.C", name="Deploy Security.TXT Files",
          plain="Your website says where to send security reports.",
          ask="Does your public website have a security.txt file?"),
    _Goal(id="5.A", name="Incident Planning and Preparedness",
          plain="You can recover the systems you depend on after an incident.",
          ask="Could you rebuild your critical systems, and has that been rehearsed?"),
)


class GoalRow(BaseModel):
    id: str
    name: str
    plain: str
    state: State
    detail: str
    covers: str
    ot_only: bool
    findings: list[int]     # open finding ids behind a "gap" or "accepted" state
    link: str | None


class BaselineReport(BaseModel):
    source_name: str
    source_version: str
    source_url: str
    disclaimer: str
    counts: dict[str, int]
    checked_by_sentinel: int        # goals where Sentinel checks some part
    goals: list[GoalRow]


DISCLAIMER = ("This compares scan results with a published baseline. It is not a compliance assessment or a "
              "certification, and \"no gap found\" covers only the part of a goal that Sentinel checks.")
_DONE = (CheckStatus.PASSED.value, CheckStatus.FAILED.value)


def report(db: Session, device_ids: list[int]) -> BaselineReport:
    runs: dict[str, list[CheckRun]] = {}
    for device_id in device_ids:
        scan = db.execute(select(Scan).where(
            Scan.device_id == device_id, Scan.scan_type.in_(POSTURE_SCAN_TYPES),
            Scan.status.in_(("completed", "partial"))).order_by(Scan.id.desc()).limit(1)).scalar_one_or_none()
        for run in (scan.check_runs if scan else []):
            runs.setdefault(run.check_id, []).append(run)
    open_findings = list(db.execute(select(FindingRecord).where(
        FindingRecord.device_id.in_(device_ids), FindingRecord.status.in_(OPEN))).scalars()) if device_ids else []
    matched_software = _vulnerability_matching_ran(db, device_ids)
    families = {f for f in db.execute(select(Device.os_family).where(Device.id.in_(device_ids))).scalars() if f} \
        if device_ids else set()

    rows: list[GoalRow] = []
    for g in GOALS:
        rows.append(_row(g, runs, open_findings, matched_software, families))
    counts = {s: sum(1 for r in rows if r.state == s)
              for s in ("gap", "accepted", "no_gap", "not_checked", "not_covered", "person")}
    return BaselineReport(source_name=SOURCE_NAME, source_version=SOURCE_VERSION, source_url=SOURCE_URL,
                          disclaimer=DISCLAIMER, counts=counts,
                          checked_by_sentinel=sum(1 for g in GOALS if g.checks), goals=rows)


def _vulnerability_matching_ran(db: Session, device_ids: list[int]) -> bool:
    from ..models import SoftwareRecord

    if not device_ids:
        return False
    return db.execute(select(SoftwareRecord.id).where(
        SoftwareRecord.device_id.in_(device_ids), SoftwareRecord.is_present.is_(True),
        SoftwareRecord.match_status == "matched").limit(1)).first() is not None


def _expected(check_id: str, families: set[str]) -> bool:
    """Whether a check should have run on at least one of these computers, going by its operating system."""
    prefix = check_id.split(".", 1)[0]
    return {"win": "windows", "linux": "linux"}.get(prefix, "") in families if prefix in ("win", "linux") \
        else bool(families)


def _row(g: _Goal, runs: dict[str, list[CheckRun]], findings: list[FindingRecord], matched: bool,
         families: set[str]) -> GoalRow:
    base = {"id": g.id, "name": g.name, "plain": g.plain, "covers": g.covers, "ot_only": g.ot_only}
    if g.ot_only:
        return GoalRow(state="person", findings=[], link=None,
                       detail="Applies only if you run industrial control equipment. Sentinel does not look at "
                              "that kind of equipment.", **base)
    if g.planned:
        return GoalRow(state="not_covered", findings=[], link=None,
                       detail="Sentinel has no check for this yet.", **base)
    if not g.checks:
        return GoalRow(state="person", findings=[], link=None, detail=g.ask, **base)

    if g.id == "1.E":  # known-exploited weaknesses come from vulnerability matching, not from a check run
        exploited = [f for f in findings if f.kev]
        return _from_findings(g, base, [f for f in exploited if f.status != "accepted_risk"],
                              [f for f in exploited if f.status == "accepted_risk"], ran=matched,
                              not_run="Vulnerability lookups are off or have not finished, so installed "
                                      "programs have not been compared with the known-exploited list.",
                              clean="None of the programs Sentinel could identify has a weakness on CISA's "
                                    "known-exploited list.", link="/vulnerabilities?kev=1")

    relevant = [f for f in findings if f.check_id in g.checks and (
        f.rule_id in g.only[f.check_id] if f.check_id in g.only
        else f.severity != "info" and f.finding_kind != "informational")]
    tied = [r for cid in g.checks for r in runs.get(cid, [])]
    applicable = [r for r in tied if r.status != CheckStatus.NOT_APPLICABLE.value]
    done = [r for r in applicable if r.status in _DONE]
    # A check that should have run on these computers but has no result at all (a narrower scan) is missing too.
    absent = [cid for cid in g.checks if cid not in runs and _expected(cid, families)]
    # "No gap found" needs EVERY related check that applies to have completed. If the drive-encryption check
    # is still waiting for an elevated scan, the data-protection goal has not been looked at properly, and
    # saying "no gap" on the strength of the checks that did run would be a false comfort.
    ran = bool(applicable) and len(done) == len(applicable) and not absent
    clean = "No problem found in the part Sentinel checks."
    not_run = "The checks for this have not completed yet. Run a full scan; some need an elevated scan."
    if done and not ran:
        total = len(applicable) + len(absent)
        not_run = (f"{len(done)} of {total} related checks completed and found nothing. The rest have not run; "
                   "some need an elevated scan.")
    link = f"/vulnerabilities?check_id={relevant[0].check_id}&status=all" if relevant else None
    return _from_findings(g, base, [f for f in relevant if f.status != "accepted_risk"],
                          [f for f in relevant if f.status == "accepted_risk"], ran=ran,
                          not_run=not_run, clean=clean, link=link)


def _from_findings(g: _Goal, base: dict[str, object], open_: list[FindingRecord], accepted: list[FindingRecord],
                   *, ran: bool, not_run: str, clean: str, link: str | None) -> GoalRow:
    if open_:
        first = max(open_, key=lambda f: ("info", "low", "medium", "high", "critical").index(f.severity))
        more = f" (and {len(open_) - 1} more)" if len(open_) > 1 else ""
        return GoalRow(state="gap", detail=first.title + more, findings=[f.id for f in open_],
                       link=f"/vulnerabilities/{first.id}" if len(open_) == 1 else link, **base)
    if accepted:
        more = f" (and {len(accepted) - 1} more)" if len(accepted) > 1 else ""
        return GoalRow(state="accepted", detail="You chose to accept this: " + accepted[0].title + more,
                       findings=[f.id for f in accepted], link=f"/vulnerabilities/{accepted[0].id}", **base)
    if not ran:
        return GoalRow(state="not_checked", detail=not_run, findings=[], link=None, **base)
    return GoalRow(state="no_gap", detail=clean, findings=[], link=None, **base)
