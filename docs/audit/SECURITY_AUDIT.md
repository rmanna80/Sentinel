# Security audit

Date: 2026-12-03 (states updated after the Phase 2 work the same day). Every finding from the four reports in [findings/](findings/), with its current state.
The reports hold the evidence and the reasoning; this file is the register.

**Verified** means reproduced by running code on this branch. **Hypothetical** means it could not be run
here and says what is missing. **Fixed** means the behaviour changed and a named test now covers it; the
tests were written to fail on the old code.

## P0

| Id | Finding | Verified | State | Covered by |
| --- | --- | --- | --- | --- |
| AG-01 | The credential library loads a configuration file from the user's profile and imports the module it names. The elevated agent ran as administrator and read that file, so a standard user could run code as administrator. | Yes (mechanism reproduced on Linux; Windows path by reading the library) | **Fixed.** Sentinel now creates the operating system's credential store directly and never consults that configuration. | `core/tests/test_local_secrets.py` (plants a hostile configuration and shows it is not loaded) |
| D-01 | One field longer than a model limit made a rule raise. The collector then re-read the same record forever: telemetry stopped until restart, and one crafted command line could cause it. | Yes | **Fixed.** Text placed in a detection is clipped; a rule that fails is counted and logged and the other rules still run; a record the collector cannot map is skipped and the cursor moves on. | `detect/tests/test_engine_hardening.py`, `agent/tests/test_telemetry_collector.py` |

## P1

| Id | Finding | Verified | State | Covered by |
| --- | --- | --- | --- | --- |
| AG-02 | The agent honoured `HTTP_PROXY`, so a local process could route the device token through a proxy it controls. | Yes | **Fixed.** Proxies from the environment are ignored when the server is on this computer. | `agent/tests/test_agent_hardening.py` |
| AG-03 | Target validation accepted strings the scanner reads as ranges (`10.0.0-255.1-254`) and numeric host spellings, so a scan could leave the authorised scope. | Yes (validator); scanner behaviour from its documentation | **Fixed.** A host name whose last label has no letter is refused, as are zone identifiers. | `agent/tests/test_agent_hardening.py` |
| AG-07 | `install-elevated-agent.ps1` builds a virtual environment in a staging folder and then moves it into place. | **Confirmed on Windows (2026-12-03)** as a functional failure: a moved environment still points at its old Python, so the elevated agent could not start. Whether moved files also kept loose permissions was not checked. | **Fixed, awaiting confirmation on Windows.** The environment is now built where it runs, in its own release folder; the launcher is switched only after the new copy has been shown to start. Written without a Windows machine to run it on. | none (PowerShell) |
| D-02 | Detections were dropped for good if the POST that carried them failed, because the engine had already marked them as reported. | Yes | **Fixed.** The agent keeps an outbox (bounded at 2,000) and sends it until the server accepts it; the server accepts a repeat without counting it twice. | `agent/tests/test_telemetry_pump.py`, `server/tests/test_behavior.py` |
| D-03 | A full process tree scanned every node on each insert: 16 to 55 process creations per second. | Yes | **Fixed.** Eviction is constant time; capacity raised to 100,000. | `detect/tests/test_engine_hardening.py` |
| D-04 | Dismissing a detection hid every later occurrence with the same key, permanently. | Yes | **Fixed.** A dismissed detection that recurs after 24 quiet hours is reopened and the user is notified. | `server/tests/test_behavior.py` |
| D-05 | On Linux, a `fork` without `exec` breaks the parent chain, so lineage rules miss children of forking servers. | Yes on crafted records; not on a live kernel | **Fixed.** Every audited call teaches the collector which program a PID runs, and an unknown parent is looked up in `/proc`; versioned names such as `php-fpm8.2` are recognised. Not yet confirmed against a live kernel. | `agent/tests/test_telemetry_auditd.py` |
| D-06 | Sigma wildcard values compiled to nested `.*`: one 8 KB command line could hold the agent for minutes to hours. Sigma import is off by default. | Yes | **Fixed.** Wildcards use a matcher with a fixed worst case; a regular expression that repeats a repeating group is refused at import. | `detect/tests/test_engine_hardening.py` |
| DA-01 | Verification signed whatever chain head it found, so a rewritten audit log with its signatures deleted came back "verified". | Yes | **Fixed.** The last sealed position is kept outside the database next to the signing key; each entry carries a keyed tag; only a head that extends the anchored one is signed. | `server/tests/test_audit_anchor.py` (12 attacks) |
| DA-02 | Clearing sequence numbers made the server re-chain and re-sign altered rows. | Yes | **Fixed** by the same change. | `server/tests/test_audit_anchor.py` |

## P2

| Id | Finding | Verified | State |
| --- | --- | --- | --- |
| SA-01 | Data folder, setup token and database created readable by other accounts on POSIX. | Yes | **Fixed.** Folders 0700, files 0600, process umask 077. |
| SA-02 | Two simultaneous requests could both use one enrolment code. | Yes | **Fixed.** The claim is one conditional update. Test: `test_enrollment_race.py`. |
| SA-03 | Settings accepted any value type; a wrong type broke later requests. | Yes | **Fixed.** Every key has a schema. Test: `test_settings_validation.py`. |
| AG-04 | Header check followed a URL host that was never validated as a target. | Yes | **Fixed.** |
| AG-05 | Command output cap was applied after the process ended; a flood filled memory first. | Yes | **Fixed.** Output is bounded while it is read. |
| AG-06 | The elevated agent trusts a configuration file in the user's profile. | Yes (reading); the write path is hypothetical | **Fixed in part.** An elevated run now ignores user-supplied scan folders, rule folders and telemetry, drops network and malware checks, and re-validates the server address. Moving the file to an administrator-only location is open (Phase 7). |
| AG-08 | The elevated launcher is a PowerShell script that inherits the user's module path and environment. | Hypothetical (Windows) | **Open.** |
| AG-09 | Detections sent without checking the response. | Yes | **Fixed** with D-02. |
| AG-10 | Redaction missed common secret shapes (headers, URL credentials, `--password`, connection strings). | Yes | **Fixed.** 23 cases in `core/tests/test_redaction.py`; detections are redacted on the agent and again on the server. |
| AG-11 | Record-count caps are not aligned with the 8 MB output cap; a read that goes over never advances its cursor. | Hypothetical (depends on real record sizes) | **Open.** |
| AG-12 | The install script takes `uv` from `PATH`, works in a temporary folder and installs without hash checking. | Yes (reading); exploitation hypothetical | **Open.** |
| D-07 | One far-future timestamp expired or pinned every rule's state. | Yes | **Fixed.** Events more than a day ahead of the clock are dropped and counted. |
| D-08 | The mass-encryption rule fires on ordinary tools that write many files with a new extension. | Yes | **Fixed.** Source and data formats are no longer "documents"; known second extensions, numeric suffixes and hidden temporary names are ignored. Seven ordinary tools added to the corpus. |
| D-09 | CPU-heavy paths reachable from ordinary or hostile streams. | Yes | **Open** apart from D-03 and D-06. |
| D-10 | Unbounded maps in the engine. | Yes | **Fixed in part.** The repeat-suppression map is pruned and stored command lines are capped; per-rule state has not all been bounded. |
| D-11 | Engine state is memory only; a restart forgets chains in progress. | Yes | **Fixed in part.** The process tree, the record of what was reported and undelivered detections are saved to a private file and restored at start. Chains a multi-event rule is half way through are still lost on restart. Test: `test_telemetry_persist.py`. |
| D-12 | Detection ingestion counted repeats, cut silently at 500 and stored unbounded evidence. | Yes | **Fixed.** Over 500 is refused with 413 (the agent sends in batches of 100); evidence is capped at 50 events, 32 tree entries and 256 KB. |
| D-13 | The auditd reader drops events at read boundaries and cannot see file modification. | Yes on crafted records | **Open.** |
| D-14 | Linux persistence rule trusts by file name, including `crontab`. | Yes | **Fixed.** Trusted writers must run from a system folder; `crontab` is reported at low confidence; unit drop-ins are covered; editor scratch files are ignored. |
| D-15 | Lineage rules can be evaded by depth, duplicates and ordering. | Yes | **Open.** |
| D-16 | Suppression matches more than it reads, and the agent cannot configure it. | Yes | **Fixed.** Only the acting process is judged (its parent on request); a prefix is a folder; `*` stays in one folder; bare names and all-wildcard patterns are refused; `sentinel-agent config --suppress` manages the list. Managing it from the dashboard is still open. |
| D-17 | Built-in rules miss trivial variations. | Yes | **Fixed in part.** Covered now: renamed interpreters (by embedded original name), Office starting rundll32/regsvr32/msbuild/wmic, capitalised direction, download piped to `/bin/sh` or Python, process substitution, `--flush`, `setenforce Permissive`, `service X stop`, `pkill`. Still open: 8.3 short names, quoted or Unicode-dash flags, proxy egress in the chain rule, LSASS variants. |
| D-18 | Built-in rules fire on some ordinary activity. | Yes | **Fixed in part.** Fixed: look-alike registry keys, shell strings that only mention a command, similar unit names, editor swap files. Still open: per-user installers writing Run keys, the Windows LOLBin and LSASS cases, Defender values of unknown type. |
| D-19 | The Sigma importer accepts some rules that can never match. | Yes | **Open.** |
| D-20 | Collector throughput ceiling and silent lag. | Arithmetic verified; effect hypothetical | **Fixed in part.** Lag is no longer silent: the sensor reports how old the newest event it has read is, and the dashboard shows "behind". The ceiling itself still needs measuring on Windows. |
| D-21 | The lab's latency and throughput figures do not measure what the documentation says. | Yes | **Fixed.** The lab labels recorded time as such, counts alerts (not only scenarios) on benign cases, and adds a replay of the corpus against a full process tree. |
| DA-03 | Score showed 100 and "complete" when no software had been checked for vulnerabilities. | Yes | **Fixed.** The score now carries a stated limit. Test: `test_score_caveats.py`. |
| DA-04 | Score kept using a scan of any age and skipped failed scans. | Yes | **Fixed.** No score is shown when the basis scan is over 30 days old; newer failed scans are reported. |
| DA-05 | Exact-version product identifiers in NVD data can mark older versions "not affected". | Code behaviour yes; NVD data shape not checked offline | **Fixed.** An install older than the one release a record names is now "undecided" and counted, not cleared. Test: `test_integrations_vuln.py`. |
| DA-06 | A citation is "valid" if the record exists, whatever the sentence says. | Yes (partly documented) | **Fixed in part.** A citation is grounded only if a tool returned that record in the conversation; real but unread IDs are marked and listed. Claims on lines with several citations are checked. A false all-clear with serious findings open gets a note from the server. Whether a record supports a particular sentence is still not checked. Test: `test_assistant_grounding.py`. |
| DA-07 | The assistant has no context budget or overall deadline. | Constants verified; effect hypothetical | **Fixed.** History and tool output are sized to the window, tools are withdrawn when the budget is spent, the rules are sent again last, and a question has a five-minute limit. Not yet observed against a real model. |
| DA-08 | Posture loads every open finding as an object, several times per request. | Yes | **Open.** |
| DA-09 | Ingest runs two statements per item in one write transaction. | Yes | **Open.** |
| DA-10 | Only two tables are ever pruned. | Yes (reading) | **Fixed in part.** Outbound request log, read notifications, dismissed detections, expired sessions and spent enrolment codes are now pruned. Evidence and old scan detail are still kept without limit. Test: `test_housekeeping.py`. |
| DA-11 | The repair migration covers missing tables only and is not atomic. | Mechanism yes; exposure hypothetical | **Open.** |

## P3

Fixed: SA-04 (secret file created with its final permissions), SA-06 (NUL bytes, non-finite numbers and
unhandled errors now give clean responses), SA-08 (the API description is not served in production mode),
AG-13 and AG-14 (hostile or malformed Sysmon and audit records are skipped, in linear time), AG-15 in part
(finding titles, impact text, skip reasons and error messages are redacted), AG-17 (strict whole-string
validation of command parameters), AG-16 in part (files named like private keys are never opened, whatever
their extension; a single-file read root no longer admits neighbours; the final path component is opened
without following a link), AG-18 in part (the agent waits up to two minutes for a server that is still
starting, then exits with one line instead of a traceback), D-22 (an empty tree passed to the engine is used), D-23 (timestamps without
a zone are read as UTC).

Fixed later (2026-12-10): DA-12 (unchanged inventory is re-matched daily).

Open: SA-05, SA-07, SA-09 to SA-11, SA-13 to SA-15, SA-12 beyond the detection endpoint, the rest of AG-16 (`/proc` is readable as a whole tree) and AG-18 (only the direct child of a timed-out command is
killed), D-24,
D-25, DA-12 to DA-19. DA-20 (seal and sign in two commits) is mitigated: an interrupted seal is now resumed
and reported, and never signed blindly, but the two writes are still separate.

## Limits of this audit

- Nothing was run on Windows. The PowerShell install scripts, the Sysmon reader against a real event log and
  the Windows credential store were reviewed by reading only.
- No third-party rule set or vulnerability data set was available offline, so D-06's and DA-05's real-world
  reach is estimated, not counted.
- The dashboard was reviewed for how it handles server data (it renders text, never markup, from findings)
  but did not get a separate report.
- Dependencies were checked by the CI audit job, not reviewed line by line.
