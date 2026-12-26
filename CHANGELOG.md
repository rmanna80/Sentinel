# Changelog

What changed, newest first. No version has been released yet: everything below is on the way to 0.2.0. Dates
are when the work landed in the repository.

## Unreleased (2026-12-25): stop all scans

### Added
- **Stop all scans** on the Security scans page, shown while anything is waiting or running. One confirmation;
  waiting scans end at once and running ones are told to stop. Limited to the computer picked in the device
  filter, otherwise every computer. Finished scans are kept and scheduled scans are not switched off.
  `POST /api/scans/cancel-all`, recorded in the audit log as `scan.cancel_all`.
- An elevated scan that has waited over two minutes now says what that means (the protected agent never
  connected) and lists the usual causes and the fix for each.

## Unreleased (2026-12-25): always-on protection

The owner decided Sentinel may take one action by itself: cut a computer off the network on near-certain
signs of intrusion. Decision record and limits: `docs/design/response.md`.

### Added
- **Always-on protection page** with three parts.
- **The watch team.** Six background workers shown with their job, state and last activity: Watcher (live
  monitoring), Inspector (scheduled scans), Vulnerability hunter (daily matching), Investigator (detection
  rules), Backup keeper, Responder. They are fixed-rule programs, not AI. "Schedule regular checks" gives
  every computer without a schedule an hourly settings check and a daily full scan.
- **Fail-safe.** A separate program, `sentinel-responder`, that can switch every network adapter off and the
  same ones back on, and nothing else. Installed by its own administrator step
  (`scripts\install-responder.ps1`). Off until armed; when armed it isolates by itself only on two listed
  signs; it never reconnects by itself; a 60-second drill proves both halves.
  `scripts\release-isolation.ps1` reconnects without Sentinel.
- **Automatic backups** of Sentinel's database and chosen folders, as dated snapshots with unchanged files
  linked instead of copied. Restoring copies into a new folder beside the original after a person confirms;
  nothing is overwritten. The page warns when backups sit on the same drive as the originals.

### Not verified
- The responder and its three scripts have not been run on Windows. It ships disarmed for that reason.

## Unreleased (2026-12-20): three ideas taken from the wider field

Researched what Microsoft, Huntress, Tenable, Wazuh and CrowdStrike lead with and adopted what a local tool
can do honestly. Reasoning and sources: `docs/research/what-other-platforms-do.md`.

### Added
- **What to fix first (Overview).** Open findings in order, each with the points it costs on the score, and
  one sentence on what the first three fixes do ("from 77 to 92"). The numbers are the published score
  formula, not an estimate. Known-exploited weaknesses come first; accepted risks come last and say they
  still cost points.
- **Baseline check.** Scan results beside CISA's 38 Cross-Sector Cybersecurity Performance Goals. Six states;
  "No gap found" needs every related check to have completed and is never worded as compliance. Goals about
  people and paperwork are shown as questions.
- **One-page summary.** A printable page for someone who will not open Sentinel: verdict, score, next three
  actions, the basics, what is new, baseline counts, and what the page is not. Built from stored results by
  fixed rules; no AI model writes it.

### Not adopted, on purpose
- CIS Controls text (commercial use needs a licence from CIS: an owner decision).
- Comparison with other organisations, proprietary risk scores, autonomous AI response.

## Unreleased (2026-12-17): starting Sentinel, and answers to the questions a first look raises

### Added
- **`scripts\start.ps1`: one command to start Sentinel fresh.** Stops any running copy (other windows and the
  hidden sign-in tasks), installs dependencies, rebuilds the dashboard when its source has changed, starts
  the server and agent in two titled windows, waits for the server to answer, and opens the dashboard.
  `-Update` pulls first. `scripts\stop.ps1` stops everything and never touches a process that is not Sentinel.
- The dashboard build records which source it was built from, so "is the dashboard out of date?" has an answer.

- **"Why only 8 of 79?"** The Vulnerabilities page now explains partial coverage in plain words: a weakness
  is reported only for a program Sentinel can tie to an exact entry in a public list, the rest were not
  checked (which is not the same as safe), and a link lists them.

### Fixed
- Clicking a check's finding count on a scan opened the Vulnerabilities page with the week's news and the
  inventory summary above the filtered list, so it looked like the wrong page. Arriving from a check now
  shows that check's findings first, with a "Show everything" link.
- Starting a second server printed a Windows socket error after "startup complete". It now says the port is
  in use, that an older copy is the usual cause, and what to run.
- `reset-password` with a name that does not exist now lists the names that do, before asking for a password.

## Unreleased (2026-12-17): "Devices on the network" works on a real computer

### Fixed (Overview honesty)
- **A problem you accepted was shown as "Working".** An unencrypted drive marked "accepted risk" made the
  Disk encryption tile say Working. Tiles now have a fourth state, "Risk accepted", which names the accepted
  problem, links to it, and is never counted as working. The verdict says how many accepted problems it
  left out.
- The verdict now mentions lower-priority alerts that are waiting for review, so "No problems found" no
  longer sits silently beside a count on the notification bell. They do not change the verdict.

### Fixed
- **The device list was always empty.** The `net.neighbors` check never declared the commands it runs, so the
  agent's allowlist refused them ("command 'arp.table' is not registered") and the check ended in an error
  on every real Windows or Linux computer. The tests fed it recorded output and so never went through the
  allowlist. The commands are now declared, and a test fails if any check defines a command it does not
  declare.
- The default gateway is now read from `route print -4`, the documented form of that command.
- On Windows the check was then skipped as "arp.exe did not run": `arp` and `route` were missing from the
  fixed list of programs the agent may start. Both are added (System32 only), and a test now compares every
  program a check names with that list.

## Unreleased (2026-12-14): "database is locked" lockout fixed

### Fixed
- **Sign-in and agent check-ins failing with "database is locked".** When incoming event logs opened an
  incident, the server tried to seal the new audit entry while the transaction that wrote it was still open.
  Sealing needs the database's write lock on a second connection, the first connection was still holding it,
  and the two waited on each other for 30 seconds. Every other write during that time (signing in, an agent
  reporting in) timed out with an internal error. Sealing now waits for the outermost commit. Introduced on
  2026-12-03 with the audit anchor.

### Added
- A write transaction that stays open longer than 5 seconds is named in the server log, with the statement
  that started it, so the cause of a lock is visible instead of only its victims.
- The server logs a warning if it reaches the internet, sends email or calls the local AI model while holding
  the write lock, and an error if a second connection tries to write under it. In the test suite both fail
  the test, including when the surrounding code would have swallowed the error.
- A request that still loses the wait for the lock gets "busy, try again in a few seconds" (HTTP 503 with
  Retry-After) instead of "Internal error" and a page of traceback.

## Unreleased (2026-12-10): easier to read, more checks, same-day vulnerability matching

### For people new to Sentinel
- The Overview now opens with a plain-language summary: one verdict ("No problems found", "A few things are
  worth fixing", "Something needs your attention now"), what it is based on, and the next step. It is built by
  fixed rules from stored records; no model writes it, and it never calls a computer safe on old or missing
  information.
- **The basics**: antivirus, firewall, updates, disk encryption, accounts, remote access, start-up programs and
  more, each shown as Working, Needs attention or Not checked. Not checked is never counted as working.
- **Getting started**: five steps from installed to useful, ticked off as you do them.
- **Help and glossary** page: a diagram of how Sentinel works, what the severity levels mean, what Sentinel
  will not do, and every term explained without jargon. Dotted-underlined words explain themselves on hover.
- Navigation groups renamed in plain words (Your security, Monitoring, Reports and tools, Setup and help).

### Staying current with new vulnerabilities
- Software Sentinel already knows about is now re-compared with the latest published vulnerability data every
  day, without waiting for a new scan. Before, an unchanged computer kept yesterday's answer until it was
  scanned again (audit item DA-12).
- **New security problems, checked daily** panel on the Overview and Vulnerabilities pages: what was newly
  found on your devices this week, which of it attackers are known to be using, and when data was last fetched.
- Checks themselves still change only when Sentinel is updated. That is deliberate and is explained on the
  Help page: a security tool that downloads and runs new instructions by itself is an attack route.

### New checks
- Windows: SMB version 1 (the protocol WannaCry spread through), WDigest plain-text passwords in memory,
  AutoPlay for USB drives, Remote Assistance invitations.
- Linux: eight kernel self-protection settings.

### Fixes
- The score's "not checked for vulnerabilities" note was missing when lookups were switched off entirely
  (the most important case). It now appears.

### Dependencies
- Dashboard libraries updated (18 packages). TypeScript 7 is held back because the API type generator supports
  TypeScript 5 only; Dependabot now sends major versions as separate pull requests.

## Unreleased

### 2026-12-03 — repository audit and security foundation

- Audit of every package with reproduced findings only: [docs/audit/](docs/audit/). Roadmap in
  [ROADMAP.md](ROADMAP.md).
- A repeatable performance baseline (`scripts/perf_baseline.py`) and its first results.
- Security policy, threat model, contribution guide, issue and pull request templates, code owners and weekly
  dependency update configuration.
- CI: workflow permissions reduced to read-only, every action pinned to a commit, dashboard lint added.
- Fixes for the issues the audit confirmed are listed in [docs/audit/SECURITY_AUDIT.md](docs/audit/SECURITY_AUDIT.md),
  each with the test that now covers it. In short: the credential store is opened directly (a standard user
  could previously run code in an elevated scan); the audit log is anchored outside the database and
  verification no longer signs; detections wait in an outbox until the server accepts them and ingestion is
  idempotent; one malformed or oversized event can no longer stop detection; scan targets a scanner would read
  as ranges are refused; redaction covers many more secret shapes; local data files are private.
- Sentinel X: its memory (process tree, what was reported, undelivered detections) survives an agent restart;
  shells started by forked web-server workers are tied to the server on Linux; the mass-encryption rule no
  longer fires on build tools, archivers and sync clients; suppressions judge only the acting program and can
  be managed with `sentinel-agent config --suppress PROGRAM --reason WHY [--rule ID]`.
- Sentinel Net: a **Devices on the network** tab lists what each computer has seen on its own network, read
  from the operating system's neighbour table (nothing is sent). The first reading is a quiet baseline; a
  hardware address seen for the first time afterwards raises one notice (switch in Settings). You can name and
  trust devices. Migration `0005` adds the table.
- Assistant: a reference is shown as grounded only when the assistant actually read that record; an answer
  that sounds like an all-clear while serious findings are open gets a note from Sentinel; what is sent to the
  model is kept inside its context window with the rules repeated last; a question has a time limit; the
  assistant can read Sentinel X detections (`[detection:ID]`).
- Sentinel X: an optional per-device baseline (`sentinel-agent config --baseline on`) reports a code-running
  program started by something that has never started it on that device. Off by default and low severity; its
  held-out result on the synthetic corpus (11 of 26 malicious, 5 of 18 benign flagged) is printed by the lab.
- Vulnerabilities: a CycloneDX 1.5 software list can be downloaded per device; an install older than the one
  release an NVD record names is reported as undecided instead of not affected.
- Sentinel X sensor health: the Behaviour page shows, per device, whether the sensor is watching, behind,
  unable to read telemetry, or not reporting. Migration `0006` adds two columns to `devices`.
- Housekeeping: the outbound request log, read notifications and dismissed detections are pruned on a
  schedule you can set (0 keeps forever); expired sessions and spent enrolment codes are always removed.
- Fixed: Sentinel X's saved state stored command lines in a form it could not read back, so a process's
  command line was lost across a restart (the redaction and the rest of the state were unaffected).
- Design proposals, not implemented: [multi-device](docs/design/multi-device.md) and
  [response actions](docs/design/response.md).
- Fixed: the protected agent for elevated scans could fail to start ("uv trampoline failed to spawn Python
  child process") because its environment was built in one folder and moved to another. It is now built in
  place. Run `scripts\install-elevated-agent.ps1` again as administrator after updating.
- `react-router` updated to 8.5.3 for two advisories (neither reachable: the dashboard does no server rendering).
- Behaviour changes to know about: suppressions written as a bare file name or matched through a parent now
  need `match_name_anywhere` / `match_parent`; `crontab` edits and systemd drop-ins are reported; a dismissed detection comes back if the behaviour recurs after 24 quiet
  hours; no score is shown when the last finished posture scan is over 30 days old, and the score lists what
  it does not cover; more than 500 detections in one request is refused instead of cut; after restoring a
  backup run `sentinel-server reanchor-audit`; database migration `0004` adds a column to the audit table.

### 2026-11-22 — detection depth

- Sentinel X: seven Windows tradecraft rules (LSASS access, scheduled-task and WMI persistence, LOLBin abuse,
  remote thread injection, recovery inhibition, mass file encryption) and eight more Sysmon event types.
- Sentinel X on Linux: an audit-record collector and five Linux rules.
- Sigma rule import (single-event rules; unsupported features are reported per rule, never guessed), dataset
  replay, and a regression run against recorded events.
- Assistant: streamed answers, a deterministic fallback on timeout, claim checks against the cited record, and
  an evaluation set with known answers (`sentinel-server eval-assistant`).
- Audit log: head of the hash chain signed with an Ed25519 key kept outside the database; exports that verify
  offline.
- Type checking for every package in CI, dependency vulnerability audit in CI, and a release workflow that
  publishes a checksum and a signed build-provenance attestation.
- `rename-user` and `list-users` commands; repair migration for databases created by earlier code.

### 2026-10-28 — Sentinel X

- Telemetry event schema, a process tree keyed by process GUID, and a correlation engine with single-event and
  multi-event rules mapped to MITRE ATT&CK.
- Windows collector that reads Sysmon; detections (never raw telemetry) shipped to the server and shown on the
  Behavior page.
- Measurement lab: precision, recall, technique coverage, detection latency and throughput against a labelled
  corpus.

### 2026-10-27 — advisories, field data, secret scanning

- Threat-intelligence advisory feed matched to the software inventory (informational only; it never changes a
  check).
- Field Data: import of passive Wi-Fi surveys with evil-twin and weak-network correlation.
- Secret scanning of project folders, including private-key files flagged by name without being read.

### 2026-10-25 and 2026-10-26 — first build

- Shared contract, read-only agent with an allowlisted command runner, server, and dashboard.
- Posture, inventory, log, network and malware checks for Windows and Linux; findings with evidence and a
  verified-resolution workflow; documented posture score.
- Log-based detection rules and incidents; vulnerability matching through OSV, Microsoft, NVD, CISA KEV and
  EPSS; email breach checks; scoped network scans; local AI assistant with read-only tools; reports;
  schedules; notifications; tamper-evident audit log; backups.
- Fixes from an independent security review; a protected, separately installed agent for elevated scans.
