# Changelog

What changed, newest first. No version has been released yet: everything below is on the way to 0.2.0. Dates
are when the work landed in the repository.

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
