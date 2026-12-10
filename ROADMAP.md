# Roadmap

Last updated 2026-12-03. This follows the phases of the engineering directive. Each item says what state it is
in. "Done" means implemented with tests on the branch named; nothing here is marked done on the strength of a
plan. Findings (AG-, D-, DA-, SA-) refer to [docs/audit/SECURITY_AUDIT.md](docs/audit/SECURITY_AUDIT.md).

## Decisions only the owner can make

These block specific items below and are not being decided for you.

| Decision | Blocks |
| --- | --- |
| A licence. The repository has none, so all rights are reserved by default. | Outside contributions; any public release |
| Merge `claude/detection-depth` and `claude/master-directive` into `main`; turn on branch protection | Everything landing on `main` |
| Enable private vulnerability reporting in the repository's Security settings | SECURITY.md points to it |
| Whether Sentinel will ever serve more than one machine, and if so whose (yours only, or other people's) | Phase 7 design: certificate authority, roles, tenancy |
| Whether any response action may ever run without a person approving it | Phase 8 |
| Code-signing certificate for Windows builds | Phase 10 installer |
| Pricing, editions or feature limits | Not planned; nothing will be built without your say |

## Needs hardware or an environment this work has not had

| Item | Needs |
| --- | --- |
| Confirm AG-07, AG-08, AG-12 (install and launcher scripts) and fix them | A Windows machine with a standard and an administrator account |
| Event-subscription collector (ETW or event log subscription) | Windows, to develop and to measure |
| eBPF collector | A Linux machine with a recent kernel and root; not possible in a container |
| Real performance numbers for the agent with telemetry on | A Windows machine in ordinary use |
| D-05 and D-13 against a live kernel | Linux with auditd running |

## Phase 0 — audit and baseline

Done on `claude/master-directive`: four audit reports with reproduced evidence, the register, the architecture
audit, a repeatable performance baseline, this roadmap.

## Phase 1 — security foundation

| Item | State |
| --- | --- |
| Security policy, threat model, contribution rules, code owners, templates, dependency updates | Done |
| CI least privilege, actions pinned to commits, dashboard lint in CI | Done |
| Both P0 findings; eight of ten P1 findings | Done, each with a regression test |
| Private local files and folders; credential store used directly | Done |
| Audit log anchored outside the database | Done |
| AG-07 (P1, hypothetical): build the elevated environment in place from the lock file with hashes | Open: needs Windows |
| AG-06 remainder: administrator-only configuration for the elevated agent | Open: with Phase 7 |
| Secret scanning and static analysis jobs in CI (beyond lint, types and dependency audit) | Open |
| Software bill of materials attached to releases | Open |
| Remaining P3 server hardening (SA-05, SA-07, SA-09 to SA-15) | Open |

## Phase 2 — Sentinel X (endpoint detection)

| Item | State |
| --- | --- |
| Engine cannot be stopped or starved by event content (D-01, D-03, D-06, D-07, D-10 in part) | Done |
| At-least-once delivery of detections; idempotent ingestion; reopen after dismissal (D-02, D-04, D-12) | Done |
| Process tree, reported keys and undelivered detections survive a restart (D-11) | Done |
| Linux lineage through forked workers (D-05) | Done; confirm on a live kernel |
| Mass-encryption false positives (D-08); Linux persistence trust (D-14); rule variations and noise (D-17, D-18 in part) | Done, measured: with the audit's cases added to the corpus the rules scored 90% precision and 73% recall before, 100% and 100% after (44 scenarios) |
| Suppressions that match only the actor, set from the agent (D-16) | Done |
| Lab reports what it measures (D-21) | Done |
| In-flight chains of multi-event rules survive a restart | Open |
| Remaining Windows variations: short names, quoted flags, proxy egress, LSASS cases (D-17, D-18 remainder); lineage evasion by depth (D-15) | Open |
| auditd read boundaries and file modification (D-13) | Open |
| Suppressions and per-rule switches managed from the dashboard | Open |
| Sigma: reject rules that can never match (D-19); multi-event rules | Open |
| Collector lag made visible (D-20) | Open |
| Event-subscription collector on Windows; eBPF on Linux | Open: needs hardware |

## Phase 3 — Sentinel Net (network visibility)

| Item | State |
| --- | --- |
| Scoped, allowlisted service scans, TLS and header checks; passive Wi-Fi survey import | Existing |
| Device inventory from each computer's own neighbour table (IPv4 and IPv6 on Linux, IPv4 on Windows): first and last seen, address history, router flag, random-address flag, owner's name and trusted mark | Done. Passive: nothing is sent on the network |
| Quiet baseline on first reading, one notice per new device afterwards, switchable in settings | Done |
| Disappearance tracking | Done as "last seen"; no alert, because absence from a neighbour table proves nothing |
| Manufacturer from the hardware address | Open: needs the IEEE registry shipped as a data file; nothing is guessed meanwhile |
| Fold authorised discovery-scan results into the same inventory; IPv6 neighbours on Windows | Next |
| Per-process connection summary and new-destination detection from telemetry already collected | Open |
| DNS metadata (Sysmon event 22 is already mapped; no rule or view uses it) | Open |
| Topology view; port exposure history per device | Open |
| Adapters for Zeek, Suricata or Pi-hole logs (import only) | Open |
| Standalone Raspberry Pi sensor | Open: needs Phase 7's mutual TLS first, and a Pi on a mirrored port or router to test |

Not planned: packet payload capture or any interception of encrypted traffic. Visibility limits (HTTPS,
encrypted DNS, switched networks, VPNs) will be documented with the monitoring features as they land.

## Phase 4 — assistant

| Item | State |
| --- | --- |
| Read-only tools, citation existence checks, evaluation set, deterministic fallback | Existing |
| A citation counts as grounded only if a tool returned that record in the conversation; others are marked "not read" (DA-06) | Done |
| Severity and status claims checked on lines citing several records | Done |
| Deterministic note when an answer reads as an all-clear while critical or high findings are open | Done |
| Context budget: history and tool output are sized to the model's window, tools are withdrawn when it is spent, and the rules are repeated last (DA-07) | Done |
| Overall deadline per question, falling back to the built-in summary | Done |
| Behavioural detections and process ancestry as read-only tools, citable as `[detection:ID]` | Done |
| Security regression tests with a scripted model (false all-clear, unread IDs, injected citation text, budget, deadline) | Done |
| Sentence-level grounding (does the cited record support this particular sentence) | Open: needs a second model pass or an entailment check, and a measured false-correction rate first |
| Local knowledge base of Sentinel's own documentation for "how do I" questions | Open |
| Benchmark local models with the evaluation set and publish the table | Open: needs a machine with the models installed |

The assistant will not get a tool that runs or changes anything.

## Phase 5 — machine learning

| Item | State |
| --- | --- |
| Interpretable statistics: median and MAD scoring, exponentially weighted baseline with drift | Done (`sentinel_detect.baseline`) |
| Per-device process baseline (which program starts which) with cold start, decay, reset, versioned state saved across restarts | Done, **off by default** (`sentinel-agent config --baseline on`) |
| Held-out evaluation with no leakage (leave-one-out over benign scenarios) | Done, printed by the lab |
| Result on the synthetic corpus: the baseline alone flags 11 of 26 malicious scenarios and 5 of 18 held-out benign ones | Measured. This is a weak signal alone, which is why it is optional and low severity. It is not a real-world accuracy figure |
| Evaluation on recorded real telemetry (a week of an ordinary machine, plus a public attack data set) | Open: needs the recordings. Nothing will be called a detection rate before this exists |
| Baselines for resource use, network destinations, logon times (server side, from data already stored) | Open |
| Isolation Forest, gradient-boosted trees or any learned model | Not started, on purpose: the directive allows them only where they beat the simple method on independent data, and there is no independent data yet |

## Phase 6 — vulnerability and developer security

| Item | State |
| --- | --- |
| Matching through OSV, Microsoft, NVD, known-exploited and exploit-probability data; secret scanning of project folders | Existing |
| The score says when software has not been checked against vulnerability data (DA-03) | Done |
| An install older than the single release an NVD record names is "undecided", not "not affected" (DA-05) | Done; the record shapes still need one check against live NVD data for Oracle Java |
| Software bill of materials: CycloneDX 1.5 export per device, with package URLs only where the ecosystem supports one | Done (`GET /api/devices/{id}/sbom`, button on the device page) |
| Re-match unchanged inventory daily against newly published advisories (DA-12) | Done |
| "New this week" view of vulnerabilities newly matched to your devices, known-exploited first | Done |
| Version comparison edge cases (DA-14) | Open |
| SBOM import, dependency graphs (which project pulls in which package) | Open |
| Contextual priority: combine severity, known exploitation, exposure (listening service, internet-facing) and whether the package is a direct dependency | Open; the inputs are stored, the combination is not built |
| Container image scanning | Open: needs a decision on shelling out to an existing scanner (Trivy, Grype) through the allowlist against building one |
| Static analysis and infrastructure-as-code checks in project folders | Open |

## Phase 7 — Sentinel Command (more than one device)

The server stays on this computer until the whole trust model exists and is tested. The design, the decisions
it needs from you, and the order of work are in [docs/design/multi-device.md](docs/design/multi-device.md).

| Item | State |
| --- | --- |
| Housekeeping for tables that grew without limit: outbound request log, read notifications, dismissed detections, expired sessions, spent enrolment codes (DA-10 in part) | Done, configurable, 0 keeps forever |
| Retention for evidence and old scan detail (the largest tables) | Open: findings must first record which evidence they still depend on |
| Roles and a second user | Open: step 1 of the design |
| Per-client sign-in throttle (SA-11); caps on every list (SA-13); batched ingest writes (DA-09) | Open |
| Private certificate authority, per-device certificates, renewal, revocation, mutual TLS listener | Open: steps 3 and 4; **needs your decision on whose devices and where the server runs** |
| Administrator-only agent configuration (AG-06 remainder) | Open: needs Windows |
| PostgreSQL as an option; tenant isolation | Open; tenants only if the answer to "whose devices" requires them |

## Phase 8 — Sentinel Response

Not built. Sentinel still cannot change anything on a device. The proposal, with the first candidate actions
and why none is implemented yet, is in [docs/design/response.md](docs/design/response.md). It **needs your
decision** on whether any action may ever run without a person approving it (the design assumes not), and a
Windows machine to develop and test each action and its undo.

Existing and unchanged: remediation text and tasks on findings, and verification by the next scan.

## Phase 9 — product

| Item | State |
| --- | --- |
| Sensor health: each device's Sentinel X sensor reports when it ran, whether it could read telemetry, how far behind it is and what is waiting; the Behaviour page shows one state and one sentence per device (also closes D-20's "silent lag") | Done |
| The score lists what it does not cover; the device list and SBOM export say what they cannot tell you | Done |
| Plain-language overview: verdict, basic protections, getting-started steps | Done |
| Help page with a how-it-works diagram and glossary; hover explanations of terms | Done |
| Hover explanations on every page (so far: Overview and the findings table) | Open |
| Accessibility pass against WCAG 2.2 AA with a screen reader | Open: components use labelled controls and text alternatives, but no audit has been run |
| Export and deletion of everything stored about a device | Open |
| Windows installer and signed updates | Open: needs a code-signing certificate |
| Desktop wrapper; mobile companion | Not planned until the multi-device work exists: there is nothing remote to connect to |

## Phase 10 — release validation

What was run, with results, and what could not be run: [docs/RELEASE_VALIDATION.md](docs/RELEASE_VALIDATION.md).

| Item | State |
| --- | --- |
| Full test suites, lint, types, dependency audit, on Linux and Windows CI | Done |
| Upgrade drill from the previous branch's database; backup, restore and re-anchor drill | Done; four defects found and fixed |
| Performance re-measured on the final code | Done, same small machine as the baseline |
| Release workflow with checksum and signed build provenance | Existing |
| Validation on a real Windows machine and a real Linux host with telemetry | Open: needs the hardware |
| Week-long soak; measurements at realistic data size | Open |
| Assistant evaluation with a real local model; live vulnerability-source sync | Open |
| Windows installer, signed binaries, update channel | Open: needs a code-signing certificate |
| Independent security review; controlled beta | Open: yours to arrange |
