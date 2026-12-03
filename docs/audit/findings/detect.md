# Sentinel X detection pipeline audit: correctness, robustness, resource bounds

Scope: `packages/detect`, `packages/agent/.../telemetry`, the telemetry run loop in `sentinel_agent/cli.py`,
`/api/agent/detections`, `phases/behavior.py`, `BehaviorDetection`, and (by reading only) the older log path
`phases/detection.py` + `services/ingest.py`.

Method: read the code and docs, then fed crafted event streams through the real engine, collectors, pump and
(via the server's own test fixtures) the real HTTP endpoint. Nothing under `/home/claude/sentinel` was edited.
The full test suite was not run.

All scripts are in `detect/`
(called `S/` below). Run them with `cd /home/claude/sentinel && .venv/bin/python S/<name>.py`; the server
probes run with `sh S/run_srv.sh`.

Classification: **VERIFIED** = reproduced by a script, output quoted. **HYPOTHETICAL** = from reading only.
Where a verified mechanism needs a production precondition I could not exercise (live Sysmon, live kernel
audit, a Sigma checkout), the finding says so.

---

## Measured numbers

Python 3.12.3, this container, default `Engine()` (16 built-in rules, no Sigma). Script: `S/bench.py`.

| Measurement | Result |
| --- | --- |
| Mixed 100k stream (20% creates with command lines, 17% exits, 19% network incl. IPv6/public, 19% file, 13% registry, 6% DNS, 3% image load, 3% LSASS query access) | 72,530 / 87,116 / 85,791 events/s over three runs (11.5 to 13.8 us/event), 0 detections |
| Engine state after that stream (tracemalloc) | 4.5 MB current, 4.5 MB peak |
| State sizes after that stream | process tree 20,060 nodes (every create kept, exited or not); `_last_emit` 0; `_chains` 0; `_bursts` 0 |
| The lab's own benchmark (`measure_throughput`) | 171,494 events/s at 5,000 events; 158,422 at 100,000; tree size 500 |
| `scripts/run_detection_lab.py` as shipped | 117,072 events/s on this run; TP 19, FP 0, FN 0, TN 15; 20/20 techniques; latency min 0, median 1, max 4 |
| Process tree full (200,000 nodes, no exit events) | process creates drop from 61,225/s to **16/s** (63.4 ms each) |
| Process tree full (200,000 nodes, all exited) | **55 creates/s** (18.2 ms each) |
| Memory of a full 200k tree, ~290-char command lines | 158 MB; worst case with 8,192-char command lines is about 1.6 GB |
| 200k events each with a new dedup key (56 h of stream time) | `_last_emit` = 200,000 entries, never pruned; 94 MB with the tree; 7,222 events/s |
| 10,000 live chains in `SuspiciousExecChain` | unrelated events drop to 2,478/s; further tracked spawns 761/s |
| One process writing N "document + suffix" files in under 60 s | 2k: 17,565/s; 5k: 6,395/s; 10k: 2,573/s; 20k: 1,785/s (quadratic) |
| 200k processes each writing one `README.txt` | `MassFileEncryption._bursts` = 200,000 (cap of 2,000 bypassed) |
| Single adversarial 8,192-char Linux command line | 80 to 109 ms for one event |
| Sigma value with 4 wildcards vs a 2,000-char command line | 5.9 s for one rule on one event; a 6-wildcard value vs 500 chars took 22 s |

---

## Findings

### D-01 (P0, VERIFIED) One over-long field makes a rule raise, and the agent's telemetry wedges on that record forever

- File: `packages/detect/src/sentinel_detect/rules.py:153-173` (`Rule._detect`), every built-in rule that puts a
  raw field into `explanation`, `summary` or `dedup_key`; `engine.py:41` (`Engine.feed`, no guard around
  `rule.observe`); `packages/agent/src/sentinel_agent/cli.py:257-269` (`_telemetry_step`).
- Mechanism: `Detection` limits `explanation` to 8,000 chars, `summary` to 1,000 and `dedup_key` to 512
  (`sentinel_core/telemetry.py:109-124`). The collectors cap `command_line` at 8,192 and paths at 1,024. Built-in
  rules interpolate those fields unclipped, so a matching event with a long field raises
  `pydantic.ValidationError` inside `Engine.feed`. `SigmaRuleSet` clips (`sigma.py:570`) and catches; the
  built-in rules do neither. The exception leaves `run_cycle`, `_telemetry_step` only catches `CollectorError`,
  the cursor is not committed, and the next cycle re-reads the same record and fails again.
- Evidence (`S/poison.py`):
  ```
  vssadmin delete shadows + 8k padding        -> ValidationError: explanation: String should have at most 8000 characters
  mimikatz sekurlsa + padding                 -> ValidationError: explanation ...
  certutil -urlcache http + padding           -> ValidationError: explanation ...
  Word -> powershell -enc <8k payload>        -> ValidationError: explanation ...
  schtasks /create /tr Public + padding       -> ValidationError: explanation ...
  autorun write, registry path 600 chars      -> ValidationError: dedup_key: String should have at most 512 characters
  linux exec from deep /tmp path (600 chars)  -> ValidationError: dedup_key ...
  linux reverse shell + padding               -> ValidationError: explanation ...
  linux cron file with 600-char path          -> ValidationError: dedup_key ...
  remote thread, target image 600 chars       -> ValidationError: dedup_key ...
  == end to end through SysmonCollector + run_cycle
  cycle 1..4: raised ValidationError; cursor=None; shipped so far=[]
  ```
  In the end-to-end run, a later Word-to-PowerShell record in the same batch was never analysed.
- Impact: the attacker's own malicious command, padded to about 8 KB, both suppresses its detection and blinds
  the sensor to everything after it. The cursor is on disk, so a restart does not clear it. An ordinary long
  `powershell -enc` payload launched from Office triggers it without intent. With `poll_interval_seconds` >= 15
  the same exception would also stop the loop reaching `next_job`; at the default 5 s, scans still run.
- Fix: clip every interpolated field in `_detect` (`summary[:1000]`, `explanation[:8000]`, hash or clip
  `dedup_key`). Wrap each `rule.observe` in `Engine.feed` in `try/except` with a counter and log. In
  `_telemetry_step`, never let one record block the cursor: feed per event and skip the failing one.

### D-02 (P1, VERIFIED) A failed POST loses that cycle's detections permanently

- File: `packages/agent/src/sentinel_agent/telemetry/pump.py:22-28` (`run_cycle`); `engine.py:49` (dedup
  recorded at emit time); `transport.py:85-89` (`retries=1`); `cli.py:264-265`.
- Mechanism: detections are marked in `_last_emit` when produced. If `send_detections` raises, the cursor is
  correctly not committed and the events are re-read, but the long-lived engine throttles the same dedup keys
  for an hour and the chain rule already has `fired=True`. The second cycle succeeds with zero detections and
  commits the cursor.
- Evidence (`S/pump.py` section 1):
  ```
  cycle 1: FAILED (server unreachable); cursor=None (not advanced)
  cycle 2: ok, detections produced=0 shipped_total=0 cursor=13
  -> detections ever shipped: [] (3 were produced in cycle 1, incl. CRITICAL chain)
  ```
- Impact: any server restart, timeout or 5xx during a cycle silently drops every detection from that cycle,
  including CRITICAL ones. The staged-cursor design gives the appearance of at-least-once delivery without it.
- Fix: keep an outbox of unshipped detections on the agent (in memory at minimum, on disk ideally) and retry
  it before reading new events; or only record `_last_emit` after a confirmed send.

### D-03 (P1, VERIFIED) Process tree eviction is O(n) per insert once full: creates fall to 16 to 55 per second

- File: `packages/detect/src/sentinel_detect/process_tree.py:97-111` (`_evict_if_needed`), line 102
  `for guid in list(self._nodes)`.
- Mechanism: exited nodes are kept until the tree holds 200,000. From then on every insert copies all 200,000
  keys and scans from the oldest for an exited node. This is the steady state of any long-running agent, not
  an edge case. The Linux collector never emits `process_exit` (`S/pump.py` section 8), so on Linux, and on
  Windows when Sysmon event 5 is not logged, the scan finds nothing and falls to the second pass every time.
- Evidence (`S/growth.py` A, A2): 61,225 creates/s while filling; 16/s (63.4 ms each) once full with no exits;
  55/s (18.2 ms each) once full with every node exited.
- Impact: after about 200k process starts (days on a workstation, hours on a build host), a 2,000-event batch
  with 20% creates takes roughly 25 s of engine time per 15 s cycle. The sensor falls behind without limit and
  the single-threaded loop delays scan jobs.
- Fix: keep a separate FIFO of exited GUIDs and pop from it (O(1)); evict in batches (for example 5% at a
  time); age out exited nodes by stream time instead of waiting for the cap.

### D-04 (P1, VERIFIED) A dismissed detection swallows all future occurrences that share its dedup key

- File: `packages/server/src/sentinel_server/api/agent.py:171-177` (`ingest_detections`, existing-row branch).
  Stable keys: `rules_linux.py:118` (`linux.exec.from_tmp:{image}`), `rules_linux.py:202`
  (`linux.persist.startup_location:{file_path}`), `rules_tradecraft.py:240` (`persist.wmi_subscription:{name}`).
- Mechanism: the upsert bumps `count` and replaces evidence but never changes `status` and only notifies on
  insert. Most keys include a process GUID, but the three above are stable for the life of the machine.
- Evidence (`sh S/run_srv.sh`, test 3): bash writes `/root/.ssh/authorized_keys`, the user dismisses it, six
  months later `/tmp/.x/implant` writes the same file:
  ```
  default list total=0, status=dismissed, count=2, last_ts=2026-07-01, notifications before=1 after=1
  ```
- Impact: one triage click creates a permanent, invisible blind spot for that path, image or WMI consumer
  name. The older alert path reopens resolved alerts on new activity (`phases/detection.py:557-561`); this path
  does not.
- Fix: on a repeat whose `last_ts` is later than the stored one, reopen `dismissed` rows (or insert a new row
  after a quiet period) and notify again. Give the stable-key rules a time bucket in the key.

### D-05 (P1, VERIFIED on crafted records; not run on a live kernel) Linux lineage breaks at every fork without exec

- File: `packages/agent/src/sentinel_agent/telemetry/auditd.py:226-229` (`events_from_group`), `:73-74`
  (`AuditState.identity`); `rules_linux.py:131-136` (`LinuxWebServerShell`).
- Mechanism: identities and images are recorded only on `execve`. `scripts/linux/sentinel-audit.rules` audits
  `execve`, `connect` and file watches, not `fork`/`clone`. nginx workers, Apache prefork children, php-fpm pool
  workers and gunicorn workers are forks, so their PIDs have no image and `parent_image` is `None`.
- Evidence (`S/pump.py` section 6):
  ```
  shell exec'd by the pid that exec'd nginx (master): parent_image='/usr/sbin/nginx' -> ['linux.exec.web_server_shell']
  shell exec'd by a forked worker pid 101:           parent_image=None parent_guid='lx:101:0' -> []
  ```
  Also `php-fpm8.2` (the real Debian/Ubuntu binary name) is not in `_WEB_SERVERS` (`S/variations.py` section 7).
- Impact: the web-shell rule fires only when the master process itself execs the shell, which real servers do
  not do. The corpus scenario passes because it sets `parent_image` by hand. The docs state the Linux path has
  not been run on a live machine; this is the concrete consequence. The same gap applies after any agent
  restart, because `AuditState` is in memory only.
- Fix: audit `clone`/`fork`/`vfork` exits (child PID is the return value) and inherit the parent's identity and
  image; or resolve `ppid` from `/proc` at collection time; match web servers by prefix (`php-fpm*`).

### D-06 (P1 when Sigma import is enabled, VERIFIED mechanism; Sigma is off by default) Wildcard values compile to nested `.*` with polynomial backtracking

- File: `packages/detect/src/sentinel_detect/sigma.py:170-171` (`_unescape`), `:187-194` (`_string_test`),
  `:216-227` (`|re`).
- Mechanism: each `*` becomes `.*` under `re.DOTALL` and is run with `search`. A value with k wildcards costs
  about O(n^k) on a non-matching string. The module docstring warns only about a rule's own regular
  expressions and trusting the rule source; here the rule is benign and the command line is the attacker's.
- Evidence (`S/sigma_t.py` section 3):
  ```
  value '*\\*\\*\\*\\*.zzz'       vs  500 chars:    6.4 ms
                                   vs 1000 chars:  183.2 ms
                                   vs 2000 chars: 5932.3 ms
  value '* -e* * -n* * -w* *x'    vs  500 chars: 22148.7 ms
  |re '(\w+\s?)+\.ps1$'           vs   27 chars:  8064 ms
  ```
- Impact: one crafted 8 KB command line can hold the single-threaded agent loop for minutes to hours per
  event. I did not have a SigmaHQ checkout to count how many shipped rules have three or more wildcards in one
  value; path-shaped values of that form are common in that rule set.
- Fix: compile wildcard values to a linear matcher (split on `*`, then successive `str.find`), which needs no
  regex. For `|re`, reject nested quantifiers or run with a per-event time budget and disable the offending rule.

### D-07 (P2, VERIFIED) A single bad timestamp expires, pins or falsely completes rule state

- File: `rules.py:378-381` (`SuspiciousExecChain._expire`); `rules_tradecraft.py:468-470`
  (`MassFileEncryption.observe` pruning); `engine.py:60-64` (`_throttled`).
- Evidence (`S/order.py` section 2):
  ```
  2a one far-future event between stage 2 and 3 -> chain rule: False | chains left: 0
  2c spawn stamped +10y; net+tamper arrive 30 days later (window is 10 min): [..., 'intrusion.suspicious_exec_chain']
  2d defense-tamper at +10y then same key 40 days later: second [] (throttled forever)
  2e one bad-clock write, then 1 file every 6h for 6 days -> ['impact.mass_file_encryption'] "wrote 20 files ending in .enc in 1s"
  ```
- Impact: any forward clock step over 10 minutes (VM resume, NTP correction, one corrupt record) discards
  every in-flight chain. A future-stamped spawn never expires. A future-stamped head entry stops the file-burst
  deque from pruning, so 20 files over six days become a CRITICAL "20 files in 1s". A far-past timestamp is
  harmless (2b).
- Fix: track a monotonic high-water mark and reject or clamp events more than a tolerance ahead of it; prune
  the burst deque by scanning rather than assuming the head is the oldest; expire `_last_emit` entries.

### D-08 (P2, VERIFIED) `MassFileEncryption` raises CRITICAL on ordinary tool output

- File: `rules_tradecraft.py:391-415` (`_DOCUMENT_EXTENSIONS`, `_BENIGN_SUFFIXES`, `encrypted_suffix`).
- Evidence (`S/variations.py` section 6; each is one process, 30 files in 30 s):
  ```
  Unity editor: Script{i}.cs.meta                       -> fires
  webpack/node brotli: chunk{i}.js.br                   -> fires
  7z extracting docx: ...\word\_rels\document.xml.rels  -> fires
  gpg batch encrypt: f{i}.pdf.gpg                       -> fires
  image tool: p{i}.jpg.webp                             -> fires
  linux rsync temp: .f{i}.csv.Ab3xQ9                    -> fires
  linux logrotate-ish: db{i}.sql.1                      -> fires
  ransomware replaces extension report{i}.locked        -> silent   (documented limit)
  ransomware random ext per file                        -> silent
  ```
- Impact: the document-extension list includes source and data types (`cs`, `js`, `ts`, `py`, `json`, `xml`,
  `sql`, `c`, `h`), so developer and backup tooling trips the highest-severity rule. The rule text does name
  archive and conversion tools as known causes; the breadth is what is new here.
- Fix: restrict the second-to-last extension to real document types; extend the benign suffix list (`meta`,
  `br`, `rels`, `gpg`, `webp`, digits); require that originals are also deleted or renamed in the same window.

### D-09 (P2, VERIFIED) CPU-exhaustion paths reachable from ordinary or hostile streams

- File and evidence:
  - `rules_tradecraft.py:476` `Counter(...)` over the whole deque on every event once 20 hits exist and the
    shared-suffix test fails. `S/growth2.py`: 20,000 writes by one process take 11.2 s (1,785 events/s). The
    deque itself is unbounded within the 60 s window.
  - `rules.py:308` `_expire` scans all chains on every event; `rules.py:383-386` `_bound` does an O(n) `min`
    per insert at the cap. `S/growth.py` C: 2,478 events/s with 10,000 live chains, 761/s for further spawns.
    Creating 10,000 tracked chains needs 10,000 interpreter spawns from an Office app, LOLBin or temp path
    within 10 minutes.
  - `rules_linux.py:53-60` `_REVERSE_SHELL` has two `.*` alternatives under `DOTALL`. `S/variations.py`
    section 8: 80 to 109 ms for one 8,192-char command line. 2,000 such execs cost about 3.5 minutes.
- Impact: a local user can slow the sensor to tens of events per second with cheap process or file activity.
  Events are not lost (the cursor waits), but detection lags without limit.
- Fix: cap the burst deque and maintain suffix counts incrementally; keep chains in a time-ordered structure
  and expire from the front; bound the `.*` spans in the Linux patterns (`[^|;&]{0,400}`).

### D-10 (P2, VERIFIED) Unbounded or weakly bounded memory

- `engine.py:34,49`: `_last_emit` grows by one entry per distinct dedup key and is never pruned. `S/growth.py`
  B: 200,000 entries after 200,000 detections. Most keys contain a process GUID, so this is one entry per
  detection for the life of the agent.
- `rules_tradecraft.py:462-465`: a process that writes only a ransom-note-like name (`README.txt` matches
  `_RANSOM_NOTE`) gets a `_WriteBurst` and returns before `_bound()`. `S/growth.py` D: 200,000 entries against
  a cap of 2,000. They are removed on process exit, which Linux never reports.
- `process_tree.py:58`: the bound is 200,000 nodes, not bytes. `S/growth.py` A3: 158 MB with 290-char command
  lines; up to about 1.6 GB with 8 KB command lines.
- Fix: drop `_last_emit` entries older than `dedup_window`; call `_bound()` on the note path; store a clipped
  command line in the tree or lower the node cap.

### D-11 (P2, VERIFIED) Engine state is memory-only: a restart drops in-flight chains and can re-report old detections

- File: `cli.py:321` (engine built once per process); no persistence anywhere in `sentinel_detect`.
- Evidence (`S/pump.py` section 2): spawn and network before a restart, tamper after it gives
  `['defense.security_tooling_disabled', 'exec.office_spawns_interpreter']`, no chain. `S/order.py` 3e: a fresh
  engine re-reading the same events emits the same detections again, and the server then increments `count`.
- Impact: restarting the agent (or crashing it) inside the 10-minute window defeats the correlation rule.
  Lesson 16 documents why the engine outlives the loop, but not this. If the state file is lost or the log is
  cleared, the 7-day first-run window is replayed and week-old detections arrive as new counts.
- Fix: on start, replay a look-back window from before the cursor to rebuild the tree and chains with emission
  suppressed; or persist the tree and chain state periodically.

### D-12 (P2, VERIFIED) Detection ingestion is not idempotent, truncates silently, and stores unbounded evidence

- File: `packages/server/src/sentinel_server/api/agent.py:158-196`; `MAX_DETECTIONS_PER_POST = 500` at `:34`.
- Evidence (`sh S/run_srv.sh`):
  ```
  [1] identical POST twice -> rows: 1 count: 2 (one occurrence happened)
  [2] posted 620 detections in one request -> HTTP 204, stored 500
  [4] one detection, 280 evidence events, body 29.3 MB -> HTTP 204; detail response 29.2 MB
  ```
- Impact: `count` means "times posted", not "times seen". The agent sends every detection of a cycle in one
  request with no chunking, so anything past 500 is dropped with a success status (reachable on a first-run
  backlog with Sigma `medium` rules). `Detection.events`, `process_tree` and `TelemetryEvent.details` have no
  length limits, so one row can hold the full 32 MB agent body and the detail endpoint returns it whole.
  Evidence is also stored without the `redact()` pass that log events get (`services/ingest.py:144,148`);
  command lines routinely carry credentials. That last point is from reading only.
- Fix: add an occurrence id (hash of rule, key, `last_ts`) and ignore repeats; return 413 or 422 when over the
  cap and chunk on the agent; add `max_length` to `events` and `process_tree` and a byte cap on `details`;
  redact evidence on ingest.

### D-13 (P2, VERIFIED on crafted records) auditd collector drops events at read boundaries and cannot see modifications

- File: `auditd.py:267-276` (`events_from_records`), `:250-253` (PATH `nametype` filter);
  `collector.py:151-180`.
- Evidence (`S/pump.py` sections 5 and 7):
  ```
  whole group -> process_create "bash -i >& /dev/tcp/..." detections: ['linux.exec.remote_shell']
  split 1|2   -> [] detections: []
  nametype=CREATE: events=['file_write'] detections=['linux.persist.startup_location']
  nametype=NORMAL: events=[] detections=[]
  ```
- Impact: when a journal read ends between the `SYSCALL` and `EXECVE` records of one event, that event is lost
  in both halves; nothing carries partial groups to the next read. Appending to an existing
  `authorized_keys`, `crontab`, `rc.local` or `ld.so.preload` (the usual case) produces `nametype=NORMAL` and
  no event, although the README says "files written to persistence locations".
- Fix: hold back the trailing serial of each read until the next one (or until an `EOE` record); treat a
  `NORMAL` PATH under a `sentinel_persist` key with a write-mode open as a write.

### D-14 (P2, VERIFIED) `LinuxPersistence` trusts by basename, and trusts `crontab` itself

- File: `rules_linux.py:26-30` (`_PACKAGE_MANAGERS`), `:189`.
- Evidence (`S/variations.py` section 7):
  ```
  crontab(1) writes /var/spool/cron/crontabs/root (attacker `crontab -`) -> []
  malware named /tmp/apt writes /etc/cron.d/x                            -> []
  malware named /dev/shm/systemd writes unit                             -> []
  unit drop-in dir ssh.service.d/override.conf                           -> []
  ```
- Impact: `echo '* * * * * ...' | crontab -` is the standard cron persistence and is excluded by design.
  Naming an implant `apt` or `cron` exempts it. The Windows LSASS rule trusts by full path for exactly this
  reason (Lesson 22); the Linux rule does not.
- Fix: match trusted writers by full path under `/usr/bin`, `/usr/sbin`, `/usr/lib`; remove `crontab`,
  `systemctl` and `cron` from the exemption or lower their severity instead of silencing them; cover `*.d/`
  drop-ins.

### D-15 (P2, VERIFIED) Lineage correlation can be evaded or broken by depth, duplicates and ordering

- File: `process_tree.py:116` (`ancestry`, `max_depth=24`); `rules.py:309-315` (chain overwritten on a repeated
  create); `rules.py:316-319` (network stage only if the chain already exists).
- Evidence (`S/order.py`):
  ```
  5  23 nested cmd.exe -> chain fires: True;  24 nested -> False
  3b P's create re-delivered between stage 2 and 3: chain reset, CRITICAL lost
  1a child create + network before the tracked parent's create: no chain
  1d same across two batches (feed_stream sorts only within a batch): no chain
  ```
- Impact: 24 nested shells (a one-line loop) detach the actor from the tracked interpreter. Waiting past the
  10-minute window also evades it, which is a documented design parameter. Out-of-order delivery should not
  happen with Sysmon's oldest-first record order, so 1a and 1d are robustness notes, not live defects.
- Fix: cache each node's nearest tracked ancestor at insert time instead of walking; do not replace an existing
  chain on a duplicate create; back-fill a new chain from recent network and registry events of its subtree.

### D-16 (P2, VERIFIED) Suppression is broader than it reads, and the agent has no way to configure it

- File: `suppression.py:57-64` (`_images` includes every event's `parent_image`), `:41` (`startswith` on a
  prefix), `:71-79` (`_glob`), `:82-93` (default list); `cli.py:230-243` (`_detection_engine` always uses the
  default list).
- Evidence (`S/suppress.py`):
  ```
  2 default suppression: vssadmin delete shadows whose PARENT is under C:\Program Files\Sentinel\ -> suppressed, every rule
  3 path_prefix 'C:\Program Files\Acme' matches C:\Program Files\AcmeEvil\x.exe: True
  4 image='agent.exe' suppresses C:\Users\s\AppData\Local\Temp\agent.exe: True
  4 image='C:\Program Files\Acme\*.exe' matches ...\Acme\sub\deep\x.exe: True   (* crosses separators)
  4 image='C:\Tools [x64]\a.exe' vs the same path: suppressed=False            ([ ] read as a character class)
  6 chain suppressed because winword.exe is the parent in one of its three events
  7 Suppression(image='*', rule_id=None) is accepted
  ```
  `grep` finds no suppression setting in `sentinel_agent/config.py` and no caller that passes a list.
- Impact: the default entry has `rule_id=None`, so anything spawned by a process under the Sentinel folder is
  exempt from every rule. A multi-event detection is suppressed if any one event's image or parent matches.
  Detection texts and the README tell the user to "add a suppression for its path", but the live agent offers
  no mechanism, so the only real suppression today is that default.
- Fix: match on the primary actor only, with parent matching as an explicit opt-in field; require a trailing
  separator on prefixes; make bare-name globs opt-in; escape `[`; scope the default entry to specific rules;
  add a `suppressions` list to agent config.

### D-17 (P2, VERIFIED) False negatives through trivial variation in the built-in rules

- File: `rules.py:35-44` (vocabularies), `rules.py:79-84`; `rules_tradecraft.py:59-61` (`_has_flag`), `:93-100`
  (`_dump_command`), `:253-274` (`_lolbin_hit`); `rules_linux.py:51-52`, `:211-231`.
- Evidence (`S/variations.py`), all silent:
  ```
  Office -> POWERS~1.EXE (8.3 name) / parent WINWOR~1.EXE / renamed copy ps.exe
  Office -> rundll32.exe, regsvr32.exe, msbuild.exe, wmic.exe, bash.exe, python.exe (not in INTERPRETERS)
  certutil -"urlcache" ... (quoted flag), certutil with U+2013 dash, renamed certutil, UNC/WebDAV source
  comsvcs.dll,#24 (ordinal instead of MiniDump); procdump -ma <pid>
  schtasks /Create /XML file; powershell gcim Win32_ShadowCopy | rcim
  C2 via an internal proxy (10.0.0.8:3128) -> no chain; direction='Outbound' (capitalised) -> no chain
  LSASS: 0x40 PROCESS_DUP_HANDLE only; taskmgr.exe and WerFault.exe are trusted readers
  Linux: curl | /bin/sh, curl | python3, bash <(curl ...), iptables --flush, setenforce Permissive,
         service auditd stop, pkill auditd
  ```
- Impact: each rule is evaded by its first-page variation. `OriginalFileName` is collected
  (`sysmon.py:107`) but no built-in rule uses it, so renamed binaries pass. The proxy case matters most for the
  flagship chain rule: on any network with an egress proxy, stage 2 never matches.
- Fix: match on `OriginalFileName` as well as basename; treat LOLBins as interpreters for the Office rule;
  strip quotes and normalise dash characters before flag tests; accept DNS queries or proxy connections from
  the lineage as the network stage; widen the Linux patterns.

### D-18 (P2, VERIFIED) False positives on ordinary activity in the built-in rules

- Evidence (`S/variations.py`), all fire:
  ```
  installer run from Downloads writes HKCU ...\Run           -> persist.autorun_registry (every per-user installer)
  ...\CurrentVersion\RunNotification (substring of the marker) -> persist.autorun_registry
  findstr /s sekurlsa C:\rules\*.yml                          -> cred.lsass_access (HIGH confidence; any image)
  wbadmin delete backup -keepVersions:3; vssadmin delete shadows /oldest -> impact.recovery_inhibited
  schtasks /create ... /tr "%ProgramData%\Acme\backup.cmd"    -> persist.scheduled_task
  rundll32 "...\AppData\Local\Temp\MSI1A2B.tmp",zzzzInvoke... -> exec.lolbin_abuse (standard MSI custom action)
  certutil -decode cert.b64 cert.cer                          -> exec.lolbin_abuse
  chrome.exe opens LSASS 0x1010                               -> cred.lsass_access
  Defender flag set with Details 'QWORD (...)', 'Binary Data', '(Empty)' -> defense tamper (value unknown = disabled)
  bash -c 'grep -r "systemctl stop auditd" /etc'              -> linux.defense.tamper
  sh -c "git commit -m 'history -c fix'"                      -> linux.defense.tamper (Lesson 26's case, one shell deeper)
  systemctl disable apt-daily.timer ufw-helper                -> linux.defense.tamper
  vim swap file /etc/cron.d/.x.swp; dockerd writing a unit    -> linux.persist.startup_location
  curl ... https://sh.rustup.rs | sh                          -> linux.exec.remote_shell (acknowledged in the rule text)
  ```
- File: `rules.py:88-99`, `:123-130`; `rules_tradecraft.py:93-100`, `:339-360`, `:253-274`;
  `rules_linux.py:211-249`.
- Impact: the 100% precision figure reflects 15 benign scenarios written beside the rules; these ordinary
  cases are outside it. Combined with D-16 there is no way to silence them on a live agent.
- Fix: anchor the autorun markers to a path segment; restrict `_dump_command` to the programs that can dump;
  require a value for Defender flags or lower confidence when it is missing; apply the "which program can do
  this" test of Lesson 26 to the inner command of `sh -c`, not the shell.

### D-19 (P2, VERIFIED) Sigma importer accepts rules that can never match, mostly on Linux

- File: `sigma.py:122-141` (`FIELDS` is one table for both products), `:432-435`, `:445-447`, `:219`, `:295-297`.
- Evidence (`S/sigma_t.py`):
  ```
  Windows: FIELDS never populated from any mapped Sysmon event: []          (sound)
  Linux: fields the auditd collector populates: CommandLine, CurrentDirectory, DestinationIp, DestinationPort,
         Image, ImageLoaded, Initiated, ParentProcessId, ProcessId, SourceImage, TargetFilename, User
  Linux rule `User: root` imports=True; event.user='uid=0'; matches a root exec: False
  Linux rules on ParentCommandLine and DestinationHostname import
  a rule with no `product` imports for linux even when Windows-shaped
  |re 'Invoke-Mimikatz' matches 'invoke-mimikatz' (Sigma regex is case-sensitive unless |i)
  |exists: 'false' (string) behaves as true
  rule written with HKCU\ vs Sysmon's HKU\<SID>\: False
  registry_event rules import although only Sysmon id 13 is collected (12 and 14 are not)
  ```
- Impact: on Linux this is the exact failure the module says it avoids ("a rule that can never fire and a
  coverage number that lies"). `User` is the worst case because the value is present but in a different
  vocabulary (`uid=0` vs `root`). On Windows the importer is strict and I found no silently dead field.
- Fix: per-product field tables; map uid to a user name (or skip `User` on Linux); require an explicit product
  or a product-neutral category; default `|re` to case-sensitive; translate `HKCU\` to `HKU\*\`.

### D-20 (P2, HYPOTHETICAL in effect; arithmetic verified) Collector throughput ceiling and silent lag

- File: `checks/windows/eventlogs.py:28-29,39-51` (`MAX_EVENTS = 2000`, 7-day first-run window, `-Oldest`);
  `cli.py:334` (at most one read per 15 s); `collector.py:41-47` (`journalctl -n 20000`).
- Sysmon events are not dropped at the batch limit: reads are oldest-first and the cursor is the highest record
  id read, so the remainder is read next cycle. That part is sound. The ceiling is 2,000 / 15 s = 133 events/s;
  a host above that (image-load or file-create logging enabled) falls behind without limit and nothing reports
  the lag. A first run on a log holding 1,000,000 records from the last 7 days takes about 2.1 h to drain
  (`S/pump.py` section 3), during which detections are up to 7 days stale and are notified as new.
- `journalctl -n 20000 --after-cursor`: whether `-n` keeps the oldest or the newest 20,000 entries depends on
  the systemd version. If newest, entries between the cursor and the kept window are skipped silently. No
  journal exists in this container (systemd 255 is installed), so I could not test it.
- Fix: loop within a cycle until a short batch is returned; log and expose lag (newest record id minus
  cursor); shorten the first-run window for telemetry to minutes, as the auditd collector already does; use
  `--after-cursor` without `-n` and bound by bytes, or verify continuity.

### D-21 (P2, VERIFIED) The lab's latency and throughput numbers do not measure what the docs say

- File: `packages/detect/src/sentinel_detect/lab.py:117-121` (latency), `:140-166` (`measure_throughput`),
  `:105-134` (`score`).
- Evidence (`S/lab_t.py`, `S/bench.py`):
  ```
  inter-event gaps in the corpus: {0.2 s: 131, 1.0 s: 55}
  latency reported: min 0, median 1, max 4; same corpus with gaps stretched x60: median 60, max 60
  throughput stream: 5000 events, 500 GUIDs, no command lines, private IPs only, one constant file path
  rules that fired on malicious scenarios beyond expected_rules (not scored): 4 instances
  one benign scenario with 50 false detections: precision 0.95 (counts scenarios, not alerts)
  ```
- Impact: "detection latency" is the index of the firing event times the `StreamBuilder` step; the engine
  fires synchronously, and real latency is the 15 s poll plus any backlog (D-20), which the lab does not
  model. The benchmark stream never reaches a regex, an ancestry walk past one hop, or eviction: 171k events/s
  there against 73k to 87k on a mixed stream and 16 to 55 creates/s in steady state (D-03). Lesson 20 calls it
  an answer to "can this keep pace with a busy host?"; it cannot support that. The Lesson 19 sample output
  (TP 14, TN 11, 14/14) is stale against the current corpus (TP 19, TN 15, 20/20).
- Documented limitation, not a defect: the corpus is written by the rule author from the rules (Lessons 18 and
  24 say so), so 100%/100% is a regression check. Every rule id has a malicious scenario expecting it.
- Unverified claims: "about 1,000 events per second with the `high` Sigma set", "1,694 of 2,427 rules import",
  "371/371" and "27 of 377" need a SigmaHQ checkout, which was not available.
- Fix: drop or rename the latency metric, or measure it through the collector with poll timing; benchmark on a
  recorded or mixed stream including a full tree; report alert-level false positives per scenario.

### D-22 (P3, VERIFIED) `Engine(tree=...)` ignores an empty tree

- File: `engine.py:30`, `self.tree = tree or ProcessTree()`. `ProcessTree` defines `__len__`, so a new tree is
  falsy. `S/growth2.py` F: `Engine(tree=ProcessTree(max_nodes=10)).tree.max_nodes` is 200000.
- Impact: a custom `max_nodes` can never be set through the constructor; tests that pass a small tree are
  silently testing the default. Fix: `tree if tree is not None else ProcessTree()`.

### D-23 (P3, VERIFIED) Server ingestion edge cases

- File: `api/agent.py:167-177`, `:183`.
- Evidence (`sh S/run_srv.sh`):
  ```
  [5] naive timestamps: first post 204, repeat: unhandled TypeError (can't compare offset-naive and offset-aware) -> 500
  [5] far-future last_ts accepted; sorts first in the list; agent-supplied host 'DOMAIN-CONTROLLER-01' stored as given
  [6] 40 concurrent posts, same new key -> 36 x 204, 4 x IntegrityError; rows=1 count=16 (lost updates)
  ```
- Impact: low. One agent posts sequentially per device, so the race needs two agents on one token. A naive
  timestamp only arises from hand-built streams. Host and timestamps are trusted from the device.
- Fix: normalise to aware UTC in the model; use an atomic `count = count + 1` upsert
  (`on_conflict_do_update`), as `_store_events` already does for log events; clamp timestamps to server time
  plus a tolerance; store `device.hostname` alongside the claimed host.

### D-24 (P3, VERIFIED) PID and GUID handling at the edges

- `auditd.py:73-84`: no exit tracking, so a new process that reuses a PID without exec inherits the old
  identity. `S/pump.py` section 8: python3 gets `lx:500:1`; a later connect by `/usr/bin/other` on PID 500 is
  also `lx:500:1`. All processes never seen exec'ing share `lx:<pid>:0` across time.
- `process_tree.py:90-95`: a duplicate create after an exit replaces the node with `exited=False`
  (`S/order.py` section 4), so it is never evicted in the first pass.
- Windows GUID keying itself is sound: no rule or tree path keys on PID.

### D-25 (P3, VERIFIED) LSASS trust list details

- `rules_tradecraft.py:76-90`: `C:\ProgramData\Microsoft\Windows Defender\evil.exe` is trusted by prefix;
  `Taskmgr.exe` and `WerFault.exe` are trusted although both are used to dump LSASS; `svchost.exe` under
  `D:\Windows` or `SysWOW64` is not trusted (false positive on non-C: installs). A missing `GrantedAccess`
  fires, which is the safe direction.

---

## Verified as sound

- **YAML and rule loading**: `yaml.safe_load_all`, 256 KB file cap, 2,000-char regex cap. Unknown modifiers
  (`base64`, `base64offset`, `utf16le`, `wide`, `fieldref`, `expand`), unknown fields, aggregations, dangling or
  mistyped conditions and unknown selections are all skipped with a reason, not half-evaluated. `1 of`,
  `all of`, `not`, upper-case keywords, `windash`, `contains|all` and the `\\` escape behave correctly. Every
  entry in `FIELDS` is populated by at least one mapped Sysmon event.
- **Name and path normalisation**: image matching is case-insensitive and slash-insensitive
  (`PowerShell.EXE`, forward slashes). Registry rules match `HKLM\`, `HKEY_LOCAL_MACHINE\`,
  `\REGISTRY\MACHINE\`, lower case and forward slashes alike. `DWORD (0x00000000)` is parsed and does not fire.
- **External-IP logic**: public IPv4 and IPv6 true; RFC 1918, CGNAT, documentation ranges, ULA, link-local
  with zone id, 6to4, bracketed and malformed values false; IPv4-mapped IPv6 follows the embedded address.
- **Tree and ordering**: keyed by GUID throughout; `ancestry` is cycle-safe and depth-bounded; a child created
  before its parent resolves once the parent arrives; `feed_stream` sorts within a batch; a chain survives its
  parent exiting; the 10-minute window is enforced; a far-past timestamp does no harm.
- **Duplicates**: the same events delivered twice to one engine do not produce duplicate detections (1 h
  dedup), including a completed chain re-delivered.
- **Sysmon cursor**: oldest-first reads, cursor at the highest record id, nothing dropped at the 2,000 limit,
  log-clear detection re-reads the window, cursor staged and committed only after a clean cycle. Timestamps
  are UTC; 7-digit fractional seconds parse; naive values are taken as UTC.
- **Bounds that hold**: chains capped at 10,000; bursts capped at 2,000 on the suffix path; tree capped at
  200,000 nodes; `AuditState` capped at 50,000 PIDs.
- **Server**: payloads are validated (422 for bad `rule_id`, severity, over-long `dedup_key` or `explanation`,
  too many `process_guids`); no token gives 401; rows are keyed per device; the agent body cap is 32 MB.
- **Older log path (read, not exercised)**: log events are idempotent on `(device, source, record_id)` via
  `on_conflict_do_nothing`, redacted, size-capped and count-limited with an explicit 422; each detection step
  runs in a savepoint so one failing rule does not abort ingestion; resolved alerts reopen on new activity;
  bursts and clusters are recomputed from stored rows, so re-ingestion and overlapping batches do not
  double-count. I found no defect there by reading.

## Not done

- No live Sysmon, live kernel audit or journald was available; D-05, D-13 and D-20 rest on crafted records
  and code reading as marked.
- No SigmaHQ checkout: the Sigma import counts, regression rate and the 1,000 events/s figure are unchecked.
- The existing test suite was not run.
