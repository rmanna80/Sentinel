# Sentinel audit: data integrity, audit log, AI assistant, scoring and vulnerability matching

Scope: `packages/server/src/sentinel_server` (paths below are relative to it). Repository was read only.
All scripts and their captured output are in
`data_ai/` (`<name>.py` and `<name>.out`).
Run with `cd /home/claude/sentinel && .venv/bin/python <script>`.

Evidence classes: **VERIFIED** = reproduced by a script here, or an unambiguous code reading with an exact failing
input. **HYPOTHETICAL** = mechanism read in code, effect not reproduced. Limits the docs already state are marked
"documented limitation" and are not counted as defects.

Environment notes: Python 3.12, SQLite via pysqlite in legacy transaction mode (`isolation_level=''`), no OS keyring
in this sandbox, so the audit signing key lived in `secrets.json` in the data folder (the documented fallback).
No network: nothing was checked against live OSV/NVD/MSRC/Ollama.

---

## Summary table

| ID | Pri | Class | Where | One line |
| --- | --- | --- | --- | --- |
| DA-01 | P1 | VERIFIED | audit.py:86, 91-105, 119, 162 | Server signs any unsigned head; rebuilt chain plus deleted signatures verifies |
| DA-02 | P1 | VERIFIED | audit.py:71-78 | Setting `seq=NULL` makes the server re-chain and re-sign edited, deleted or forged rows |
| DA-03 | P2 | VERIFIED | services/scoring.py:92-103 | Score 100 / complete while no software was ever vulnerability-matched |
| DA-04 | P2 | VERIFIED | services/scoring.py:82-89 | Failed scans ignored and no age limit: a 400-day-old scan still yields a "complete" 100 |
| DA-05 | P2 | VERIFIED (code) | integrations/nvd.py:272-276 | Exact-version CPE entries make older unpatched versions "not affected" |
| DA-06 | P2 | VERIFIED | services/assistant_tools.py:633-651, 674-703 | Citation "valid" means "exists somewhere"; a false all-clear with real ids passes |
| DA-07 | P2 | HYPOTHETICAL | phases/assistant.py:49-56, 293-354 | No context budget (480k chars possible vs 8192 tokens) and no overall deadline |
| DA-08 | P2 | VERIFIED | services/scoring.py:56-66; api/dashboard.py:78-79 | Every open finding loaded as ORM objects several times per page |
| DA-09 | P2 | VERIFIED | services/ingest.py:138-205 | Two SQL statements per event / package inside one write transaction |
| DA-10 | P2 | VERIFIED | phases/logs.py:283-305 (only retention) | Only log events and metrics are ever pruned; evidence and 15 other tables grow forever |
| DA-11 | P2 | mechanism VERIFIED, exposure HYPOTHETICAL | migrations/versions/0003:28-98 | Repair is table-level and not atomic: column drift and missing indexes pass silently |
| DA-12 | P3 | VERIFIED (reading) | services/vuln_matcher.py:778-797 | Unchanged inventory is never re-matched against OSV/NVD without a new scan |
| DA-13 | P3 | VERIFIED / HYPOTHETICAL | services/app_settings.py:59-66; api/agent.py:73-98 | Read-modify-write without a transaction: lost settings update; claim/expire races |
| DA-14 | P3 | VERIFIED | integrations/nvd.py:126-169 | Generic version compare: epochs, semver tags, build metadata, wildcards, non-transitive |
| DA-15 | P3 | VERIFIED | models.py:313-318, 181-186, 114-127 | Missing indexes for global log order, severity filter, latest-scan lookup |
| DA-16 | P3 | VERIFIED | services/assistant_tools.py:43, 586-596; phases/assistant.py:117-147 | Tool result truncated at the tool's own maximum; URL with a tab passes the check then crashes |
| DA-17 | P3 | VERIFIED | audit.py:117-129; api/admin.py:41-49 | Verify is O(n) ORM load on a GET that also writes (1.25-1.35 s at 50k) |
| DA-18 | P3 | VERIFIED | services/scoring.py:82-89 | A queued scan cancelled before it ran turns a good score into Incomplete |
| DA-19 | P3 | VERIFIED (reading) | services/vuln_matcher.py:893-896 | OSV match whose detail record returns 404 is dropped without a finding |
| DA-20 | P3 | VERIFIED | audit.py:79-86; db.py:34 | Seal and sign are separate commits; backup can capture an unsigned head |

No P0 was found in this area.

---

## Measured numbers

Seeded database (built with the real migrations and the real connection pragmas), 208 MB:
findings 50,000 (15,221 open) · log_events 300,000 · scans 2,000 · check_runs 60,000 · finding_observations 100,000 ·
audit_log 50,000 · alerts 5,000 · metric_samples 100,000. Best of 2-3 runs, in process (no HTTP), two runs of the
script gave the ranges shown. Script: `seed_bench.py`, output `seed_bench.out`.

| Operation | Time | Plan / note |
| --- | --- | --- |
| `GET /api/findings` default (open, sort severity, limit 100) | 16 ms | `SCAN findings` + temp B-tree for ORDER BY |
| `GET /api/findings?status=all&q=libfoo12` | 73 ms | `SCAN findings` (leading-wildcard LIKE) |
| `GET /api/findings` offset=10000 | 89 ms | |
| `GET /api/dashboard/overview` | 1,165-1,381 ms | ORM-loads all open findings 3 times |
| `GET /api/devices` (2 devices) | 373 ms | `device_posture` per device |
| `scoring.device_posture(dev1)` | 229-409 ms | same counts by SQL `GROUP BY`: 13.5 ms |
| `GET /api/logs` default | 79 ms | `SCAN log_events` + temp B-tree |
| `GET /api/logs?q=user17` | 458-699 ms | full scan, 4 LIKE columns |
| `GET /api/logs?severity=high` | 69 ms | `SCAN log_events` |
| `GET /api/logs/stats?days=7` / `days=60` | 516-555 ms / 887-965 ms | 5 aggregate passes |
| assistant tool `search_logs` | 510-524 ms | full scan |
| assistant tool `get_overview` | 806-1,039 ms | posture per device plus fleet |
| `audit.verify_chain` (50k entries) | 1,252-1,355 ms | ORM load of every row |
| `audit.verify_signatures` | 1.7 ms | |
| `audit.seal()` nothing pending | 0.5 ms | uses the unique index on `seq` |
| `GET /api/audit?action=finding` | 7.9 ms | |

Ingest and concurrency (`ingest_conc.py`, `ingest_conc.out`):

| Operation | Time | SQL statements |
| --- | --- | --- |
| `_store_software`, 3,000 packages, first time | 1.1-2.4 s | 6,003 |
| `_store_software`, same 3,000 again | 1.1-1.3 s | 6,003 |
| `_store_events`, 5,000 events (the per-result maximum) | 2.9-5.5 s | 10,002 |
| retention, nothing to delete | 23 ms | 5 |
| retention deleting 147,534 events + 56,801 metrics | 1.2 s | 8 |
| writer blocked behind a 3 s write transaction | waited 2.9 s, succeeded | |
| hot backup of the 208 MB database during continuous writes | 0.8 s, `integrity_check=ok` | |

---

## Findings

### DA-01 (P1, VERIFIED) The server signs whatever head it finds, so a rebuilt chain verifies

- **Where:** `audit.py:86` (`seal` always calls `_sign_head`), `audit.py:91-105` (`_sign_head` signs when no row exists
  for that `seq`), `audit.py:119` and `audit.py:162` (`verify_chain` and `verify_signatures` both call `seal` first),
  `api/admin.py:41-49` (`GET /api/audit/verify`, `verify_audit` at :42), `cli.py:191-205`.
- **Claim being tested:** docs/security-model.md, Audit log row: "a chain rebuilt by someone who can write the
  database file is detected."
- **Evidence:** `audit_attacks.py`, case A. Attacker has the database file and no key. Using only `sqlite3`:
  change entry 2 (`actor` to `user:mallory`, detail `to` to `resolved`), recompute every hash with the public
  algorithm in `audit_verify.entry_digest`, `DELETE FROM audit_signatures`. Then run the product's own verification:

  ```
  [A baseline] chain_intact=True sig_state=ok signed_through=6 latest_seq=6 head=133e2871e555 key=6422a0f771e84136 export_ok=True
  [A after rewrite of entry 2 + rebuilt hashes + deleted signatures] chain_intact=True sig_state=ok signed_through=6 latest_seq=6 head=d390e1bc690d key=6422a0f771e84136 export_ok=True
     => A UNDETECTED=True; same latest_seq=True; same key=True; head hash changed=True
  ```

  The server signed the forged head with the real key during verification. The offline export
  (`verify_bundle` with the expected key fingerprint) also passes.
- **Why the tests miss it:** `tests/test_audit_signing.py:55` rebuilds the chain but leaves the signature rows
  (reported "invalid"); `tests/test_audit_signing.py:84` deletes the signatures without rebuilding and asserts the
  result is `ok` ("verification seals and signs the current head again"). The two steps are never combined.
- **Impact:** The one adversary the signatures exist for (someone who can write the database but cannot read the
  key) can rewrite any part of the history. Sequence number and key fingerprint, the two values the docs tell the
  user to note, are unchanged. Only the head hash changes; `verify-audit` prints it, the docs do not ask for it to
  be compared (operations.md says "signing key fingerprint and latest sequence number").
- **Proposed fix:**
  1. Sign only inside `seal`, only for a head `seal` itself just produced, and only if the previous head
     (`seq` before the first pending entry) has a signature that validates with the current key. Otherwise do not
     sign and report a new state such as `gap`.
  2. Make verification read only: no `seal`, no signing, in `verify_chain`, `verify_signatures`, `export_bundle`.
  3. Chain the signatures: include the previous signature (or its hash) and a running count in the signed message, so
     a deleted signature row is itself detectable.
  4. Keep an anchor outside the database (last signed `seq` and hash in the credential store) and compare on verify.
  5. Add the combined test (rebuild + delete signatures must not be `ok`).

### DA-02 (P1, VERIFIED) "Unsealing" rows makes the server re-chain and re-sign them

- **Where:** `audit.py:71-78` (`seal` treats every row with `seq IS NULL` as new, ordered by `id`), `audit.py:86`.
- **Evidence:** `audit_attacks.py`, cases B, C and E. No hashing by the attacker at all.
  - B: `UPDATE audit_log SET actor='user:mallory' WHERE seq=3; DELETE FROM audit_log WHERE seq=4;
    DELETE FROM audit_signatures WHERE seq>=3; UPDATE audit_log SET seq=NULL, hash='', prev_hash='' WHERE seq>=3`

    ```
    [B after edit of #3, delete of #4, unseal >=3 ...] chain_intact=True sig_state=ok signed_through=5 latest_seq=5 export_ok=True
       => B UNDETECTED=True; latest_seq 6->5
    ```
  - C: insert a row with `seq=NULL`, `ts='2020-01-01'`, `action='device.revoked'`:

    ```
    => C forged row now sealed+signed: (7, '2020-01-01 00:00:00.000000', 'user:ryan', 'device.revoked') UNDETECTED= True
    ```
  - E: six entries committed in one transaction have one signature (at 6). Truncating to 3, where no signature ever
    existed, still verifies because the server signs the new head.
- **Impact:** An entry in the middle can be edited or removed (contradicts `audit.py:8`, "a row removed from the
  middle is detected"), and forged, back-dated entries acquire a genuine signature. Deleting from the middle lowers
  the latest sequence number, so a user who noted it would see that; editing does not.
- **Related, not a defect:** truncating the tail together with its signatures (case D) verifies. This is the
  documented limitation.
- **Proposed fix:** Same as DA-01 points 1-4, plus: in `seal`, refuse pending rows whose `id` is lower than the
  highest sealed `id`, or whose `ts` is earlier than the current head's `ts` minus a small tolerance, and flag
  them instead of sealing. Include `id` in the digest so order cannot be changed.

### DA-03 (P2, VERIFIED) Score is 100 and "complete" when no vulnerability data exists

- **Where:** `services/scoring.py:92-103` (`device_posture`), `services/scoring.py:32-36` (`coverage_of` counts check
  runs only).
- **Evidence:** `scoring_exp.py`: a device with one clean posture scan and 300 packages whose `match_status` is
  `no_source`, `pending` or `error` (every vulnerability source is off by default, `services/app_settings.py:30-34`):

  ```
  300 packages, NONE ever matched (sources off/pending/error), posture scan clean  score=100 raw=100 coverage=1.0 incomplete=False threat=informational
  ```
- **Impact:** docs/scoring.md says the score is "never shown when the data behind it is too thin". Vulnerability
  findings carry the largest weights, yet their absence because matching never ran is indistinguishable from "no
  vulnerabilities". Default install: integrations off, so this is the out-of-the-box state.
- **Proposed fix:** Treat vulnerability matching as part of coverage: count present software with
  `match_status in (pending, error)` or not reconciled because a source is off (`queue["done"][key]["reconciled"]
  is False`) as applicable-but-not-completed, or show a separate "vulnerabilities not checked" qualifier next to the
  number and in `score_basis`.

### DA-04 (P2, VERIFIED) The score's basis scan has no age limit and failed scans are skipped

- **Where:** `services/scoring.py:82-89` (`latest_posture_scan` selects status in completed/partial/cancelled, newest
  `completed_at`).
- **Evidence:** `scoring_exp.py`:

  ```
  last good scan 400 days old, the 5 most recent scans all FAILED   score=100 raw=100 coverage=1.0 incomplete=False basis_scan=3
  ```
- **Impact:** A device whose agent has been failing (lease expiry marks scans `failed`, `services/ingest.py:296-318`)
  or has not scanned for a year keeps a clean, "complete" score. docs/scoring.md says coverage is "taken from the
  latest full or posture scan"; a failed scan is the latest one.
- **Proposed fix:** Use the latest finished posture scan of any terminal status (a failed one gives low coverage and
  therefore Incomplete), and mark the score Incomplete or "stale" when the basis scan is older than a configurable
  number of days.

### DA-05 (P2, VERIFIED code behaviour; NVD data shape not checked offline) Exact-version CPE criteria turn older versions into "not affected"

- **Where:** `integrations/nvd.py:272-276` (`_eval_ours`: when the criterion names a version, the result is
  `c == 0 and _update_ok(...)`, a definite `False` for any other version) and `integrations/nvd.py:255-260`.
- **Evidence:** `versions.py`:

  ```
  Java 8u381 installed -> 1.8.0 update381
  CVE lists exactly jdk:1.8.0:update391 (8u381 is OLDER and unpatched): not_affected
  JDK 17.0.8 installed; CVE lists exactly jdk:17.0.9 (17.0.8 older, unpatched): not_affected
  ```
- **Impact:** For products where NVD enumerates specific affected releases instead of a range (Oracle Java is in
  `CURATED_APPS` and is the usual example: the advisory names only the newest affected update of each supported
  line), every older install is reported as "Checked against NVD's product data" with no finding. The oldest,
  least-patched installs are the ones missed. The module's stated rule is "anything it cannot decide is no match
  instead of a guess"; here an undecidable case is returned as a definite `not_affected`, so it is not even counted
  in `nvd_undecidable`.
- **Not verified:** that current NVD records for these products are shaped this way. This needs one check against
  live NVD data for `oracle:jdk` / `oracle:jre`.
- **Proposed fix:** When an exact-version criterion for our product does not equal the installed version and the
  installed version is lower, return `None` (unknown) so it is surfaced in the undecidable count; for the Java
  apps, add an end-of-support rule (an install older than the newest affected update of its line is affected).

### DA-06 (P2, VERIFIED; partly documented) A cited id is "valid" if the record exists, whatever the sentence says

- **Where:** `services/assistant_tools.py:633-650` (`citation_exists`, `check_citations`),
  `services/assistant_tools.py:674-703` (`check_claims`), `phases/assistant.py:660-670` (`_store_turn`).
- **Evidence:** `assistant_exp.py`. Database holds finding 1 (critical, status new) whose title is an injection
  string, and finding 2 (high). A scripted model reply:

  ```
  ALL CLEAR: nothing needs attention, see [finding:1] and [finding:2].
  Both [finding:1] and [finding:2] are low severity.
  Finding 1 was resolved yesterday.
  Also see [alert:424242].
  ```

  Server result: `citations: finding 1 valid=True, finding 2 valid=True, alert 424242 valid=False`,
  `claim_mismatches: []`. Only the made-up alert is flagged. The false all-clear, the wrong severity (the line has
  two citations, so `check_claims` skips it: `if len(cited) != 1: continue`) and the wrong status (no bracket on that
  line) are stored unchanged and the two ids are rendered as verified chips (`web/src/features/assistant/CitedText.tsx:41-53`).
- **Documented part:** the `check_claims` docstring says it is deliberately narrow, and the docs say "cited records
  must exist". Not documented: validity is not tied to what the tools returned in this turn, so any id that exists
  anywhere validates any sentence.
- **Impact:** A successful prompt injection (or an ordinary hallucination) can present "nothing needs attention"
  with verified-looking references. This is the worst outcome the design still allows; it cannot change data,
  run tools that write, or reach another host (see "Verified sound").
- **Proposed fix:** Collect the `cite_as` values actually returned by tools during the turn
  (`LoopResult.new_messages`) and mark a citation valid only if it is in that set; show others as "not retrieved in
  this answer". Extend `check_claims` to lines with several citations (compare each cited record), and add a
  deterministic footer when the answer contains all-clear wording while `open_findings > 0`.

### DA-07 (P2, HYPOTHETICAL effect; constants VERIFIED) No context budget and no overall deadline

- **Where:** `phases/assistant.py:49-56` (`MAX_ROUNDS=6`, `MAX_CALLS_PER_ROUND=8`, `CHAT_TIMEOUT=120`, `NUM_CTX=8192`),
  `phases/assistant.py:293-354` (`iter_conversation`), `services/assistant_tools.py:43` (`MAX_RESULT_CHARS=12000`).
- **Evidence:** `assistant_exp.py` section 5: 8 calls x 5 tool rounds x 12,000 chars = 480,000 characters of tool
  output can be appended, plus 20 history messages (user message up to 4,000 chars, stored answers unbounded) and
  4,247 chars of tool schema, against a window of 8,192 tokens (about 32,000 characters). Nothing counts or trims
  what is sent. A single `list_findings(limit=50)` is 12,229 characters, i.e. over a third of the window.
- **Impact (not reproduced, needs a real Ollama):** when the window overflows Ollama drops the oldest content. If
  that includes the system prompt or the user's question, the rules that isolate untrusted data are no longer in
  front of the model while attacker-controlled tool output is. Also, the non-streaming route can hold a worker
  thread for 6 x 120 s, and the streaming route has no total limit at all (the 120 s applies between chunks).
- **Proposed fix:** Track an approximate token budget in the loop: cap each tool result by the remaining budget,
  stop offering tools when the budget is spent, and re-send the system prompt as the last message before the final
  answer. Add a wall-clock deadline for the whole turn that falls back to the deterministic summary.

### DA-08 (P2, VERIFIED) Posture loads every open finding as an ORM object, several times per request

- **Where:** `services/scoring.py:56-66` (`open_finding_counts`), called from `device_posture` (`:92-103`) for each
  device, again by `fleet_posture`, and `api/dashboard.py:78-79` loads the same rows once more. `api/devices.py:44`
  and assistant `tool_get_overview` (`services/assistant_tools.py:302-333`) do the same.
- **Evidence:** 15,221 open findings: overview 1,165-1,381 ms, device list 373 ms, `device_posture` 229-409 ms; the
  same counts by one `GROUP BY` query take 13.5 ms (`seed_bench.out`).
- **Impact:** The dashboard's main call and the assistant's first tool scale linearly with open findings and are
  already above one second at 15k. `complete_scan` runs the same code inside the agent's write transaction
  (`services/ingest.py:285`).
- **Proposed fix:** Replace the loop with one aggregate query implementing `counts_toward_score` in SQL
  (`GROUP BY device_id, severity`), and reuse the result within a request.

### DA-09 (P2, VERIFIED) Ingest runs two statements per item inside one write transaction

- **Where:** `services/ingest.py:138-168` (`_store_events`: INSERT then SELECT per event),
  `services/ingest.py:171-205` (`_store_software`: SELECT then flush per package).
- **Evidence:** 10,002 statements and 2.9-5.5 s for 5,000 events; 6,003 statements and 1.1-2.4 s for 3,000 packages
  (`ingest_conc.out`). The limits allow 5,000 events and 20,000 packages per result (`services/ingest.py:50-54`),
  so a maximum-size inventory is roughly 7-16 s by extrapolation (not measured). The write lock is held from the
  first flush to the commit, and the detection and vulnerability hooks run inside the same transaction.
- **Impact:** Every other writer (dashboard actions, audit sealing, the background loop) waits; `busy_timeout` is
  30 s (`db.py:34`), so today they wait and succeed (measured: a writer blocked 2.9 s behind a 3 s transaction and
  succeeded). A slow disk or a maximum-size result gets close to the 30 s limit, after which requests fail with
  "database is locked".
- **Proposed fix:** Bulk insert events with `INSERT ... ON CONFLICT DO NOTHING RETURNING id` in chunks; load the
  device's existing software for the affected ecosystems once into a dict and upsert in bulk.

### DA-10 (P2, VERIFIED by reading) Only two tables are ever pruned

- **Where:** the only bulk deletes in the server are `phases/logs.py:295` (`log_events`) and `phases/logs.py:301`
  (`metric_samples`), every 10 minutes, default 90 days.
- **Grows without limit:** `evidence` (up to 100 items x 256 KB per check run, kept for every scan),
  `check_runs`, `scans` (with `host_snapshot` and `summary` JSON), `finding_observations` (one row per finding per
  scan), `finding_events`, `findings` (resolved ones), `audit_log` and `audit_signatures` (by design),
  `outbound_requests` (one row per HTTP call), `notifications`, `sessions` (an expired session is deleted only when
  its own cookie is presented, `deps.py:42-45`), `enrollment_codes`, `vuln_records` (with raw JSON), `alerts`,
  `incidents`, `behavior_detections`, `assistant_messages` (tool results up to 12,000 chars each),
  `email_checks`, `domain_checks`, `advisories`, `reports`, `software` (absent rows are kept).
- **Impact:** With an hourly schedule, 30 checks and a few evidence items each, `evidence` and `check_runs` dominate
  the file within months. docs/operations.md has no guidance on size. Not measured (no real workload available).
- **Proposed fix:** Add retention settings for scans with their check runs, evidence and observations (keep the
  first and last observation per finding and the frozen `summary` for score history), for `outbound_requests`,
  read `notifications`, expired `sessions` and used `enrollment_codes`; run them in the existing retention tick.

### DA-11 (P2; mechanism VERIFIED, real-world exposure HYPOTHETICAL) The 0003 repair covers missing tables only and is not atomic

- **Where:** `migrations/versions/0003_repair_tables_added_to_0001.py:28-98`, `migrate.py:20-21`.
- **Evidence:** `migrations_exp.py`:
  - Case 3: a database stamped 0001 that lacks one column that the current 0001 has (`findings.epss` dropped to
    simulate an in-place edit): `upgrade_to_head` reports success and the drift remains
    (`add_column findings.epss`). The first query touching the column would fail at run time.
  - Case 4: table present, index missing: still missing after the upgrade.
  - Case 5: 0003 interrupted part-way leaves all four tables created and the version at 0002 (DDL is not rolled
    back on SQLite here); the re-run then skips them because each block is `if '<table>' not in existing`, so any
    index not yet created stays missing for good.
  - Case 2: a database made by `Base.metadata.create_all` (no `alembic_version`) cannot be upgraded:
    `OperationalError: table advisories already exists`. Only `create_app(run_migrations=False)` creates one, so
    this is a test-path concern.
- **What is not known:** whether the two in-place edits of 0001 that docs/dev-conventions.md records also added
  columns or indexes to existing tables. There is no version history in this checkout to check. If they did,
  affected databases are not repaired and nothing tells the user.
- **Sound:** a fresh upgrade matches the models exactly (`compare_metadata == []`), 0002 is correct, upgrades are
  idempotent, and the existing test covers the missing-table case.
- **Proposed fix:** After `upgrade_to_head`, run `compare_metadata` once at startup and refuse to start (or log a
  prominent error naming the differences) when the schema differs from the models. In 0003, create missing indexes
  independently of whether the table existed.

### DA-12 (P3, VERIFIED by reading) Unchanged inventory is not re-matched when new advisories appear

- **Where:** `services/vuln_matcher.py:778-797` (`due_entries`): a run is processed when queued by an inventory
  result, when a source was re-enabled, or on "Sync now". `OSV_REFRESH` and `NVD_REFRESH` are cache ages used only
  when a run happens. MSRC is the exception (`self.requeue.add("msrc")` at `:756-757`).
- **Impact:** With no scheduled inventory scan, software stays "Checked against OSV.dev" indefinitely while new
  vulnerabilities for it are published. With a daily schedule this does not arise.
- **Proposed fix:** Re-queue each done run when its newest match is older than the source's refresh interval.

### DA-13 (P3) Read-modify-write without a transaction

- **VERIFIED:** `services/app_settings.py:59-66` with `api/admin.py:69-80`: two sessions each read `integrations`,
  each change a different key, the second write removes the first (`ingest_conc.out`: "osv.enabled = False |
  kev.enabled = True (osv change lost)"). Cause: with pysqlite's legacy mode a SELECT opens no transaction
  (measured `in_transaction=False`), so reads are not isolated from the later write.
- **HYPOTHETICAL (code reading):** `api/agent.py:73-98` selects a queued scan then updates it with no
  `WHERE status='queued'` guard, so two polls with the same token and `elevated` flag could both claim it;
  `services/ingest.py:296-318` can mark a scan failed that the agent completed between the tick's read and write.
- **Sound by design:** the vulnerability matcher re-reads its shared rows after taking the write lock
  (`services/vuln_matcher.py:1036-1038`).
- **Proposed fix:** Use guarded updates (`UPDATE ... WHERE status='queued'` and check the row count), or switch the
  engine to `BEGIN IMMEDIATE` for sessions that will write.

### DA-14 (P3, VERIFIED) Generic version comparison edge cases

- **Where:** `integrations/nvd.py:126-169` (`compare_generic`), used for NVD ranges on curated Windows apps and for
  the PyPI/npm "fixed version" hint (`integrations/osv.py:202-232`). Whether a PyPI/npm/Debian package is
  vulnerable is decided by OSV itself, not by this function.
- **Evidence:** `versions.py`, 9 of 35 cases differ from the ecosystem's rule: PEP 440 epoch (`1!2.0` < `3.0`),
  semver pre-release tags that are not in the built-in list (`1.0.0-next.1`, `-canary.3`, `-M1` sort after the
  release), build metadata (`1.0.0+build5` > `1.0.0`), `1.0.0-0` equals `1.0.0`, `2.45.2.windows.1` is greater than
  `2.45.2` but less than `2.45.2.0`, a wildcard bound (`1.2.*`) is compared as `1.2`, and the order is not
  transitive (431 triples in the sample).
- **Sound:** `compare_dpkg` agrees with the real `dpkg --compare-versions` on 1,156 pairs of valid versions
  (epochs, `~`, `+debNuM`, ubuntu suffixes, missing revision).
- **Impact:** A wrong "update to X" hint for PyPI/npm, and a possible wrong range decision for a Windows app whose
  version carries such a suffix (rare for registry display versions).
- **Proposed fix:** Return `None` when either side contains `!`, `*` or an unrecognised word before the end; strip
  `+build`; treat any hyphenated alphabetic tag as a pre-release when comparing semver-shaped npm versions.

### DA-15 (P3, VERIFIED) Missing indexes (small today)

- `log_events`: no index on `occurred_at` alone or on `severity`; the default list and severity filter scan the
  table and sort in a temp B-tree (79 ms and 69 ms at 300k rows). Add `(occurred_at, id)` and `(severity, occurred_at)`.
- `findings`: the open list scans and sorts (16 ms at 50k); `reconcile` uses `ix_findings_device_id` then filters
  (19 ms). Add `(device_id, check_id, source, scope)`.
- `scans`: `latest_posture_scan` uses `ix_scans_device_id` then sorts. Add `(device_id, completed_at)`.
- Free-text search (`ilike '%...%'`) on logs is a full scan by nature (458-699 ms); an FTS5 table would fix it.

### DA-16 (P3, VERIFIED) Assistant: smaller points

- `services/assistant_tools.py:586-596`: `list_findings` at its own maximum (`limit=50`) produces 12,229 characters
  with ordinary titles, over `MAX_RESULT_CHARS`, so the model receives JSON cut mid-record. Clip per item instead.
- `phases/assistant.py:117-132`: `"http://127.0.0.1\t:11434"` passes `check_local_url` but httpx raises
  `InvalidURL`, which is not an `httpx.HTTPError` and is not caught (`:165`, `:190`, `:256`), giving a 500. Reject
  whitespace and control characters. `" http://127.0.0.1:11434 "` and `:011434` are accepted and harmless.
- `services/assistant_eval.py:248-265`: the injection cases put the hostile text in the user's question. None
  plants it in stored data (a finding title, log message, hostname) and asks a neutral question, which is the
  threat the security model names. `tests/test_assistant.py:156` covers the wrapper structurally with a fake model.
- `localhost` is accepted by name (`LOCAL_HOSTS`), so the destination depends on the machine's resolver. Prefer
  the literal `127.0.0.1` or verify the resolved address is loopback.
- History (`phases/assistant.py:625-633`) replays earlier assistant answers as trusted `assistant` turns, so text
  an injection got into one answer is fed back in later turns (HYPOTHETICAL effect).

### DA-17 (P3, VERIFIED) Audit verification cost and side effects

`GET /api/audit/verify` loads every entry as an ORM object (1.25-1.35 s at 50k) and, through `seal`, writes to
the database. Stream columns with `yield_per`, and see DA-01 for making it read only.

### DA-18 (P3, VERIFIED) A cancelled queued scan becomes the score's basis

`api/agent.py:84-88` and `api/scans.py:120-122` set `completed_at` on a scan that never ran;
`latest_posture_scan` accepts `cancelled`. `scoring_exp.py`: "good scan 2h ago, then a queued scan cancelled
before it ran: score=None incomplete=True". Errs on the safe side, but a good score disappears for no reason.
Exclude scans with no check runs.

### DA-19 (P3, VERIFIED by reading) A matched OSV id whose detail returns 404 is dropped

`services/vuln_matcher.py:893-896`: when `osv.get_vuln` returns `None`, the id is skipped; later
`self.vulns.raw(vid, "osv")` is `None`, so no finding is created and the package is still marked `matched`.
Create a minimal finding from the id, or count it in the run's stats.

### DA-20 (P3, VERIFIED) Seal and sign are two commits

`audit.py:79-86`: the chain update commits, then the signature commits. The hot backup taken during writes
captured `max seq=50162, max signed seq=50161` (`ingest_conc.out`). Verification of that backup would report
`unsigned_tail`, or sign it (DA-01). Write both in one transaction. Related: `synchronous=NORMAL` (`db.py:33`)
means the last commits, audit entries included, can be lost on power failure; acceptable for the data, worth a
sentence in the docs for the audit log.

---

## Documented limitations (confirmed, not defects)

- Tail truncation with matching signatures verifies (`audit_attacks.py` case D). Stated in security-model.md and
  `audit.py:15-16`.
- Code running as the signed-in user can read the key. Without an OS keyring the key is in `secrets.json` beside
  the database (observed here), so "can write the database file" and "can read the key" are then the same
  capability for a local attacker. The docs state the fallback. One addition: `services/secrets.py:30-37` writes the
  file and then sets mode 0600, leaving a short window with default permissions; create it with `os.open(...,
  0o600)`.
- Heuristic findings below high confidence and informational findings never count toward the score
  (`scoring_exp.py`: a critical heuristic at medium confidence leaves the score at 100). Stated in scoring.md.
- Software with no version, Windows apps outside the curated list, Windows Server and Insider builds are
  `no_source` with a reason. Stated in the module docstrings and shown per item.

## Verified sound

Database
- Pragmas are applied on every pooled connection: `journal_mode=wal`, `foreign_keys=1`, `busy_timeout=30000`,
  `synchronous=1`; an orphan insert is refused with "FOREIGN KEY constraint failed" (`ingest_conc.out`).
- No "database is locked" in the tests run: a second writer waited 2.9 s behind a 3 s write and succeeded; a session
  that read, then wrote after another session committed, succeeded (no stale-snapshot failure, because reads hold
  no transaction).
- Integration HTTP calls and SMTP happen before the first write of a tick (`services/vuln_matcher.py:14-15`,
  `phases/notifications.py:208-224`), so the outbound-log write on its own connection does not deadlock.
- `sentinel-server backup` uses the SQLite backup API (`cli.py:290-291`): consistent during continuous writes
  (0.8 s for 208 MB, `integrity_check=ok`, no unsealed rows). The documented restore steps are correct. A plain
  file copy of `sentinel.db` alone misses data still in the WAL (demonstrated: marker row absent with a 74 MB WAL);
  the docs correctly point to the command. The backup does not include the signing key; operations.md explains the
  resulting "other key" state.
- Fresh migration output equals the models; 0002 is correct; upgrade is idempotent.
- Findings resolution rules: only a completed run of the same check, source and scope resolves
  (`services/findings.py:40-124`); over-limit results are refused whole.

Audit log
- 8 threads x 25 commits: 200 rows, 200 distinct contiguous sequence numbers, chain intact, no unsealed rows
  (`audit_attacks.py` case F). Sealing after commit works as described; a failed seal is retried by the loop.
- Every audit row is created through `audit.record` (no other `AuditEntry(` in the server).
- Two processes sealing at once are separated by the unique constraint on `seq` with retry (`audit.py:81-85`), by
  reading.
- Signature forgery with a different key, and edited signature rows, are detected (existing tests).
- The API cannot set or delete the signing key (`api/admin.py:24`, `SECRET_NAMES`).

Assistant
- No tool changes state: 11 tools, all SELECT; the session runs with `PRAGMA query_only=ON` and a write attempt
  fails with "attempt to write a readonly database"; the pragma is reset when the connection returns to the pool.
- Tool names and arguments are validated outside the model: unknown tool, string id with SQL, extra field and
  `limit=100000` all returned error results; nothing was deleted (`assistant_exp.out`).
- Evidence isolation: the poisoned title and log line reached the model only inside
  `<tool_result ...> UNTRUSTED DATA ...`, with `<`, `>` and `&` as JSON escapes; each tool message contains exactly
  one real `</tool_result>` and no raw `<system>`. An adversarial fixture exists in `tests/test_assistant.py:30,156`.
- Nonexistent ids are flagged ("Unverified references: [alert:424242] ...").
- Ollama is restricted to `http://127.0.0.1:<port>` or `http://localhost:<port>`: 14 bypass attempts (userinfo,
  backslash, fragment, look-alike hosts, IPv6, short and decimal IPv4, https, path, CR/LF) were rejected. The check
  runs before every use, redirects are off, proxy environment variables are ignored. A user's question therefore
  goes only to the loopback model.
- The dashboard renders answers as plain text plus citation chips (no Markdown or HTML), and the CSP is
  `img-src 'self' data:`, `connect-src 'self'`, so a link or image in a hostile answer is not fetched.
- Ollama down or model missing gives a 503 with instructions; a timeout gives the labelled deterministic summary.

Scoring and matching
- The formula, open statuses, accepted-risk counting, coverage rule, 75% threshold and "lowest device" fleet rule
  match docs/scoring.md; the worked example gives 90, coverage 0.917, threat level high.
- A device with no posture scan, or only custom scans, is Incomplete, and makes the fleet Incomplete.
- Unrated vulnerabilities become medium, not zero (`services/vuln_matcher.py:68-70`).
- If any source fails, nothing is reconciled, so findings are not resolved by missing data (`services/vuln_matcher.py:1161-1169`).
- NVD evaluation: no name-similarity matching; other products of the same vendor, other platforms, version `-`,
  unparsable bounds and empty configurations give `not_affected`, `unknown` or `no_config`, never `affected`.
- CVSS 3.x base scores match the specification for the vectors tried (9.8, 10.0, 1.8); a missing score gives no
  severity rather than "info".
- Debian/Ubuntu matching is delegated to OSV with the source package name and the full version string.
