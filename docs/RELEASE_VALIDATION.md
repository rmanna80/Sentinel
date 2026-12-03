# Release validation record

Date: 2026-12-03. Branch: `claude/master-directive`. This records what was actually run before calling this
branch ready for review, with the result of each, and lists what a release needs that could **not** be run
here. It is a record, not a plan: nothing below is marked passed unless it was executed.

**Verdict: ready for the owner's review and for testing on a real Windows machine. Not a release.** The items
under "Not validated" must be done first, and several need decisions listed in [ROADMAP.md](../ROADMAP.md).

## Executed

| Check | How | Result |
| --- | --- | --- |
| Python tests | `pytest` over all four packages, Linux, Python 3.12 | 1,073 passed |
| Python tests on Windows | CI job `python (windows-latest)` | Passed on the commits listed under CI below |
| Dashboard tests | `npm test` | 78 passed |
| Lint and types | `ruff check`, `mypy` (150 source files), `eslint`, `tsc` | Clean |
| Dashboard production build | `npm run build` from a clean `npm ci` | Builds |
| Dependency audit | `pip-audit`; `npm audit --omit=dev`; `npm audit --audit-level=high` | No known vulnerabilities after updating `react-router` and the build tooling |
| Detection corpus | `scripts/run_detection_lab.py`, 44 labelled scenarios | 26 of 26 malicious detected, 0 of 18 benign flagged. The corpus is hand-written beside the rules: this is a regression check, not a detection rate |
| Optional baseline, held out | same script | 11 of 26 malicious and 5 of 18 benign flagged; synthetic data, stated as a weak signal |
| Audit-log tampering | `test_audit_anchor.py`: twelve attacks done with plain SQL, then the product's own verification | All detected |
| Assistant regressions | `test_assistant_grounding.py` with a scripted model: false all-clear, unread references, injected citation text, context budget, deadline | All handled as designed. No real model was used |
| **Upgrade drill** | Built a database with the previous branch's code (`claude/detection-depth`, schema 0003) holding audit entries, then ran this branch's `migrate` | Upgraded to schema 0006; all rows kept; audit chain and signatures verified afterwards |
| **Backup and restore drill** | `backup`, more activity, replace the database with the backup, `migrate`, `verify-audit`, `reanchor-audit`, start the server | Worked as documented in [operations.md](operations.md): verification reported the restore, refused to seal until re-anchored, then continued; the server started and answered `/api/health` |
| Performance baseline | `scripts/perf_baseline.py` on the final code | See below and [audit/PERFORMANCE_BASELINE.md](audit/PERFORMANCE_BASELINE.md) |

### What the drills found (fixed, each now a test)

1. `verify-audit` against a database that had not been migrated printed a raw SQL error. It now says to run
   `sentinel-server migrate` first.
2. A database file created by an earlier version stayed readable by other accounts inside the (now private)
   data folder. Its permissions are tightened at start.
3. `backup` wrote the copy readable by other accounts. It is now created owner-only, and the command prints
   the two steps to run after a restore.
4. Sentinel X's saved state stored command lines in a form it could not read back. Found while adding sensor
   health; fixed, with an assertion in `test_telemetry_persist.py`.

### Performance on the final code

Same machine as the baseline (2 cores, 8.4 GB, Linux container). Compared with the figures taken after
Phase 1:

| Measure | After Phase 1 | Final | Comment |
| --- | --- | --- | --- |
| Server start | 1.6 s | 1.6 s | |
| Agent idle | 0.03 % CPU, 55 MB | 0.03 % CPU, 53 MB | Telemetry off (it is Windows- or auditd-only) |
| Server idle | 0.4 % CPU, 121 MB | 0.4 % CPU, 120 MB | |
| Engine, benign stream | 112,800 events/s | 98,900 events/s | Run-to-run variation on this shared machine is about 15% |
| Engine, corpus replay | 14,400 events/s | 12,500 events/s | Includes tracing overhead; the lab's untraced figure is about 80,000 |
| Overview page API, p95 | 20 ms | 34 ms | The score now runs extra queries to say what it does not cover |
| Other API reads, p95 | 3 to 20 ms | 4 to 16 ms | |
| Post 50 detections, p50 | 90 ms | 79 ms | |

All are far inside the directive's targets where it states one (agent under 1% CPU and 150 MB idle, 10,000
events per second, API p95 under 200 ms), **on this machine and at this data size**.

### CI

Every commit on the branch ran the full workflow (Linux and Windows tests, dashboard, dependency audit).
Three intermediate commits failed and were fixed by the next: two tests that could not run on Windows, new
upstream advisories in dashboard dependencies, and one over-long line. The state of the final commit is in
the repository's Actions tab.

## Not validated

These are required before a release and were not possible in this environment. None is assumed to pass.

| Area | Why not | What is needed |
| --- | --- | --- |
| Anything on a real Windows machine | Only a Linux container and the Windows CI runner (tests only) were available | Install with the scripts, enrol, scan, run telemetry with Sysmon for a day; confirm AG-07, AG-08, AG-12 |
| The Windows credential store path of the P0 fix | Reproduced on Linux; the Windows backend was reviewed by reading | Run `test_local_secrets.py`'s scenario by hand on Windows with a planted configuration file |
| Sentinel X with live telemetry | No Sysmon, no auditd in the container | CPU, memory and delay of the agent with telemetry on, on a machine in ordinary use |
| Linux audit collection against a live kernel | Container | A Pi or VM with the shipped audit rules; confirm D-05's fix and measure D-13 |
| The assistant with a real model | No model installed | `sentinel-server eval-assistant` against at least one local model; confirm the context budget behaves as designed |
| Vulnerability sources | No outbound access to them | A sync against OSV, Microsoft and NVD; check DA-05's record shapes for Oracle Java |
| Long-running behaviour | Minutes, not days | A week-long soak: database growth, memory, housekeeping |
| Size | One device, 1,000 detections | The same API measurements with a year of scans |
| Accessibility | No screen-reader or contrast audit run | WCAG 2.2 AA pass |
| Independent security review | This audit was done by the same hands as the fixes | A reviewer who did not write the code |
| Installer, signing, update channel | Not built; needs a certificate | See roadmap Phase 9 and 10 |
