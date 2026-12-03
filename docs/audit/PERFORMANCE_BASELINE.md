# Performance baseline

Measured 2026-12-03 with `scripts/perf_baseline.py`. The table below was taken after the Phase 1 fixes. The
same script was run again on the final code; those figures are in [perf-baseline.json](perf-baseline.json) and
compared in [RELEASE_VALIDATION.md](../RELEASE_VALIDATION.md).

**Machine:** Linux container, 2 CPU cores, 8.4 GB memory, Python 3.12.3. This is a small shared machine. The
numbers are a baseline to compare future changes against on the same machine, not a claim about a Windows
laptop. Nothing here was measured on Windows; the first Windows run should be added next to these.

Reproduce: `uv run python scripts/perf_baseline.py --json out.json` (about four minutes).

## Results

| Measure | Result | Target in the directive | Note |
| --- | --- | --- | --- |
| Server start, first run (creates the database) | 2.0 s | none stated | |
| Server start, later runs | 1.6 s | none stated | |
| Agent idle CPU (60 s, polling every 5 s) | 0.03 % of one core, peak 0.5 % | under 1 % | No telemetry collector running: Sysmon reading is Windows-only |
| Agent idle memory | 55 MB | under 150 MB | Same caveat |
| Server idle CPU / memory | 0.4 % / 121 MB | none stated | |
| Engine, benign stream | 112,800 events/s (8.9 µs each) | 10,000 events/s | 500 live processes, 16 default rules |
| Engine, attack-heavy stream | 14,400 events/s | 10,000 events/s | Corpus replayed in a loop; includes memory tracing and a copy per event, so the true figure is higher |
| Engine peak memory, 100,000 events | 34 MB traced | none stated | 10,459 processes in the tree |
| Full scan against the fixture | 2.9 s wall, 0.22 s CPU, 41 MB | none stated | |
| Live posture scan of this container | 1.7 s wall, 0.25 s CPU, 43 MB | none stated | Most checks do not apply in a container |
| API reads, 17 endpoints, 1,000 detections stored | p50 2 to 15 ms, p95 3 to 20 ms | p95 under 200 ms | In-process client: no network, no TLS |
| Slowest read (`/api/dashboard/overview`, `/api/analytics`) | p95 19 to 20 ms | p95 under 200 ms | |
| Post 50 detections | p50 90 ms, p95 112 ms | none stated | Was 69 ms before this pass; the server now redacts, bounds and de-duplicates each one |

## What these numbers do not show

- **End-to-end detection latency.** The agent reads Sysmon by polling the event log, so the delay between an
  action and its detection is dominated by the polling interval, not by the engine. The lab's "latency" figure
  is event-time arithmetic inside a replay and is not wall-clock time (finding D-21).
- **Behaviour at size.** The database held one device and 1,000 detections. Two endpoints load every open
  finding as objects (DA-08) and several lists have no row cap (SA-13); they will slow down with data and
  that has not been measured.
- **Sustained collector throughput on Windows.** D-20 estimates a ceiling from the collector's batch size and
  interval; it has not been measured on a busy machine.
- **Tree at capacity.** Before this pass, inserting into a full process tree scanned the whole tree: creates
  fell to between 16 and 55 per second (D-03). After the fix a full tree of 100,000 nodes inserts in constant
  time; the regression test asserts a bound, and the benign figure above is with a small tree.
