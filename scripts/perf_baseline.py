#!/usr/bin/env python3
"""Measure Sentinel's performance baseline on this machine and print (or save) the numbers.

Nothing here is a benchmark of record: the figures describe one machine under one synthetic workload, and
the report says which. The point is a repeatable measurement, so that a change which makes something slower
shows up as a number rather than as an impression.

    uv run python scripts/perf_baseline.py                 # print a summary
    uv run python scripts/perf_baseline.py --json out.json # also write every measurement

What is measured, and how:

* startup        - a fresh process importing the server, creating the app and migrating an empty database.
* api            - request latency through the full ASGI stack (middleware, auth, database) in-process, on a
                   database seeded with one fixture scan and ``--detections`` behavioural detections. There is
                   no network hop, so these are a lower bound for what a browser sees.
* engine         - Sentinel X events per second and peak memory on a mixed stream of ``--events`` events.
* agent_scan     - wall time, CPU time and peak memory of one scan replayed from the Windows fixture, and of a
                   real posture scan of this machine.
* agent_idle     - CPU and memory of a real agent polling a real local server for ``--idle-seconds`` seconds.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "packages" / "agent" / "tests" / "fixtures" / "windows-home-demo.json"
PASSWORD = "measure-latency-not-a-secret-1"  # noqa: S105 - throwaway database
_SERVER = str(Path(sys.executable).parent / ("sentinel-server.exe" if sys.platform == "win32" else "sentinel-server"))


def _pct(values: list[float], q: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, round(q * (len(ordered) - 1)))]


def _ms(values: list[float]) -> dict[str, float]:
    return {"p50_ms": round(statistics.median(values) * 1000, 2), "p95_ms": round(_pct(values, 0.95) * 1000, 2),
            "max_ms": round(max(values) * 1000, 2), "n": len(values)}


def _env(data_dir: Path, **extra: str) -> dict[str, str]:
    env = dict(os.environ)
    env.update({"SENTINEL_MODE": "demo", "SENTINEL_DATA_DIR": str(data_dir),
                "SENTINEL_AGENT_HOME": str(data_dir / "agent-home"), **extra})
    return env


# --------------------------------------------------------------------------- startup


def measure_startup(runs: int = 3) -> dict[str, Any]:
    code = ("from sentinel_server.config import get_settings;from sentinel_server.app import create_app;"
            "create_app(get_settings(), start_background=False)")
    cold: list[float] = []
    warm: list[float] = []
    for _ in range(runs):
        with tempfile.TemporaryDirectory() as tmp:
            for bucket in (cold, warm):  # first start migrates an empty database; the second finds it ready
                start = time.perf_counter()
                subprocess.run([sys.executable, "-c", code], env=_env(Path(tmp)), check=True,
                               capture_output=True)
                bucket.append(time.perf_counter() - start)
    return {"first_start_s": round(statistics.median(cold), 2), "later_start_s": round(statistics.median(warm), 2),
            "runs": runs}


# --------------------------------------------------------------------------- api


def _unique_detections(count: int) -> list[Any]:
    from sentinel_detect import Engine, default_corpus

    seeds = [d for sc in default_corpus() for d in Engine().feed_stream(sc.events)]
    out = []
    for i in range(count):
        seed = seeds[i % len(seeds)]
        out.append(seed.model_copy(update={"dedup_key": f"{seed.dedup_key}:{i}", "host": f"HOST-{i % 7}"}))
    return out


def measure_api(detections: int, calls: int) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        os.environ.update({"SENTINEL_MODE": "test", "SENTINEL_DATA_DIR": tmp,
                           "SENTINEL_WEB_DIST": str(Path(tmp) / "no-web")})
        from fastapi.testclient import TestClient
        from sentinel_agent.cli import _load_fixture
        from sentinel_agent.registry import default_registry
        from sentinel_agent.runner import ScanRunner
        from sentinel_agent.testing import FixtureContext
        from sentinel_agent.transport import ServerClient
        from sentinel_server.app import create_app
        from sentinel_server.config import get_settings

        get_settings.cache_clear()
        app = create_app(get_settings(), start_background=False)
        with TestClient(app) as http:
            r = http.post("/api/auth/setup", json={"setup_token": app.state.setup_token, "username": "perfuser",
                                                   "password": PASSWORD})
            r.raise_for_status()
            csrf = {"X-CSRF-Token": r.json()["csrf_token"]}
            fixture, host = _load_fixture(str(FIXTURE))
            registry = default_registry()
            code = http.post("/api/devices/enrollment-codes", headers=csrf).json()["code"]
            transport = http._transport
            enrolled = ServerClient("http://testserver", transport=transport).enroll(code, host)
            agent = ServerClient("http://testserver", enrolled.device_token, transport=transport)
            agent.hello(host, registry.descriptors())

            # One full scan replayed from the fixture, timed end to end (agent work + ingestion).
            scan = http.post("/api/scans", headers=csrf, json={"device_id": enrolled.device_id, "scan_type": "full"})
            scan.raise_for_status()
            job = agent.next_job(elevated=False)
            start = time.perf_counter()
            status = ScanRunner(registry, host, lambda c, p, x: FixtureContext(host, fixture, params=p, cancelled=x),
                                agent.scan_sink(job.scan_id), poll_interval=0.01).run(job)
            agent.complete(job.scan_id, status)
            scan_seconds = time.perf_counter() - start

            # Behavioural detections, posted in batches the way the agent does.
            batch_times: list[float] = []
            pending = _unique_detections(detections)
            for i in range(0, len(pending), 50):
                start = time.perf_counter()
                agent.send_detections(pending[i:i + 50])
                batch_times.append(time.perf_counter() - start)

            endpoints = ["/api/health", "/api/auth/state", "/api/dashboard/overview", "/api/devices", "/api/scans",
                         "/api/findings", "/api/software", "/api/vulnerabilities/summary", "/api/behavior/detections",
                         "/api/behavior/summary", "/api/alerts", "/api/incidents", "/api/logs", "/api/analytics",
                         "/api/notifications", "/api/audit", "/api/checks"]
            latency: dict[str, Any] = {}
            for path in endpoints:
                times = []
                code_seen = 0
                for _ in range(calls):
                    start = time.perf_counter()
                    resp = http.get(path)
                    times.append(time.perf_counter() - start)
                    code_seen = resp.status_code
                latency[path] = _ms(times) | {"status": code_seen}
            findings = http.get("/api/findings").json()
            db_bytes = sum(p.stat().st_size for p in Path(tmp).glob("sentinel.db*"))
        return {"fixture_scan_s": round(scan_seconds, 2), "scan_status": str(status),
                "findings_after_scan": findings.get("total") if isinstance(findings, dict) else len(findings),
                "detections_seeded": detections, "detection_post_batch_of_50": _ms(batch_times),
                "database_bytes": db_bytes, "get": latency}


# --------------------------------------------------------------------------- engine


def measure_engine(events: int) -> dict[str, Any]:
    from sentinel_detect import Engine, default_corpus, measure_throughput

    benign = measure_throughput(events)
    # A second pass with the labelled corpus interleaved, so rule state and detections are exercised too.
    corpus = [e for sc in default_corpus() for e in sc.events]
    engine = Engine()
    tracemalloc.start()
    start = time.perf_counter()
    fired = 0
    for i in range(events):
        event = corpus[i % len(corpus)]
        lap = i // len(corpus)  # every pass through the corpus is a fresh set of process lineages
        update: dict[str, Any] = {"seq": i, "process_guid": f"{event.process_guid}-{lap}"}
        if event.parent_guid:
            update["parent_guid"] = f"{event.parent_guid}-{lap}"
        fired += len(engine.feed(event.model_copy(update=update)))
    elapsed = time.perf_counter() - start
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {"benign_stream": benign,
            "corpus_stream": {"events": events, "events_per_second": round(events / elapsed, 1),
                              "detections": fired, "peak_traced_mb": round(peak / 1e6, 1),
                              "process_tree_size": len(engine.tree),
                              "note": "includes per-event model_copy and tracemalloc overhead"}}


# --------------------------------------------------------------------------- agent


_WRAPPER = (
    "import atexit, json, resource, runpy, sys\n"
    "def _report():\n"
    "    u = resource.getrusage(resource.RUSAGE_SELF)\n"
    "    print('USAGE ' + json.dumps({'cpu_s': u.ru_utime + u.ru_stime}), file=sys.stderr)\n"
    "atexit.register(_report)\n"
    "sys.argv = ['sentinel-agent', *sys.argv[1:]]\n"
    "runpy.run_module('sentinel_agent', run_name='__main__')\n"
)


def _run_measured(args: list[str], env: dict[str, str]) -> dict[str, Any]:
    """Run one agent command in its own process; report its CPU time and its peak resident memory.

    Peak memory is sampled from outside while the process runs: ``ru_maxrss`` cannot be used because a child
    inherits its parent's high-water mark across fork, which would report this script's memory instead.
    """
    import psutil

    start = time.perf_counter()
    proc = subprocess.Popen([sys.executable, "-c", _WRAPPER, *args], env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, text=True)
    peak = 0
    watched = psutil.Process(proc.pid)
    while proc.poll() is None:
        try:
            peak = max(peak, watched.memory_info().rss)
        except psutil.Error:
            break
        time.sleep(0.02)
    stderr = proc.stderr.read() if proc.stderr else ""
    wall = time.perf_counter() - start
    usage = next((json.loads(line[6:]) for line in stderr.splitlines() if line.startswith("USAGE ")), {})
    return {"wall_s": round(wall, 2), "cpu_s": round(usage.get("cpu_s", 0.0), 2),
            "peak_rss_mb": round(peak / 1e6, 1), "exit_code": proc.returncode}


def measure_agent_scan() -> dict[str, Any]:
    if sys.platform == "win32":
        return {"skipped": "resource usage is measured with the POSIX resource module"}
    with tempfile.TemporaryDirectory() as tmp:
        env = _env(Path(tmp))
        return {"fixture_full_scan": _run_measured(["scan", "--type", "full", "--fixtures", str(FIXTURE), "--json"], env),
                "live_posture_scan_this_machine": _run_measured(["scan", "--type", "posture", "--json"], env)}


def measure_agent_idle(seconds: float, port: int = 8791) -> dict[str, Any]:
    import psutil

    with tempfile.TemporaryDirectory() as tmp:
        env = _env(Path(tmp), SENTINEL_PORT=str(port), SENTINEL_MODE="production")
        server = subprocess.Popen([_SERVER, "serve"], env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        agent = None
        try:
            import httpx

            for _ in range(100):
                try:
                    if httpx.get(f"http://127.0.0.1:{port}/api/health", timeout=1).status_code == 200:
                        break
                except httpx.HTTPError:
                    time.sleep(0.2)
            code = subprocess.run([_SERVER, "create-enrollment-code"], env=env,
                                  capture_output=True, text=True, check=True).stdout.strip().splitlines()[-1]
            subprocess.run([sys.executable, "-m", "sentinel_agent", "enroll", "--server", f"http://127.0.0.1:{port}",
                            "--code", code], env=env, capture_output=True, check=True)
            agent = subprocess.Popen([sys.executable, "-m", "sentinel_agent", "run"], env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(5)  # let startup settle; this measures the steady polling state
            samples: dict[str, list[float]] = {"agent_cpu": [], "agent_rss": [], "server_cpu": [], "server_rss": []}
            procs = {"agent": psutil.Process(agent.pid), "server": psutil.Process(server.pid)}
            for p in procs.values():
                p.cpu_percent(None)
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline:
                time.sleep(2)
                for name, p in procs.items():
                    samples[f"{name}_cpu"].append(p.cpu_percent(None))
                    samples[f"{name}_rss"].append(p.memory_info().rss / 1e6)
            return {"seconds": seconds, "poll_interval_s": 5,
                    **{f"{k}_{'percent_of_one_core' if k.endswith('cpu') else 'mb'}":
                       {"mean": round(statistics.mean(v), 2), "max": round(max(v), 2)} for k, v in samples.items()}}
        finally:
            for proc in (agent, server):
                if proc is not None:
                    proc.terminate()
                    proc.wait(timeout=10)


# --------------------------------------------------------------------------- main


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure Sentinel's performance baseline on this machine.")
    parser.add_argument("--json", metavar="FILE", help="write every measurement as JSON")
    parser.add_argument("--events", type=int, default=100_000, help="events for the engine measurement")
    parser.add_argument("--detections", type=int, default=1000, help="behavioural detections to seed")
    parser.add_argument("--calls", type=int, default=100, help="requests per endpoint")
    parser.add_argument("--idle-seconds", type=float, default=60, help="how long to watch the idle agent (0 skips)")
    args = parser.parse_args()

    import psutil

    report: dict[str, Any] = {
        "machine": {"platform": platform.platform(), "python": platform.python_version(),
                    "cpu_count": os.cpu_count(), "memory_gb": round(psutil.virtual_memory().total / 1e9, 1)},
        "startup": measure_startup(),
        "engine": measure_engine(args.events),
        "agent_scan": measure_agent_scan(),
    }
    if args.idle_seconds > 0 and sys.platform != "win32":
        report["agent_idle"] = measure_agent_idle(args.idle_seconds)
    report["api"] = measure_api(args.detections, args.calls)

    print(json.dumps(report, indent=2))
    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
