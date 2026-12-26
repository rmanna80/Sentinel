"""sentinel-responder: the one program that may change a computer, and the two things it may do.

This is NOT the Sentinel agent. The agent reads; it has no command that changes anything, and that stays
true. This is a second program, installed by a separate, deliberate, administrator-run step, and it knows
exactly two actions:

    isolate   switch off every network adapter that is on, after writing down which ones
    release   switch those same adapters back on

and one combination for practising: ``drill`` isolates, waits 60 seconds and releases.

What makes it safe to leave running with administrator rights:

* It accepts an action NAME from the server and nothing else: no command, script, path or parameter. A name
  that is not in ``ACTIONS`` is refused.
* It talks only to 127.0.0.1, and presents a secret that only administrators on this computer can read.
* The adapter names it acts on come from Windows on this computer, are checked against a strict pattern and
  are never interpolated into a shell; PowerShell is started from System32 with an argument list.
* It writes down the adapters before switching any of them off, so release (and scripts\\release-isolation.ps1,
  which needs neither this program nor the server) can always put things back.
* It never deletes anything, never touches files, accounts or processes, and never releases on its own
  outside a drill.

Loopback keeps working with the adapters off, so the dashboard on this computer still opens and can release.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

import httpx

from . import __version__

log = logging.getLogger("sentinel.responder")

ACTIONS = ("isolate", "release", "drill")
DRILL_SECONDS = 60
POLL_SECONDS = 5
_ADAPTER = re.compile(r"^[\w .()#\-]{1,128}$")
_LOOPBACK = re.compile(r"^http://127\.0\.0\.1:\d{2,5}$")

Runner = Callable[[str], tuple[int, str]]


def state_dir() -> Path:
    """Where the responder keeps its secret and its record of what it switched off. Administrators only."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        buf = ctypes.create_unicode_buffer(wintypes.MAX_PATH)
        # CSIDL_COMMON_APPDATA (ProgramData), asked from Windows itself and not from an environment variable.
        ctypes.windll.shell32.SHGetFolderPathW(None, 0x0023, None, 0, buf)  # type: ignore[attr-defined, unused-ignore]
        return Path(buf.value) / "Sentinel" / "responder"
    return Path("/var/lib/sentinel-responder")


def _powershell() -> str | None:
    if os.name != "nt":
        return None
    from .executables import resolve

    found = resolve("powershell")
    return str(found) if found else None


def run_powershell(script: str) -> tuple[int, str]:
    """Run one fixed script. The script text is built here, never received from anywhere."""
    exe = _powershell()
    if exe is None:
        return 127, "PowerShell was not found in the Windows system folder."
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    try:
        done = subprocess.run(
            [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
            capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, f"{type(exc).__name__}: {exc}"
    return done.returncode, (done.stdout or "") + (done.stderr or "")


def _quote(name: str) -> str:
    return "'" + name.replace("'", "''") + "'"


class Responder:
    """The two actions. ``run`` and ``sleep`` are injected so tests never touch a real adapter."""

    def __init__(self, directory: Path, run: Runner = run_powershell, sleep: Callable[[float], None] = time.sleep) -> None:
        self.directory = directory
        self.run = run
        self.sleep = sleep
        self.record = directory / "isolation.json"

    # -- what it can see ---------------------------------------------------------------------------------
    def can_act(self) -> tuple[bool, str]:
        if os.name != "nt":
            return False, "The responder works on Windows only for now."
        from .hostinfo import is_elevated

        if not is_elevated():
            return False, "The responder is not running with administrator rights, so it cannot change the network."
        if _powershell() is None:
            return False, "PowerShell was not found in the Windows system folder."
        return True, ""

    def isolated(self) -> bool:
        return self.record.exists()

    def _recorded(self) -> list[str]:
        try:
            names = json.loads(self.record.read_text(encoding="utf-8")).get("adapters", [])
        except (OSError, ValueError):
            return []
        return [n for n in names if isinstance(n, str) and _ADAPTER.match(n)]

    def _adapters_on(self) -> tuple[list[str], str]:
        code, out = self.run("Get-NetAdapter | Where-Object { $_.Status -ne 'Disabled' } | "
                             "Select-Object -ExpandProperty Name | ConvertTo-Json -Compress")
        if code != 0:
            return [], f"Could not list network adapters: {out.strip()[:200]}"
        text = out.strip()
        if not text:
            return [], ""
        try:
            parsed = json.loads(text)
        except ValueError:
            return [], f"Could not read the adapter list: {text[:200]}"
        names = [parsed] if isinstance(parsed, str) else [n for n in parsed if isinstance(n, str)]
        return [n for n in names if _ADAPTER.match(n)], ""

    # -- the two actions ---------------------------------------------------------------------------------
    def isolate(self) -> tuple[bool, str]:
        if self.isolated():
            return True, "Already isolated."
        names, problem = self._adapters_on()
        if problem:
            return False, problem
        if not names:
            return True, "No network adapter was on; nothing to switch off."
        # Written BEFORE anything is switched off: if this program dies half-way, the record of what to
        # switch back on already exists.
        self.directory.mkdir(parents=True, exist_ok=True)
        self.record.write_text(json.dumps({"adapters": names, "at": time.time()}), encoding="utf-8")
        failed = []
        for name in names:
            code, out = self.run(f"Disable-NetAdapter -Name {_quote(name)} -Confirm:$false -ErrorAction Stop")
            if code != 0:
                failed.append(f"{name}: {out.strip()[:120]}")
        if failed and len(failed) == len(names):
            self.record.unlink(missing_ok=True)
            return False, "No adapter could be switched off. " + " | ".join(failed)
        if failed:
            return False, (f"Switched off {len(names) - len(failed)} of {len(names)} adapters; these are STILL ON: "
                           + " | ".join(failed))
        return True, f"Switched off {len(names)} network adapter{'s' if len(names) != 1 else ''}: {', '.join(names)}."

    def release(self) -> tuple[bool, str]:
        names = self._recorded()
        if not self.isolated():
            return True, "Not isolated; nothing to switch back on."
        failed = []
        for name in names:
            code, out = self.run(f"Enable-NetAdapter -Name {_quote(name)} -Confirm:$false -ErrorAction Stop")
            if code != 0:
                failed.append(f"{name}: {out.strip()[:120]}")
        if failed:
            return False, ("Some adapters could not be switched back on (run scripts\\release-isolation.ps1 as "
                           "administrator): " + " | ".join(failed))
        self.record.unlink(missing_ok=True)
        return True, f"Switched {len(names)} network adapter{'s' if len(names) != 1 else ''} back on."

    def drill(self) -> tuple[bool, str]:
        ok, detail = self.isolate()
        if not ok:
            self.release()
            return False, "Drill stopped: " + detail
        try:
            self.sleep(DRILL_SECONDS)
        finally:
            back, back_detail = self.release()   # runs even if the wait is interrupted
        return back, (f"Drill passed. {detail} After {DRILL_SECONDS} seconds: {back_detail}" if back
                      else "Drill isolated the computer but could not reconnect it. " + back_detail)

    def carry_out(self, action: str) -> tuple[bool, str]:
        if action not in ACTIONS:
            return False, f"Refused: {action!r} is not something the responder does."
        return {"isolate": self.isolate, "release": self.release, "drill": self.drill}[action]()


def read_token(directory: Path) -> str:
    try:
        return (directory / "token").read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def serve(server_url: str, responder: Responder, *, once: bool = False,
          client: httpx.Client | None = None, sleep: Callable[[float], None] = time.sleep) -> int:
    if not _LOOPBACK.match(server_url):
        print("The responder talks only to a Sentinel server on this computer (http://127.0.0.1:<port>).", file=sys.stderr)
        return 2
    http = client or httpx.Client(timeout=10, trust_env=False)
    while True:
        token = read_token(responder.directory)
        able, problem = responder.can_act()
        if not token:
            able, problem = False, "No responder credential on this computer. Run scripts\\install-responder.ps1 again."
        try:
            resp = http.post(f"{server_url}/api/protect/responder/poll", headers={"Authorization": f"Bearer {token}"},
                             json={"version": __version__, "can_act": able, "problem": problem,
                                   "isolated": responder.isolated()})
            order = resp.json().get("order") if resp.status_code == 200 else None
            if resp.status_code == 401:
                log.warning("the server refused this responder's credential; run scripts\\install-responder.ps1 again")
        except (httpx.HTTPError, ValueError):
            order = None   # the server is not running; an isolation already in place stays in place
        if order and able and isinstance(order.get("id"), int):
            ok, detail = responder.carry_out(str(order.get("action")))
            log.info("order %s (%s): %s %s", order["id"], order.get("action"), "ok" if ok else "FAILED", detail)
            try:
                http.post(f"{server_url}/api/protect/responder/report", headers={"Authorization": f"Bearer {token}"},
                          json={"order_id": order["id"], "ok": ok, "detail": detail})
            except httpx.HTTPError:
                log.warning("could not report the result of order %s", order["id"])
        if once:
            return 0
        sleep(POLL_SECONDS)


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="sentinel-responder", description=(
        "Cuts this computer off the network, or reconnects it, when the Sentinel server on this computer says "
        "so. It can do nothing else."))
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="wait for orders from the Sentinel server on this computer")
    run.add_argument("--server", default="http://127.0.0.1:8765")
    sub.add_parser("status", help="say whether this computer is isolated and whether the responder can act")
    sub.add_parser("release", help="reconnect now, without the server (administrator)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    responder = Responder(state_dir())
    if args.command == "status":
        able, problem = responder.can_act()
        print(json.dumps({"isolated": responder.isolated(), "can_act": able, "problem": problem,
                          "credential": bool(read_token(responder.directory))}, indent=1))
        return 0
    if args.command == "release":
        able, problem = responder.can_act()
        if not able:
            print(problem, file=sys.stderr)
            return 2
        ok, detail = responder.release()
        print(detail)
        return 0 if ok else 1
    return serve(args.server, responder)


if __name__ == "__main__":
    raise SystemExit(main())
