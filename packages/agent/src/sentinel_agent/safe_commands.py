"""The only code in the agent that starts processes."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from sentinel_core.commands import CommandSpec

from .executables import ExecutableNotFound, resolve


class CommandRefused(Exception):
    """The spec was not registered by any check, so it is never run."""


class CommandFailed(Exception):
    def __init__(self, message: str, exit_code: int | None = None, stderr: str = "") -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.stderr = stderr


class CommandNotFound(CommandFailed):
    """The program is not installed (or not in its expected, trusted location)."""


class CommandTimedOut(CommandFailed):
    pass


class CommandCancelled(CommandFailed):
    pass


@dataclass
class CommandResult:
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int


Recorder = Callable[[CommandSpec, CommandResult], None]


class SafeCommandRunner:
    """Runs registered command specs: argument lists only, absolute executables, hard timeouts."""

    def __init__(
        self,
        registered: Iterable[CommandSpec],
        cancelled: Callable[[], bool] = lambda: False,
        recorder: Recorder | None = None,
    ) -> None:
        self._registered: dict[str, CommandSpec] = {}
        for spec in registered:
            existing = self._registered.get(spec.name)
            if existing is not None and existing != spec:
                raise ValueError(f"two different commands registered under {spec.name!r}")
            self._registered[spec.name] = spec
        self._cancelled = cancelled
        self._recorder = recorder

    def is_registered(self, spec: CommandSpec) -> bool:
        return self._registered.get(spec.name) == spec

    def run(self, spec: CommandSpec, **params: object) -> CommandResult:
        if not self.is_registered(spec):
            raise CommandRefused(f"command {spec.name!r} is not registered")
        try:
            exe = resolve(spec.executable)
        except ExecutableNotFound as exc:
            raise CommandNotFound(str(exc)) from exc
        argv = [exe, *spec.render(params)]
        creationflags = 0
        if sys.platform == "win32":
            creationflags = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined, unused-ignore]
        env = _minimal_env()
        start = time.monotonic()
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            creationflags=creationflags,
            shell=False,
        )
        # Output is read as it arrives and counted against the cap while the program is still running. Waiting
        # for it to exit first would let a command that never stops writing take all of the agent's memory
        # before the cap was ever looked at.
        out = _BoundedReader(proc.stdout, spec.max_output_bytes, stop_at_limit=True)
        err = _BoundedReader(proc.stderr, _STDERR_KEEP_BYTES, stop_at_limit=False)
        deadline = start + spec.timeout
        while True:
            try:
                proc.wait(timeout=0.1)
            except subprocess.TimeoutExpired:
                pass
            if out.overflowed:
                _kill(proc)
                raise CommandFailed(f"{spec.name} produced more than {spec.max_output_bytes} bytes")
            if proc.returncode is not None:
                break
            if self._cancelled():
                _kill(proc)
                raise CommandCancelled(f"{spec.name} cancelled")
            if time.monotonic() > deadline:
                _kill(proc)
                raise CommandTimedOut(f"{spec.name} exceeded {spec.timeout:.0f}s")
        out.join()
        err.join()
        if out.overflowed:
            raise CommandFailed(f"{spec.name} produced more than {spec.max_output_bytes} bytes")
        out_b, err_b = out.data, err.data
        duration = int((time.monotonic() - start) * 1000)
        result = CommandResult(
            exit_code=proc.returncode,
            stdout=out_b.decode("utf-8", errors="replace"),
            stderr=err_b.decode("utf-8", errors="replace")[:4000],
            duration_ms=duration,
        )
        if self._recorder is not None:
            self._recorder(spec, result)
        if proc.returncode not in spec.ok_exit_codes:
            raise CommandFailed(
                f"{spec.name} exited with code {proc.returncode}",
                exit_code=proc.returncode,
                stderr=result.stderr,
            )
        return result

    def run_json(self, spec: CommandSpec, **params: object) -> Any:
        result = self.run(spec, **params)
        return parse_json_output(spec.name, result.stdout)


def parse_json_output(name: str, stdout: str) -> Any:
    text = stdout.strip().lstrip("﻿")
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise CommandFailed(f"{name} did not return valid JSON: {exc.msg}") from exc


_STDERR_KEEP_BYTES = 64 * 1024  # stderr is only ever shown as a short reason; the rest is drained and dropped


class _BoundedReader:
    """Reads a pipe on its own thread, keeping at most ``limit`` bytes.

    ``stop_at_limit`` is for stdout: going over the cap is an error, so reading stops and ``overflowed`` is
    set for the caller to act on. Without it (stderr) the pipe keeps being drained so the program cannot
    block on a full pipe, but nothing beyond the limit is kept.
    """

    def __init__(self, pipe: Any, limit: int, *, stop_at_limit: bool) -> None:
        self._pipe, self._limit, self._stop = pipe, limit, stop_at_limit
        self._chunks: list[bytes] = []
        self._size = 0
        self.overflowed = False
        self._thread = threading.Thread(target=self._run, name="sentinel-command-output", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        try:
            while chunk := self._pipe.read1(65536):
                room = self._limit - self._size
                if len(chunk) > room:
                    self.overflowed = True
                    if self._stop:
                        return
                    chunk = chunk[:max(room, 0)]
                if chunk:
                    self._chunks.append(chunk)
                    self._size += len(chunk)
        except (OSError, ValueError):  # the pipe was closed under us when the process was killed
            pass

    def join(self) -> None:
        self._thread.join(timeout=5)

    @property
    def data(self) -> bytes:
        return b"".join(self._chunks)


def _kill(proc: subprocess.Popen[bytes]) -> None:
    try:
        proc.kill()
    finally:
        try:
            proc.wait(timeout=5)
        except Exception:  # noqa: S110 - best effort cleanup after kill
            pass
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass


def windows_module_path() -> str | None:
    """PowerShell module folders only administrators can write to.

    The inherited PSModulePath starts with the user's Documents\\WindowsPowerShell\\Modules, where a planted
    module named like a built-in one (BitLocker, Defender, NetSecurity...) would be auto-loaded in place of
    the real cmdlet, including in an elevated scan. So the agent never passes the inherited value on.
    """
    from .executables import FOLDERID_PROGRAM_FILES, known_folder, windows_directory

    windows, program_files = windows_directory(), known_folder(FOLDERID_PROGRAM_FILES)
    if windows is None or program_files is None:
        return None
    return ";".join([
        str(windows / "System32" / "WindowsPowerShell" / "v1.0" / "Modules"),
        str(program_files / "WindowsPowerShell" / "Modules"),
    ])


_KEEP_ENV = frozenset(k.upper() for k in (
    "SystemRoot", "windir", "ComSpec", "PATHEXT", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "APPDATA",
    "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ALLUSERSPROFILE", "USERNAME", "USERDOMAIN",
    "COMPUTERNAME", "HOME", "LANG", "LC_ALL", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS",
))


def _minimal_env() -> dict[str, str]:
    """The environment for child processes: a short allowlist, with security-relevant values pinned.

    Names are compared case-insensitively because Windows reports them in upper case.
    """
    env = {k.upper() if sys.platform == "win32" else k: v for k, v in os.environ.items() if k.upper() in _KEEP_ENV}
    if sys.platform == "win32":
        from .executables import windows_directory

        windows = windows_directory()
        if windows is not None:  # the real Windows folder from the OS, never a per-user override
            env["SYSTEMROOT"] = env["WINDIR"] = str(windows)
            system32 = windows / "System32"
            env["COMSPEC"] = str(system32 / "cmd.exe")
            env["PATH"] = ";".join(str(p) for p in (system32, windows, system32 / "Wbem",
                                                     system32 / "WindowsPowerShell" / "v1.0"))
        module_path = windows_module_path()
        if module_path:
            env["PSMODULEPATH"] = module_path
        return env
    env["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin"
    env.setdefault("LANG", "C.UTF-8")
    env["LC_ALL"] = "C.UTF-8"  # stable, parseable tool output
    env["SYSTEMD_PAGER"] = ""
    return env


def as_list(value: Any) -> list[Any]:
    """PowerShell's ConvertTo-Json returns a bare object for one item and null for none."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]
