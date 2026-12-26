"""Automatic, versioned backups of Sentinel's own data and of folders the owner chooses.

What a backup is: a dated folder (a "snapshot") holding a consistent copy of Sentinel's database, a copy of
each chosen folder, and a manifest listing exactly what was copied and what was skipped. A file that has not
changed since the previous snapshot is hard-linked to it, so twenty snapshots of an unchanged folder cost
about the space of one.

What it is not:

* Not a copy of the whole computer. Windows and its programs are not backed up; use Windows' own backup
  for that.
* Not protection on its own if the snapshots sit on the same disk as the originals. A failed disk, or an
  attacker who can write to that disk, takes both. The destination should be another drive; the status
  reported here says plainly when it is not.

Restoring never overwrites anything. A restore copies a snapshot's version of a folder into a NEW folder
beside the original, and a person asks for each one. Nothing here deletes or changes the owner's files; the
only thing ever deleted is an old snapshot this module itself created, when more than ``keep`` exist.

Nothing in this module is reachable by the AI assistant.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from ..models import now

log = logging.getLogger(__name__)

MANIFEST = "manifest.json"
MARKER = "sentinel-backup"          # written into every manifest; retention only ever deletes folders with it
_STAMP = re.compile(r"^\d{8}-\d{6}$")
MAX_FILES = 200_000                 # a runaway folder stops the snapshot with a clear message, not a full disk
MAX_NAMED = 50                      # how many skipped paths a manifest lists by name


class Skipped(BaseModel):
    path: str
    reason: str


class FolderResult(BaseModel):
    source: str
    stored_as: str          # sub-folder of the snapshot
    files: int
    bytes: int
    reused: int             # unchanged since the previous snapshot, so linked and not copied again
    skipped_count: int
    skipped: list[Skipped]  # the first MAX_NAMED
    error: str | None = None


class Snapshot(BaseModel):
    id: str                 # the folder name: UTC date and time
    created_at: datetime
    database: bool
    database_bytes: int
    folders: list[FolderResult]
    files: int
    bytes: int
    complete: bool
    note: str


class BackupProblem(Exception):
    """Something the owner can fix: said in plain words."""


def default_destination(data_dir: Path) -> Path:
    return data_dir / "backups"


def check_folder(path_text: str, destination: Path, data_dir: Path) -> Path:
    """The folder to back up, or a plain reason why it cannot be one."""
    if not path_text.strip():
        raise BackupProblem("Enter the full path of a folder.")
    path = Path(path_text).expanduser()
    if not path.is_absolute():
        raise BackupProblem(f"{path_text!r} is not a full path. Give the whole path, such as C:\\Cases.")
    try:
        resolved = path.resolve(strict=True)
    except OSError:
        raise BackupProblem(f"{path_text!r} does not exist on this computer.") from None
    if not resolved.is_dir():
        raise BackupProblem(f"{path_text!r} is a file, not a folder.")
    if resolved == Path(resolved.anchor):
        raise BackupProblem("A whole drive cannot be backed up here. Pick the folders that matter.")
    for own, what in ((destination.resolve(), "the place backups are kept"), (data_dir.resolve(), "Sentinel's own data")):
        if resolved == own or own in resolved.parents or resolved in own.parents:
            raise BackupProblem(f"{path_text!r} contains or sits inside {what}; a backup cannot include itself.")
    return resolved


def same_drive(a: Path, b: Path) -> bool:
    """Whether two paths are on the same disk volume (so one failure or one attacker reaches both)."""
    try:
        return os.stat(a).st_dev == os.stat(b).st_dev
    except OSError:
        return a.anchor.lower() == b.anchor.lower()


def list_snapshots(destination: Path) -> list[Snapshot]:
    out: list[Snapshot] = []
    if not destination.is_dir():
        return out
    for child in sorted(destination.iterdir(), reverse=True):
        snap = _read(child)
        if snap is not None:
            out.append(snap)
    return out


def _read(folder: Path) -> Snapshot | None:
    if not (folder.is_dir() and _STAMP.match(folder.name)):
        return None
    try:
        raw = json.loads((folder / MANIFEST).read_text(encoding="utf-8"))
        if raw.get("marker") != MARKER:
            return None
        return Snapshot.model_validate(raw["snapshot"])
    except (OSError, ValueError, KeyError):
        return None  # half-written or not ours: never listed, never restored from, never deleted


def create(*, db_path: Path | None, folders: list[str], destination: Path, data_dir: Path,
           max_file_mb: int, at: datetime | None = None) -> Snapshot:
    """Take one snapshot. Slow (it copies files); the caller must not hold a database transaction open."""
    t = at or now()
    destination.mkdir(parents=True, exist_ok=True)
    _private(destination)
    previous = next(iter(list_snapshots(destination)), None)
    stamp = t.strftime("%Y%m%d-%H%M%S")
    work = destination / f".{stamp}.partial"   # renamed into place only once the manifest is written
    final = destination / stamp
    if final.exists() or work.exists():
        raise BackupProblem("A backup with this exact time already exists; try again in a moment.")
    work.mkdir()
    _private(work)
    try:
        database_bytes = _copy_database(db_path, work / "sentinel.db") if db_path else 0
        results: list[FolderResult] = []
        budget = [MAX_FILES]
        for index, text in enumerate(folders):
            stored = f"files/{index}"
            try:
                source = check_folder(text, destination, data_dir)
            except BackupProblem as exc:
                results.append(FolderResult(source=text, stored_as=stored, files=0, bytes=0, reused=0,
                                            skipped_count=0, skipped=[], error=str(exc)))
                continue
            before = _previous_copy(destination, previous, text)
            results.append(_copy_tree(source, work / stored, stored, text, before, max_file_mb * 1024 * 1024, budget))
        failed = [r for r in results if r.error]
        skipped = sum(r.skipped_count for r in results)
        note = "Everything chosen was copied."
        if failed:
            note = f"{len(failed)} folder{'s' if len(failed) != 1 else ''} could not be backed up: {failed[0].error}"
        elif skipped:
            note = f"{skipped} file{'s' if skipped != 1 else ''} were skipped; the reasons are listed."
        snap = Snapshot(id=stamp, created_at=t, database=bool(db_path), database_bytes=database_bytes,
                        folders=results, files=sum(r.files for r in results),
                        bytes=database_bytes + sum(r.bytes for r in results),
                        complete=not failed and not skipped, note=note)
        (work / MANIFEST).write_text(
            json.dumps({"marker": MARKER, "snapshot": snap.model_dump(mode="json")}, indent=1), encoding="utf-8")
        os.replace(work, final)
        return snap
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise


def _private(path: Path) -> None:
    try:
        path.chmod(0o700)
    except OSError:  # pragma: no cover - a filesystem without POSIX permissions
        pass


def _copy_database(src: Path, dst: Path) -> int:
    """A consistent copy while the server is running, readable by its owner only (it holds password hashes)."""
    os.close(os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    source = sqlite3.connect(f"file:{src.as_posix()}?mode=ro", uri=True)
    target = sqlite3.connect(dst)
    try:
        source.backup(target)
    finally:
        target.close()
        source.close()
    return dst.stat().st_size


def _previous_copy(destination: Path, previous: Snapshot | None, source: str) -> Path | None:
    if previous is None:
        return None
    match = next((f for f in previous.folders if f.source == source and not f.error), None)
    return destination / previous.id / match.stored_as if match else None


def _copy_tree(source: Path, target: Path, stored: str, label: str, before: Path | None, max_bytes: int,
               budget: list[int]) -> FolderResult:
    files = size = reused = skipped_count = 0
    skipped: list[Skipped] = []

    def skip(path: Path, reason: str) -> None:
        nonlocal skipped_count
        skipped_count += 1
        if len(skipped) < MAX_NAMED:
            skipped.append(Skipped(path=str(path), reason=reason))

    target.mkdir(parents=True)
    # followlinks=False: a link is never followed out of the chosen folder, so a planted link cannot make the
    # backup read (or later restore) something outside what the owner picked.
    def unreadable(exc: OSError) -> None:
        skip(Path(exc.filename or source), "could not be opened")

    for root, dirs, names in os.walk(source, followlinks=False, onerror=unreadable):
        here = Path(root)
        for d in list(dirs):
            if (here / d).is_symlink():
                dirs.remove(d)
                skip(here / d, "a link to somewhere else; links are not followed")
        rel = here.relative_to(source)
        (target / rel).mkdir(parents=True, exist_ok=True)
        for name in names:
            path = here / name
            if budget[0] <= 0:
                skip(path, f"more than {MAX_FILES:,} files; choose smaller folders")
                continue
            try:
                st = path.lstat()
                if path.is_symlink() or not path.is_file():
                    skip(path, "a link or special file, not an ordinary file")
                    continue
                if st.st_size > max_bytes:
                    skip(path, f"larger than the {max_bytes // (1024 * 1024)} MB limit per file")
                    continue
                out = target / rel / name
                old = before / rel / name if before is not None else None
                if old is not None and _unchanged(old, st):
                    try:
                        os.link(old, out)
                        reused += 1
                    except OSError:
                        shutil.copy2(path, out)
                else:
                    shutil.copy2(path, out)
                files += 1
                size += st.st_size
                budget[0] -= 1
            except OSError as exc:
                skip(path, f"could not be read ({exc.strerror or type(exc).__name__}); it may be open in another program")
    return FolderResult(source=label, stored_as=stored, files=files, bytes=size, reused=reused,
                        skipped_count=skipped_count, skipped=skipped)


def _unchanged(old: Path, st: os.stat_result) -> bool:
    try:
        o = old.lstat()
    except OSError:
        return False
    return o.st_size == st.st_size and int(o.st_mtime) == int(st.st_mtime) and not old.is_symlink()


def prune(destination: Path, keep: int) -> list[str]:
    """Remove the oldest snapshots beyond ``keep``. Only folders this module created are ever touched."""
    removed: list[str] = []
    if keep < 1:
        return removed
    for snap in list_snapshots(destination)[keep:]:
        folder = destination / snap.id
        if _read(folder) is None or folder.is_symlink() or folder.parent.resolve() != destination.resolve():
            continue
        shutil.rmtree(folder, ignore_errors=True)
        removed.append(snap.id)
    return removed


def latest_before(snapshots: list[Snapshot], moment: datetime) -> Snapshot | None:
    """The newest snapshot taken before ``moment``: the one to trust after something went wrong then."""
    return next((s for s in snapshots if s.created_at < moment), None)


def restore_folder(destination: Path, snapshot_id: str, index: int, *, at: datetime | None = None) -> dict[str, Any]:
    """Copy one folder out of a snapshot into a NEW folder beside the original. Nothing is overwritten."""
    if not _STAMP.match(snapshot_id):
        raise BackupProblem("That is not a backup this computer made.")
    snap = _read(destination / snapshot_id)
    if snap is None:
        raise BackupProblem("That backup no longer exists.")
    if not 0 <= index < len(snap.folders) or snap.folders[index].error:
        raise BackupProblem("That folder is not in this backup.")
    entry = snap.folders[index]
    stored = (destination / snapshot_id / entry.stored_as).resolve()
    if destination.resolve() not in stored.parents or not stored.is_dir():
        raise BackupProblem("That backup is damaged; its files are not where its list says.")
    original = Path(entry.source)
    label = (at or now()).strftime("%Y-%m-%d %H%M")
    target = original.with_name(f"{original.name} (restored from {snap.created_at:%Y-%m-%d %H%M}, made {label})")
    if target.exists():
        raise BackupProblem(f"{target} already exists. Rename or remove it, then restore again.")
    try:
        # copy, never link: the restored files must not share storage with the backup they came from
        shutil.copytree(stored, target, symlinks=False, copy_function=shutil.copy2)
    except OSError as exc:
        shutil.rmtree(target, ignore_errors=True)
        raise BackupProblem(f"Could not write to {target.parent}: {exc.strerror or exc}.") from exc
    return {"restored_to": str(target), "files": entry.files, "from_backup": snap.id, "original": entry.source}
