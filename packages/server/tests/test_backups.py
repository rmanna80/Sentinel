"""Backups: what gets copied, what is refused, what is ever deleted, and that restoring overwrites nothing."""

from __future__ import annotations

import os
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sentinel_server.services import backups as b

T0 = datetime(2026, 12, 25, 12, 0, 0, tzinfo=UTC)


@pytest.fixture
def world(tmp_path: Path):
    data = tmp_path / "sentinel-data"
    data.mkdir()
    db = data / "sentinel.db"
    with sqlite3.connect(db) as c:
        c.execute("create table t (v text)")
        c.execute("insert into t values ('kept')")
    cases = tmp_path / "Cases"
    (cases / "2026").mkdir(parents=True)
    (cases / "report.txt").write_text("first version")
    (cases / "2026" / "notes.txt").write_text("notes")
    return {"data": data, "db": db, "cases": cases, "dest": tmp_path / "drive" / "backups", "tmp": tmp_path}


def take(world, at, folders=None, **kw):
    return b.create(db_path=world["db"], folders=[str(world["cases"])] if folders is None else folders,
                    destination=world["dest"], data_dir=world["data"], max_file_mb=kw.get("max_file_mb", 50), at=at)


def test_a_snapshot_holds_the_database_and_the_chosen_folder(world):
    snap = take(world, T0)
    root = world["dest"] / snap.id
    assert snap.complete and snap.files == 2 and snap.database
    assert (root / "files/0/report.txt").read_text() == "first version"
    assert (root / "files/0/2026/notes.txt").read_text() == "notes"
    with sqlite3.connect(root / "sentinel.db") as c:
        assert c.execute("select v from t").fetchone() == ("kept",)
    assert [s.id for s in b.list_snapshots(world["dest"])] == [snap.id]
    if os.name == "posix":
        assert (root / "sentinel.db").stat().st_mode & 0o077 == 0


def test_unchanged_files_are_linked_not_copied_again_and_changed_ones_are_copied(world):
    first = take(world, T0)
    (world["cases"] / "report.txt").write_text("second version, longer")
    second = take(world, T0 + timedelta(hours=6))
    assert second.folders[0].reused == 1                      # notes.txt did not change
    a, c = world["dest"] / first.id / "files/0", world["dest"] / second.id / "files/0"
    assert (a / "report.txt").read_text() == "first version"   # the older version is still there
    assert (c / "report.txt").read_text() == "second version, longer"
    assert (a / "2026/notes.txt").stat().st_ino == (c / "2026/notes.txt").stat().st_ino


def test_restore_makes_a_new_folder_and_never_touches_the_original(world):
    snap = take(world, T0)
    (world["cases"] / "report.txt").write_text("ENCRYPTED BY ATTACKER")
    out = b.restore_folder(world["dest"], snap.id, 0, at=T0 + timedelta(hours=1))
    restored = Path(out["restored_to"])
    assert restored.parent == world["cases"].parent and restored != world["cases"]
    assert (restored / "report.txt").read_text() == "first version"
    assert (world["cases"] / "report.txt").read_text() == "ENCRYPTED BY ATTACKER"   # left exactly as it was
    (restored / "report.txt").write_text("edited after restore")                   # and not linked to the backup
    assert (world["dest"] / snap.id / "files/0/report.txt").read_text() == "first version"
    with pytest.raises(b.BackupProblem, match="already exists"):
        b.restore_folder(world["dest"], snap.id, 0, at=T0 + timedelta(hours=1))


def test_links_are_not_followed_out_of_the_folder_and_big_files_are_skipped_by_name(world):
    secret = world["tmp"] / "elsewhere"
    secret.mkdir()
    (secret / "private.txt").write_text("not chosen")
    try:
        os.symlink(secret, world["cases"] / "shortcut", target_is_directory=True)
        os.symlink(secret / "private.txt", world["cases"] / "link.txt")
    except OSError:
        pytest.skip("this account cannot create links")
    (world["cases"] / "video.bin").write_bytes(b"x" * (2 * 1024 * 1024))
    snap = take(world, T0, max_file_mb=1)
    root = world["dest"] / snap.id / "files/0"
    assert not (root / "shortcut").exists() and not (root / "link.txt").exists() and not (root / "video.bin").exists()
    reasons = " ".join(s.reason for s in snap.folders[0].skipped)
    assert "links are not followed" in reasons and "1 MB limit" in reasons
    assert not snap.complete and snap.folders[0].skipped_count == 3 and "skipped" in snap.note


@pytest.mark.parametrize("make, message", [
    (lambda w: "relative/path", "not a full path"),
    (lambda w: str(w["tmp"] / "missing"), "does not exist"),
    (lambda w: str(w["cases"] / "report.txt"), "a file, not a folder"),
    (lambda w: str(w["data"]), "Sentinel's own data"),
    (lambda w: str(w["dest"].parent), "where backups are kept|place backups are kept"),
    (lambda w: w["cases"].anchor, "whole drive"),
    (lambda w: "  ", "full path of a folder"),
])
def test_folders_that_cannot_be_backed_up_are_refused_in_plain_words(world, make, message):
    world["dest"].mkdir(parents=True)
    with pytest.raises(b.BackupProblem, match=message):
        b.check_folder(make(world), world["dest"], world["data"])


def test_a_folder_that_vanished_is_reported_and_the_rest_is_still_backed_up(world):
    snap = take(world, T0, folders=[str(world["tmp"] / "gone"), str(world["cases"])])
    assert snap.folders[0].error and "does not exist" in snap.folders[0].error
    assert snap.folders[1].files == 2 and not snap.complete and "could not be backed up" in snap.note


def test_pruning_keeps_the_newest_and_only_deletes_folders_it_made(world):
    ids = [take(world, T0 + timedelta(hours=h)).id for h in range(4)]
    stranger = world["dest"] / "20200101-000000"          # looks like a snapshot, but has no manifest of ours
    stranger.mkdir()
    (stranger / "keep.txt").write_text("someone else's")
    other = world["dest"] / "my-own-folder"
    other.mkdir()
    removed = b.prune(world["dest"], keep=2)
    assert sorted(removed) == sorted(ids[:2])
    assert [s.id for s in b.list_snapshots(world["dest"])] == [ids[3], ids[2]]
    assert (stranger / "keep.txt").exists() and other.exists()
    assert b.prune(world["dest"], keep=0) == []            # 0 is never "delete everything"


def test_the_backup_to_trust_after_an_incident_is_the_last_one_before_it_began(world):
    for h in (0, 6, 12):
        take(world, T0 + timedelta(hours=h))
    snaps = b.list_snapshots(world["dest"])
    chosen = b.latest_before(snaps, T0 + timedelta(hours=9))
    assert chosen is not None and chosen.created_at == T0 + timedelta(hours=6)
    assert b.latest_before(snaps, T0 - timedelta(hours=1)) is None


def test_restore_refuses_names_that_are_not_backups(world):
    take(world, T0)
    for bad in ("../../etc", "20200101-000000", "x"):
        with pytest.raises(b.BackupProblem):
            b.restore_folder(world["dest"], bad, 0)
    with pytest.raises(b.BackupProblem, match="not in this backup"):
        b.restore_folder(world["dest"], b.list_snapshots(world["dest"])[0].id, 7)


def test_a_half_written_snapshot_is_never_listed(world):
    (world["dest"] / ".20261225-120000.partial").mkdir(parents=True)
    assert b.list_snapshots(world["dest"]) == []
