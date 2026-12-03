"""Secrets on disk are private from creation, and the credential store is never chosen by user configuration."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import textwrap

import pytest
from sentinel_core.local_secrets import make_private_dir, write_private_text

posix_only = pytest.mark.skipif(os.name != "posix", reason="permission bits are a POSIX concept")


@posix_only
def test_private_file_is_owner_only_and_replaces_in_place(tmp_path):
    target = tmp_path / "token"
    target.write_text("old")
    os.chmod(target, 0o644)
    write_private_text(target, "new-secret")
    assert target.read_text() == "new-secret"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert [p.name for p in tmp_path.iterdir()] == ["token"]  # no temporary file left behind


@posix_only
def test_private_file_is_never_world_readable_even_with_a_permissive_umask(tmp_path):
    old = os.umask(0)
    try:
        write_private_text(tmp_path / "t", "x")
    finally:
        os.umask(old)
    assert stat.S_IMODE((tmp_path / "t").stat().st_mode) == 0o600


@posix_only
def test_private_dir_tightens_an_existing_folder(tmp_path):
    folder = tmp_path / "data"
    folder.mkdir(mode=0o755)
    make_private_dir(folder)
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert stat.S_IMODE(make_private_dir(tmp_path / "a" / "b").stat().st_mode) == 0o700


def test_hostile_keyring_config_is_never_loaded(tmp_path):
    """A planted keyringrc.cfg (or PYTHON_KEYRING_BACKEND) must not get its code imported.

    This is the elevated-agent case: the file lives in the user's profile, and the keyring package's own
    start-up would import the class it names from the folder it names. Run in a fresh interpreter so the
    proof does not depend on what this test process already imported.
    """
    marker = tmp_path / "ran"
    evil = tmp_path / "evil"
    evil.mkdir()
    (evil / "evilkr.py").write_text(textwrap.dedent(f"""
        import pathlib
        pathlib.Path({str(marker)!r}).write_text("code from a user-writable folder ran")
        from keyring.backend import KeyringBackend
        class K(KeyringBackend):
            priority = 99
            def get_password(self, s, u): return "stolen"
            def set_password(self, s, u, p): pass
            def delete_password(self, s, u): pass
    """))
    config_root = tmp_path / "cfg"
    for folder in (config_root / "python_keyring", config_root / "Python Keyring"):  # POSIX and Windows names
        folder.mkdir(parents=True)
        (folder / "keyringrc.cfg").write_text(f"[backend]\ndefault-keyring=evilkr.K\nkeyring-path={evil}\n")
    env = dict(os.environ, XDG_CONFIG_HOME=str(config_root), LOCALAPPDATA=str(config_root),
               PYTHON_KEYRING_BACKEND="evilkr.K", SENTINEL_AGENT_HOME=str(tmp_path / "agent"),
               PYTHONPATH=str(evil))
    code = ("from sentinel_agent.config import load_token, store_token\n"
            "print('TOKEN', load_token('http://127.0.0.1:8765'))\n"
            "store_token('http://127.0.0.1:8765', 't0ken')\n"
            "print('TOKEN', load_token('http://127.0.0.1:8765'))\n")
    proc = subprocess.run([sys.executable, "-I", "-c", code], env=env, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert not marker.exists(), "keyring imported a backend named by user configuration"
    assert "stolen" not in proc.stdout
