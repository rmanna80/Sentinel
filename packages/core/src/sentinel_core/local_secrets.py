"""Where Sentinel keeps secrets on this machine: the OS credential store, or files only the owner can read.

Two rules live here because both the agent and the server need them and getting either wrong is a security
bug, not a style problem.

**The credential store is chosen by Sentinel, never by configuration.** The ``keyring`` package's normal
start-up reads ``keyringrc.cfg`` from the user's profile (and the ``PYTHON_KEYRING_BACKEND`` variable) and will
import a backend class from whatever folder that file names. That is code loaded from a user-writable
location, which the elevated agent must never do: it would hand administrator rights to anything running as
the signed-in user. :func:`credential_store` therefore instantiates the operating system's own backend
directly and never calls ``keyring.get_password`` / ``keyring.get_keyring``, so no configuration is consulted.

**Secret files are private from the moment they exist.** :func:`write_private_text` creates the file with
owner-only permissions rather than writing it and tightening it afterwards, so there is no instant at which
another local user can read it.
"""

from __future__ import annotations

import contextlib
import os
import sys
import tempfile
from pathlib import Path
from typing import Any


class NoCredentialStore(RuntimeError):
    """This machine has no usable OS credential store (common on headless Linux)."""


def credential_store() -> Any:
    """The operating system's credential store as a ``keyring`` backend instance.

    Raises :class:`NoCredentialStore` when there is none. Only backends that ship inside the ``keyring``
    package are considered; user configuration and environment variables are ignored on purpose.
    """
    try:
        if sys.platform == "win32":
            from keyring.backends.Windows import WinVaultKeyring as Backend
        elif sys.platform == "darwin":
            from keyring.backends.macOS import Keyring as Backend
        else:
            from keyring.backends.SecretService import Keyring as Backend
    except Exception as exc:  # an import can fail where the platform library is missing
        raise NoCredentialStore(str(exc)) from exc
    if not Backend.viable:
        raise NoCredentialStore("no credential store service is available on this machine")
    return Backend()


def make_private_dir(path: Path) -> Path:
    """Create a folder (and parents) that only its owner can enter, and tighten it if it already exists."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix":
        # mkdir's mode does not apply to a folder that already existed, and is subject to the umask.
        with contextlib.suppress(OSError):
            os.chmod(path, 0o700)
    return path


def write_private_text(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` so that it is never readable by anyone but the owner, even briefly.

    The content goes to a new owner-only file beside the target, which then replaces it in one step. On
    Windows the mode bits mean little; there the protection is the per-user profile folder the file lives in.
    """
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)  # mkstemp creates with mode 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
