"""Keep Sentinel X's memory across an agent restart.

Without this, stopping the agent (an update, a reboot, a crash) loses three things: detections that were
waiting for the server, the process tree that gives later events their ancestry, and the record of what was
already reported. The first is a lost alert. The second makes lineage rules blind to anything whose parent
started before the restart. The third produces duplicates.

One private file in the agent's folder holds all three. It is written atomically, so a crash in the middle of
a save leaves the previous file intact. Command lines are redacted before they are written. Loading is
forgiving on purpose: the file may be from an older version, cut short, or edited, and none of that may stop
the agent from starting; whatever cannot be read is dropped and said so in the log.

Not saved: the chains multi-event rules are half way through. Those live inside the rules, and a restart
still forgets them (a chain that straddles a restart is missed).
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from sentinel_core.local_secrets import write_private_text
from sentinel_core.redaction import redact_text
from sentinel_core.telemetry import Detection
from sentinel_detect import Engine

from .auditd import MAX_TRACKED_PIDS, AuditState
from .pump import MAX_OUTBOX, outbox

log = logging.getLogger(__name__)

FILE_NAME = "sentinel-x-state.json"
MAX_FILE_BYTES = 64 * 1024 * 1024
FORMAT = 1


def save(path: Path, engine: Engine, audit_state: AuditState | None = None) -> None:
    """Write the engine's memory and the undelivered detections. Raises OSError if the file cannot be written."""
    state = engine.snapshot()
    for row in state["tree"]:
        if row.get("c"):
            row["c"] = redact_text(row["c"])[0]
    body: dict[str, Any] = {
        "format": FORMAT,
        "engine": state,
        "outbox": [d.model_dump(mode="json") for d in outbox(engine)[-MAX_OUTBOX:]],
    }
    if audit_state is not None:
        body["audit"] = {"seq": audit_state.seq,
                         "pids": [[pid, guid, audit_state.images.get(pid, "")]
                                  for pid, guid in audit_state.guids.items()]}
    write_private_text(path, json.dumps(body, separators=(",", ":")))


def load(path: Path, engine: Engine, audit_state: AuditState | None = None) -> dict[str, int]:
    """Restore what :func:`save` wrote. Never raises; returns how much was restored of each kind."""
    restored = {"processes": 0, "reported": 0, "outbox": 0, "pids": 0}
    try:
        if not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
            return restored
        body = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        log.warning("saved Sentinel X state could not be read and is ignored: %s", str(exc)[:200])
        return restored
    if not isinstance(body, dict) or body.get("format") != FORMAT:
        log.warning("saved Sentinel X state is from a different version and is ignored")
        return restored
    restored["processes"], restored["reported"] = engine.restore(body.get("engine"))

    waiting = outbox(engine)
    rows = body.get("outbox")
    for row in (rows[-MAX_OUTBOX:] if isinstance(rows, list) else ()):
        try:
            waiting.append(Detection.model_validate(row))
            restored["outbox"] += 1
        except ValidationError:
            continue

    audit = body.get("audit")
    if audit_state is not None and isinstance(audit, dict):
        seq = audit.get("seq")
        if isinstance(seq, int) and 0 <= seq < 2**62:
            audit_state.seq = max(audit_state.seq, seq)
        pids = audit.get("pids")
        for row in (pids[-MAX_TRACKED_PIDS:] if isinstance(pids, list) else ()):
            if (isinstance(row, list) and len(row) == 3 and isinstance(row[0], int) and row[0] > 0
                    and isinstance(row[1], str) and len(row[1]) <= 128 and isinstance(row[2], str)):
                audit_state.guids[row[0]] = row[1]
                if row[2]:
                    audit_state.images[row[0]] = row[2][:1024]
                restored["pids"] += 1
    return restored
