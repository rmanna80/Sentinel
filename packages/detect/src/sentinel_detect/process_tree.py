"""The process tree: the memory the detection engine keeps about what is running.

Almost every interesting behaviour is a *relationship* between processes — "a document opened a shell",
"that shell's child reached the internet". To see those you need lineage, and lineage means remembering
every process creation and tying children to parents. This module is that memory.

Processes are keyed by GUID, never PID. Windows reuses a PID within seconds of a process exiting, so a PID
is ambiguous the moment you store it; a GUID is unique for the life of the machine. Exited processes are
kept (marked exited) rather than deleted, because events about a process can still arrive just after it dies
and because a detection needs to describe ancestry that may already be gone. The store is bounded: once it
is full, the oldest exited processes are evicted first so that live lineage is preserved.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sentinel_core.telemetry import EventKind, ProcessSnapshot, TelemetryEvent


@dataclass
class ProcessNode:
    process_guid: str
    pid: int
    image: str = ""
    command_line: str | None = None
    user: str | None = None
    parent_guid: str | None = None
    parent_image: str | None = None
    start_ts: datetime | None = None
    exited: bool = False
    exit_ts: datetime | None = None
    synthesized: bool = False  # inferred from a non-create event, not from an observed creation

    @property
    def image_name(self) -> str:
        """The executable's base name, lower-cased (``C:\\Windows\\System32\\cmd.exe`` -> ``cmd.exe``)."""
        return _basename(self.image)

    def snapshot(self) -> ProcessSnapshot:
        return ProcessSnapshot(
            process_guid=self.process_guid, pid=self.pid, image=self.image,
            command_line=self.command_line, user=self.user, parent_guid=self.parent_guid,
        )


def _basename(path: str | None) -> str:
    if not path:
        return ""
    # Windows paths use backslashes; be tolerant of forward slashes too.
    tail = path.replace("\\", "/").rsplit("/", 1)[-1]
    return tail.lower()


NODE_COMMAND_LINE_MAX = 2048  # what the tree remembers of a command line; the event itself keeps all of it


class ProcessTree:
    def __init__(self, max_nodes: int = 100_000) -> None:
        self.max_nodes = max_nodes
        self._nodes: OrderedDict[str, ProcessNode] = OrderedDict()  # insertion order drives eviction
        self._exited: OrderedDict[str, None] = OrderedDict()  # exited GUIDs, oldest exit first

    def __len__(self) -> int:
        return len(self._nodes)

    def ingest(self, event: TelemetryEvent) -> ProcessNode:
        """Update the tree from one event and return the acting process's node.

        A ``process_create`` records a real node. Any other event whose process we have never seen records a
        *synthesized* stub (the collector may have started mid-stream), so the acting process is always
        resolvable even when its creation was missed.
        """
        if event.kind is EventKind.PROCESS_CREATE:
            command_line = event.command_line
            if command_line is not None and len(command_line) > NODE_COMMAND_LINE_MAX:
                command_line = command_line[:NODE_COMMAND_LINE_MAX]
            return self._put(ProcessNode(
                process_guid=event.process_guid, pid=event.pid, image=event.image,
                command_line=command_line, user=event.user,
                parent_guid=event.parent_guid, parent_image=event.parent_image, start_ts=event.ts,
            ))

        node = self._nodes.get(event.process_guid)
        if node is None:
            node = self._put(ProcessNode(
                process_guid=event.process_guid, pid=event.pid, image=event.image,
                user=event.user, start_ts=event.ts, synthesized=True,
            ))
        if event.kind is EventKind.PROCESS_EXIT and not node.exited:
            node.exited = True
            node.exit_ts = event.ts
            self._exited[node.process_guid] = None
        return node

    def _put(self, node: ProcessNode) -> ProcessNode:
        # A repeated create for the same GUID (should not happen) just refreshes the existing node.
        self._nodes.pop(node.process_guid, None)
        self._exited.pop(node.process_guid, None)
        self._nodes[node.process_guid] = node
        self._evict_if_needed()
        return node

    def _evict_if_needed(self) -> None:
        """Make room one node at a time, in constant time.

        Exited processes go first, oldest exit first, so live lineage is kept as long as possible. Only when
        nothing has exited (a collector that reports no exits, or an implausible number of live processes)
        is the oldest node dropped regardless. A full tree is the steady state of a long-running sensor, so
        this path runs on every insert and must not scan.
        """
        while len(self._nodes) > self.max_nodes:
            if self._exited:
                guid, _ = self._exited.popitem(last=False)
                self._nodes.pop(guid, None)
            else:
                self._nodes.popitem(last=False)

    def get(self, guid: str | None) -> ProcessNode | None:
        return self._nodes.get(guid) if guid else None

    def ancestry(self, guid: str | None, max_depth: int = 64) -> list[ProcessNode]:
        """The acting process followed by its ancestors, nearest first. Stops at an unknown parent or a cycle."""
        chain: list[ProcessNode] = []
        seen: set[str] = set()
        current = self.get(guid)
        while current is not None and current.process_guid not in seen and len(chain) < max_depth:
            chain.append(current)
            seen.add(current.process_guid)
            current = self.get(current.parent_guid)
        return chain

    def snapshot(self, guid: str | None) -> list[ProcessSnapshot]:
        return [node.snapshot() for node in self.ancestry(guid)]

    # ------------------------------------------------------------------ surviving a restart
    def to_state(self, limit: int = 20_000) -> list[dict[str, Any]]:
        """The newest ``limit`` processes as plain data, oldest first, for saving between runs."""
        nodes = list(self._nodes.values())[-limit:]
        return [{
            "g": n.process_guid, "p": n.pid, "i": n.image, "c": n.command_line, "u": n.user, "pg": n.parent_guid,
            "pi": n.parent_image, "s": n.start_ts.isoformat() if n.start_ts else None,
            "x": n.exit_ts.isoformat() if n.exit_ts else (True if n.exited else None), "y": n.synthesized,
        } for n in nodes]

    def load_state(self, rows: Any) -> int:
        """Restore what :meth:`to_state` saved. The file is on disk and may be damaged or edited, so every
        row is checked and a bad one is skipped; nothing here can raise because of its content."""
        loaded = 0
        if not isinstance(rows, list):
            return 0
        for row in rows[-self.max_nodes:]:
            try:
                guid, pid = row["g"], row["p"]
                if not isinstance(guid, str) or not 0 < len(guid) <= 128 or not isinstance(pid, int) or pid < 0:
                    continue
                exit_mark = row.get("x")
                node = ProcessNode(
                    process_guid=guid, pid=pid, image=_text(row.get("i"), 1024) or "",
                    command_line=_text(row.get("c"), NODE_COMMAND_LINE_MAX), user=_text(row.get("u"), 256),
                    parent_guid=_text(row.get("pg"), 128), parent_image=_text(row.get("pi"), 1024),
                    start_ts=_when(row.get("s")), exited=bool(exit_mark),
                    exit_ts=_when(exit_mark) if isinstance(exit_mark, str) else None,
                    synthesized=bool(row.get("y")),
                )
            except (KeyError, TypeError, ValueError, AttributeError):
                continue
            self._put(node)
            if node.exited:
                self._exited[node.process_guid] = None
            loaded += 1
        return loaded


def _text(value: Any, limit: int) -> str | None:
    return value[:limit] if isinstance(value, str) else None


def _when(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    parsed = datetime.fromisoformat(value)
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)
