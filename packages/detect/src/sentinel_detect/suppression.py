"""Suppression: the first, bluntest answer to the hardest problem in detection.

Every pattern a rule looks for is also something legitimate administration does. The only way a behavioural
engine is usable is if it can be told "this exact thing, from this exact tool, is expected here." That is
suppression. It is applied *after* a rule fires, so suppressing one benign source never blinds the rule to
the same behaviour from somewhere else.

This is intentionally simple — glob matches on image paths, scoped to a rule. It is not a baseline engine or
an ML model; it is the allowlist you grow as you learn your own environment. Keeping it explicit and readable
matters more than keeping it clever: every entry is a documented decision to stop looking at something.
"""

from __future__ import annotations

from pydantic import BaseModel, Field, model_validator
from sentinel_core.telemetry import Detection


class Suppression(BaseModel):
    """One documented decision to stop reporting something.

    A suppression is judged against the process that *did* the thing (the detection's primary actor), not
    against every process named in the evidence. Otherwise "trust Word" would silence a whole attack chain
    merely because Word appears somewhere in it. ``match_parent`` widens the test to the actor's direct
    parent, for the case "whatever this trusted launcher starts"; it is off unless asked for.
    """

    reason: str = Field(min_length=1, max_length=500)  # why this is expected; every entry must justify itself
    rule_id: str | None = Field(default=None, max_length=128)  # None: applies to every rule
    # Path pattern for the actor's program. ``*`` and ``?`` match within one folder name, ``**`` matches any
    # number of folders. Everything else, brackets included, is literal.
    image: str | None = Field(default=None, max_length=1024)
    path_prefix: str | None = Field(default=None, max_length=1024)  # the actor's program is inside this folder
    match_parent: bool = False
    # A pattern without a folder ("backup.exe") would match that name in any folder, including a copy an
    # attacker drops in a temporary one. That has to be asked for explicitly.
    match_name_anywhere: bool = False

    @model_validator(mode="after")
    def _is_specific(self) -> Suppression:
        if not (self.image or self.path_prefix):
            raise ValueError("a suppression must constrain by image or path_prefix")
        if self.image is not None:
            pattern = _norm(self.image)
            if not pattern.strip("*?/."):
                raise ValueError("an image pattern made only of wildcards would suppress everything")
            if "/" not in pattern and not self.match_name_anywhere:
                raise ValueError("give the program's full path, or set match_name_anywhere to match that file "
                                 "name in any folder")
        if self.path_prefix is not None and len(_norm(self.path_prefix).strip("/")) < 3:
            raise ValueError("path_prefix is too short to mean one folder")
        return self

    def matches(self, detection: Detection) -> bool:
        if self.rule_id is not None and self.rule_id != detection.rule_id:
            return False
        subjects = _subjects(detection, self.match_parent)
        if self.image is not None and any(_path_glob(self.image, s) for s in subjects):
            return True
        if self.path_prefix is not None:
            prefix = _norm(self.path_prefix).rstrip("/") + "/"  # a folder, never a name that merely starts alike
            return any(_norm(s).startswith(prefix) for s in subjects)
        return False


class SuppressionList:
    def __init__(self, suppressions: list[Suppression] | None = None) -> None:
        self._items = list(suppressions or [])

    def __len__(self) -> int:
        return len(self._items)

    def suppresses(self, detection: Detection) -> Suppression | None:
        """Return the first suppression that explains this detection away, or None to let it through."""
        for item in self._items:
            if item.matches(detection):
                return item
        return None


def _subjects(detection: Detection, with_parent: bool) -> list[str]:
    """The primary actor's program, and its parent's when asked. Empty when the actor is unknown: a
    suppression then does not apply, which is the safe direction."""
    primary = detection.process_guids[0] if detection.process_guids else None
    own = [e for e in detection.events if e.process_guid == primary]
    image = next((e.image for e in own if e.image), None)
    tree = detection.process_tree
    if image is None and tree and tree[0].process_guid == primary:
        image = tree[0].image or None
    out = [image] if image else []
    if with_parent:
        parent = next((e.parent_image for e in own if e.parent_image), None)
        if parent is None and len(tree) > 1 and tree[0].process_guid == primary:
            parent = tree[1].image or None
        if parent:
            out.append(parent)
    return out


def _norm(path: str) -> str:
    return path.replace("\\", "/").lower()


def _segment_match(pattern: str, text: str) -> bool:
    """``*`` and ``?`` within one path segment; linear-time, nothing else is special."""
    t = p = 0
    star, mark = -1, 0
    while t < len(text):
        if p < len(pattern) and (pattern[p] == "?" or pattern[p] == text[t]):
            t += 1
            p += 1
        elif p < len(pattern) and pattern[p] == "*":
            star, mark = p, t
            p += 1
        elif star >= 0:
            p = star + 1
            mark += 1
            t = mark
        else:
            return False
    return all(c == "*" for c in pattern[p:])


def _path_glob(pattern: str, path: str) -> bool:
    """Case- and slash-insensitive path match. ``*`` stays inside a folder name; ``**`` spans folders."""
    pats, parts = _norm(pattern).split("/"), _norm(path).split("/")
    if len(pats) == 1:  # a bare file name (only reachable with match_name_anywhere)
        return _segment_match(pats[0], parts[-1])
    t = p = 0
    star, mark = -1, 0
    while t < len(parts):
        if p < len(pats) and pats[p] != "**" and _segment_match(pats[p], parts[t]):
            t += 1
            p += 1
        elif p < len(pats) and pats[p] == "**":
            star, mark = p, t
            p += 1
        elif star >= 0:
            p = star + 1
            mark += 1
            t = mark
        else:
            return False
    return all(seg == "**" for seg in pats[p:])


def load_suppressions(rows: object) -> tuple[list[Suppression], list[str]]:
    """Read suppressions from configuration. Returns the valid ones and a message for each one refused."""
    good: list[Suppression] = []
    refused: list[str] = []
    if not isinstance(rows, list):
        return good, (["suppressions must be a list"] if rows else [])
    for i, row in enumerate(rows[:500]):
        try:
            good.append(Suppression.model_validate(row))
        except ValueError as exc:
            refused.append(f"suppression {i + 1}: {str(exc).splitlines()[-1].strip()[:200]}")
    return good, refused


def default_suppressions() -> SuppressionList:
    """A deliberately tiny starter list. Real environments grow their own; these are illustrative.

    Note what is *not* here: no blanket "ignore powershell" entry. Suppression is per-source, never
    per-behaviour — we stop trusting a path, not a whole class of activity.
    """
    return SuppressionList(default_suppression_items())


def default_suppression_items() -> list[Suppression]:
    return [
        Suppression(
            reason="Sentinel's own protected agent runs read-only checks that can look shell-like",
            path_prefix="C:\\Program Files\\Sentinel\\",
        ),
    ]
