"""The engine: feed it events, get back detections.

It owns the process tree, runs every rule against each event, and then does the two jobs that keep output
usable rather than overwhelming: it drops detections a suppression explains away, and it throttles repeats of
the same behaviour so one noisy condition does not become a thousand alerts. Everything is driven by the
event stream's own clock, so a replay of recorded events produces exactly the same detections every time —
which is what makes the whole thing testable and measurable.
"""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from sentinel_core.telemetry import Detection, TelemetryEvent

from .process_tree import ProcessTree
from .rules import Rule, default_rules
from .suppression import SuppressionList, default_suppressions

log = logging.getLogger(__name__)

_PRUNE_EVERY = 1024  # detections surfaced between sweeps of the dedup map


class Engine:
    def __init__(
        self,
        rules: list[Rule] | None = None,
        suppressions: SuppressionList | None = None,
        tree: ProcessTree | None = None,
        dedup_window: timedelta = timedelta(hours=1),
        max_future_skew: timedelta | None = timedelta(days=1),
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.tree = tree if tree is not None else ProcessTree()
        self.rules = rules if rules is not None else default_rules()
        self.suppressions = suppressions if suppressions is not None else default_suppressions()
        self.dedup_window = dedup_window
        # An event stamped further in the future than this (against the real clock) is discarded: every
        # rule's time window is driven by event time, so one absurd timestamp would otherwise expire all
        # in-flight state. ``None`` disables the check. Old timestamps are fine: recordings are replayed.
        self.max_future_skew = max_future_skew
        self._clock = clock or (lambda: datetime.now(UTC))
        self._last_emit: dict[str, datetime] = {}  # dedup_key -> last emitted detection time
        self._emits_since_prune = 0
        self.rule_errors: Counter[str] = Counter()  # rule id -> how many events it failed on
        self.dropped_future_events = 0

    def feed(self, event: TelemetryEvent) -> list[Detection]:
        """Process one event in order and return the detections it surfaced (usually none).

        Never raises because of the event's content: a rule that fails on one event is counted in
        ``rule_errors`` and the other rules still see it. One hostile or malformed record must not be able to
        stop the sensor.
        """
        if self.max_future_skew is not None and event.ts > self._clock() + self.max_future_skew:
            self.dropped_future_events += 1
            if self.dropped_future_events == 1:
                log.warning("ignoring telemetry stamped in the future (%s); check the machine's clock", event.ts)
            return []
        self.tree.ingest(event)
        raw: list[Detection] = []
        for rule in self.rules:
            try:
                rule.observe(event, self.tree, raw.append)
            except Exception:
                self.rule_errors[rule.id] += 1
                if self.rule_errors[rule.id] == 1:  # the first failure carries the traceback; the rest are counted
                    log.exception("detection rule %s failed on an event (kind=%s, seq=%s)", rule.id,
                                  event.kind.value, event.seq)

        surfaced: list[Detection] = []
        for detection in raw:
            if self.suppressions.suppresses(detection) is not None:
                continue
            if self._throttled(detection):
                continue
            self._last_emit[detection.dedup_key] = detection.last_ts
            self._emits_since_prune += 1
            surfaced.append(detection)
        if self._emits_since_prune >= _PRUNE_EVERY:
            self._prune(event.ts)
        return surfaced

    def _prune(self, now: datetime) -> None:
        """Forget dedup entries older than the window; without this the map grows for the life of the agent."""
        self._emits_since_prune = 0
        cutoff = now - self.dedup_window
        for key in [k for k, last in self._last_emit.items() if last < cutoff]:
            del self._last_emit[key]

    # ------------------------------------------------------------------ surviving a restart
    STATE_VERSION = 1

    def snapshot(self, max_processes: int = 20_000) -> dict[str, Any]:
        """What the engine must remember across a restart, as plain data.

        Two things: the process tree (so a process that started before the restart still has its ancestry)
        and the record of what was already reported (so the same behaviour is not reported twice), plus
        whatever a rule has learned (a baseline). Chains a
        multi-event rule was half way through are *not* included: a restart still forgets those.
        """
        return {
            "version": self.STATE_VERSION,
            "tree": self.tree.to_state(max_processes),
            "reported": {key: ts.isoformat() for key, ts in self._last_emit.items()},
            # Rules that keep something worth saving (a learned baseline) say so by having to_state/load_state.
            "rules": {rule.id: rule.to_state() for rule in self.rules if hasattr(rule, "to_state")},
        }

    def restore(self, state: Any) -> tuple[int, int]:
        """Load a :meth:`snapshot`. Returns (processes, reported keys) restored; ignores anything malformed."""
        if not isinstance(state, dict) or state.get("version") != self.STATE_VERSION:
            return 0, 0
        processes = self.tree.load_state(state.get("tree"))
        reported = 0
        entries = state.get("reported")
        for key, stamp in (entries.items() if isinstance(entries, dict) else ()):
            try:
                when = datetime.fromisoformat(stamp)
            except (TypeError, ValueError):
                continue
            if isinstance(key, str) and len(key) <= 1024 and when.tzinfo is not None:
                self._last_emit[key] = when
                reported += 1
        saved = state.get("rules")
        for rule in self.rules:
            if isinstance(saved, dict) and rule.id in saved and hasattr(rule, "load_state"):
                rule.load_state(saved[rule.id])
        return processes, reported

    def feed_stream(self, events: Iterable[TelemetryEvent]) -> list[Detection]:
        """Replay a whole stream. Events are sorted by (time, sequence) so ordering is deterministic."""
        out: list[Detection] = []
        for event in sorted(events, key=lambda e: (e.ts, e.seq)):
            out.extend(self.feed(event))
        return out

    def _throttled(self, detection: Detection) -> bool:
        previous = self._last_emit.get(detection.dedup_key)
        if previous is None:
            return False
        return (detection.last_ts - previous) < self.dedup_window
