"""One telemetry cycle: collect new events, correlate them, ship any detections.

Kept as a small function so the agent's run loop stays simple and this logic is testable with a stub
collector and a stub client. The engine is long-lived (it holds the process tree and in-flight rule state
across cycles); the collector and client are passed in each cycle.

Delivery is at-least-once. A detection goes into an outbox when the engine produces it and leaves only when
the server has confirmed the batch. That matters because the engine remembers what it has already reported:
if a send failed and the detections were simply dropped, re-reading the same events would produce nothing the
second time, and the detection would be lost for good. The server ignores a detection it already has, so
sending one twice is harmless.
"""

from __future__ import annotations

import logging
from typing import Any, Protocol
from weakref import WeakKeyDictionary

from sentinel_core.telemetry import Detection, redact_detection
from sentinel_detect import Engine

from .collector import Collector

log = logging.getLogger(__name__)

MAX_OUTBOX = 2000  # detections kept while the server is unreachable; beyond this the oldest are dropped
_outboxes: WeakKeyDictionary[Engine, list[Detection]] = WeakKeyDictionary()


class _Shipper(Protocol):
    def send_detections(self, detections: list[Detection]) -> None: ...


def outbox(engine: Engine) -> list[Detection]:
    """Detections this engine produced that the server has not confirmed yet."""
    return _outboxes.setdefault(engine, [])


_stats: WeakKeyDictionary[Engine, dict[str, Any]] = WeakKeyDictionary()


def cycle_stats(engine: Engine) -> dict[str, Any]:
    """Numbers about the engine's last collection cycle, for the sensor's health report."""
    return _stats.setdefault(engine, {"events": 0, "newest": None})


def correlate(collector: Collector, engine: Engine) -> int:
    """Read the events available now and feed them to the engine. New detections go to the outbox.

    Returns how many detections were added. Once this returns, the events are fully accounted for (anything
    they produced is waiting in the outbox), so the caller may advance its cursor whether or not the server
    can be reached.
    """
    waiting = outbox(engine)
    events = collector.collect()
    stats = cycle_stats(engine)
    stats["events"] = len(events)
    if events:
        newest = max(e.ts for e in events)
        stats["newest"] = max(newest, stats["newest"]) if stats.get("newest") else newest
    # Secrets are removed before a detection leaves the engine's hands: command lines are where they hide.
    fresh = [redact_detection(d) for d in engine.feed_stream(events)]
    waiting.extend(fresh)
    if len(waiting) > MAX_OUTBOX:
        dropped = len(waiting) - MAX_OUTBOX
        del waiting[:dropped]
        log.error("the server has been unreachable for too long: %d undelivered detection(s) were dropped", dropped)
    return len(fresh)


def deliver(engine: Engine, client: _Shipper) -> list[Detection]:
    """Send everything in the outbox. Returns what the server confirmed; raises if the send fails."""
    waiting = outbox(engine)
    if not waiting:
        return []
    batch = list(waiting)
    client.send_detections(batch)
    del waiting[:len(batch)]
    return batch


def run_cycle(collector: Collector, engine: Engine, client: _Shipper) -> list[Detection]:
    """Collect, correlate and ship in one step.

    Returns the detections the server confirmed in this cycle. Raises whatever the client raises when a send
    fails; the unsent detections stay in the outbox for the next cycle.
    """
    correlate(collector, engine)
    return deliver(engine, client)
