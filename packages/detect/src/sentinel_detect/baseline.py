"""Statistical baselines: what is normal for *this* device, learned from what it does.

Rules encode what attackers do everywhere. A baseline encodes what one machine does, so it can notice
something that is unremarkable in general and new here. Everything in this module is deliberately simple and
inspectable: counts, medians, and a deviation measure that outliers cannot drag around. Nothing here is a
neural network, and nothing claims to "detect threats": it reports that something is statistically unusual
and says why in terms a person can check.

Two building blocks:

* :func:`robust_score` and :class:`Ewma` score a number against its own history (resource use, event rates).
* :class:`PairBaseline` learns which programs start which programs on a device, and
  :class:`RareProcessPair` turns "a code-running program was started by something that has never started it
  here" into a low-severity detection.

Honest limits, repeated where results are printed: a baseline learned while an intruder is already active
learns the intruder as normal; a new machine has no baseline (cold start) and reports nothing until it does;
and the only evaluation data available so far is the hand-written corpus, which measures consistency, not
real-world accuracy.
"""

from __future__ import annotations

import statistics
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sentinel_core.models import Confidence, Severity
from sentinel_core.telemetry import EventKind, TelemetryEvent

from .process_tree import ProcessTree, _basename
from .rules import INTERPRETERS, LOLBINS, Emit, Rule, _true_name

MAD_TO_SIGMA = 1.4826  # scales the median absolute deviation to a standard deviation for normal data


@dataclass(frozen=True)
class Score:
    value: float
    center: float  # the median of the history
    spread: float  # robust spread (scaled MAD), floored so a flat history does not make everything infinite
    z: float  # how many spreads the value is from the center
    samples: int
    confident: bool  # False while there is too little history to mean anything (cold start)


def robust_score(value: float, history: Sequence[float], *, min_samples: int = 30, floor: float = 1e-9) -> Score:
    """Score ``value`` against ``history`` using the median and the median absolute deviation.

    The mean and standard deviation are pulled toward the very outliers one is trying to find: a single spike
    in the history widens the "normal" band and hides the next spike. The median and MAD ignore up to half the
    data being wild. ``spread`` is floored at 5% of the centre (and ``floor``) so a perfectly constant history
    does not turn the smallest wobble into an enormous score.
    """
    n = len(history)
    if n == 0:
        return Score(value, value, 0.0, 0.0, 0, False)
    center = statistics.median(history)
    mad = statistics.median(abs(x - center) for x in history)
    spread = max(mad * MAD_TO_SIGMA, abs(center) * 0.05, floor)
    return Score(value, center, spread, (value - center) / spread, n, n >= min_samples)


class Ewma:
    """Exponentially weighted mean and variance: a baseline that follows slow change (concept drift).

    ``alpha`` is how much weight the newest value gets. With 0.05 the baseline has an effective memory of
    about forty samples: a level that shifts for good is absorbed in a few dozen observations, while a
    one-off spike barely moves it. Score before updating, or the spike scores against itself.
    """

    def __init__(self, alpha: float = 0.05) -> None:
        if not 0 < alpha <= 1:
            raise ValueError("alpha must be in (0, 1]")
        self.alpha = alpha
        self.mean: float | None = None
        self.var = 0.0
        self.samples = 0

    def score(self, value: float, *, min_samples: int = 30) -> Score:
        if self.mean is None:
            return Score(value, value, 0.0, 0.0, 0, False)
        spread = max(self.var ** 0.5, abs(self.mean) * 0.05, 1e-9)
        return Score(value, self.mean, spread, (value - self.mean) / spread, self.samples, self.samples >= min_samples)

    def update(self, value: float) -> None:
        if self.mean is None:
            self.mean = value
        else:
            delta = value - self.mean
            self.mean += self.alpha * delta
            self.var = (1 - self.alpha) * (self.var + self.alpha * delta * delta)
        self.samples += 1


# --------------------------------------------------------------------------- which program starts which

STATE_VERSION = 1


class PairBaseline:
    """How often each (parent program, child program) pair has been seen on one device.

    Cold start: the baseline is not ``ready`` until it has seen ``min_events`` process starts spread over at
    least ``min_span``; before that nothing can be called rare. Drift and memory: every ``decay_every`` events
    all counts are halved and pairs that fall below one half are forgotten, so the baseline follows what the
    device does now and cannot grow without bound. ``reset`` starts again (after a reinstall, or if it was
    trained during an incident) and bumps ``generation`` so results can be tied to the baseline that made them.
    """

    def __init__(self, *, min_events: int = 2_000, min_span: timedelta = timedelta(days=3),
                 decay_every: int = 200_000, max_pairs: int = 50_000) -> None:
        self.min_events, self.min_span = min_events, min_span
        self.decay_every, self.max_pairs = decay_every, max_pairs
        self.counts: dict[tuple[str, str], float] = {}
        self.events = 0
        self.first_ts: datetime | None = None
        self.last_ts: datetime | None = None
        self.generation = 1

    @property
    def ready(self) -> bool:
        if self.events < self.min_events or self.first_ts is None or self.last_ts is None:
            return False
        return self.last_ts - self.first_ts >= self.min_span

    def seen(self, parent: str, child: str) -> float:
        return self.counts.get((parent, child), 0.0)

    def observe(self, parent: str, child: str, ts: datetime) -> None:
        key = (parent, child)
        if key in self.counts or len(self.counts) < self.max_pairs:
            self.counts[key] = self.counts.get(key, 0.0) + 1.0
        self.events += 1
        self.first_ts = ts if self.first_ts is None else min(self.first_ts, ts)
        self.last_ts = ts if self.last_ts is None else max(self.last_ts, ts)
        if self.events % self.decay_every == 0:
            self.counts = {k: v / 2 for k, v in self.counts.items() if v / 2 >= 0.5}

    def reset(self) -> None:
        self.counts.clear()
        self.events = 0
        self.first_ts = self.last_ts = None
        self.generation += 1

    def to_state(self) -> dict[str, Any]:
        return {"version": STATE_VERSION, "generation": self.generation, "events": self.events,
                "first": self.first_ts.isoformat() if self.first_ts else None,
                "last": self.last_ts.isoformat() if self.last_ts else None,
                "pairs": [[p, c, round(n, 3)] for (p, c), n in self.counts.items()]}

    def load_state(self, state: Any) -> bool:
        """Restore :meth:`to_state`. The file can be damaged or edited: anything malformed is ignored."""
        if not isinstance(state, dict) or state.get("version") != STATE_VERSION:
            return False
        try:
            events, generation = int(state["events"]), int(state.get("generation", 1))
            first = datetime.fromisoformat(state["first"]) if state.get("first") else None
            last = datetime.fromisoformat(state["last"]) if state.get("last") else None
        except (KeyError, TypeError, ValueError):
            return False
        if events < 0 or generation < 1 or any(t is not None and t.tzinfo is None for t in (first, last)):
            return False
        counts: dict[tuple[str, str], float] = {}
        pairs = state.get("pairs")
        for row in (pairs[: self.max_pairs] if isinstance(pairs, list) else ()):
            if (isinstance(row, list) and len(row) == 3 and isinstance(row[0], str) and isinstance(row[1], str)
                    and len(row[0]) <= 260 and len(row[1]) <= 260 and isinstance(row[2], int | float) and row[2] > 0):
                counts[(row[0], row[1])] = float(row[2])
        self.counts, self.events, self.generation = counts, events, generation
        self.first_ts, self.last_ts = first, last
        return True


# Children worth asking about: programs whose job is to run other code. A never-before-seen pair involving
# an ordinary application is what installing new software looks like, and would bury the signal.
_LINUX_RUNNERS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "python", "python3", "perl", "ruby", "nc", "ncat",
                            "socat", "curl", "wget"})
CODE_RUNNERS = INTERPRETERS | LOLBINS | frozenset({"wmic.exe", "certutil.exe", "bitsadmin.exe"}) | _LINUX_RUNNERS


class RareProcessPair(Rule):
    """A code-running program started by a program that has never started it on this device."""

    id = "baseline.rare_process_pair"
    title = "A program started a code runner it has never started here before"
    severity = Severity.LOW
    confidence = Confidence.LOW
    technique_ids = ("T1059",)

    def __init__(self, baseline: PairBaseline | None = None) -> None:
        self.baseline = baseline if baseline is not None else PairBaseline()

    def observe(self, event: TelemetryEvent, tree: ProcessTree, emit: Emit) -> None:
        if event.kind is not EventKind.PROCESS_CREATE or not event.parent_image:
            return
        parent, child = _basename(event.parent_image), _true_name(event)
        if not parent or not child:
            return
        first_time = self.baseline.seen(parent, child) == 0
        ready = self.baseline.ready
        self.baseline.observe(parent, child, event.ts)  # learn it either way: each new pair is reported once
        if not (ready and first_time and child in CODE_RUNNERS):
            return
        learned = self.baseline.events - 1
        emit(self._detect(
            tree=tree, events=[event], primary_guid=event.process_guid,
            summary=f"{parent} started {child} for the first time on this device",
            explanation=(
                f"{parent} ({event.parent_image}) started {child} ({event.image}). In the {learned:,} program "
                f"starts Sentinel has learned from on this device, {parent} has never started {child}.\n"
                f"    {event.command_line or '(no command line captured)'}\n"
                "This is a statistical observation, not a known attack pattern: new software, an update or a "
                "task you ran for the first time all look like this. It matters when you cannot explain it. "
                "The baseline only knows what it has seen; if this device was already compromised while it "
                "was learning, that activity counts as normal."
            ),
            dedup_key=f"{self.id}:{parent}>{child}",
        ))

    # Saved with the engine so a restart does not send the device back to cold start.
    def to_state(self) -> dict[str, Any]:
        return self.baseline.to_state()

    def load_state(self, state: Any) -> bool:
        return self.baseline.load_state(state)
