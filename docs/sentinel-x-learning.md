# Sentinel X — a guided build

This is the companion notebook to Sentinel X, the behavioural-detection layer we are adding to Sentinel. It
is written to be *read while the code is built*, in a teacher-and-student voice: each lesson explains an idea,
then points at the exact code where that idea lives, and ends with a couple of questions to check that the
idea landed. You do not need to have written the code to follow it — but you should be able to open the file
it names and recognise what you are looking at.

The plan is built in increments. This document grows one chapter per increment, so you can always see how far
we are and why each piece exists.

- **Chapter 1 — The engine (done).** The event schema and the detection engine, tested entirely against
  synthetic event streams. No live data collection yet.
- **Chapter 2 — The Windows collector (done).** A real collector that produces the events Chapter 1 invented,
  from Sysmon telemetry on your machine.
- **Chapter 3 — Surfacing detections (done).** Storing detections on the server and showing them in the
  dashboard — conclusions only, never the firehose.
- **Chapter 4 — The measurement lab (done).** Scoring the engine against documented attacks: true/false
  positives, technique coverage, detection latency, and overhead.
- **Chapter 5 — Breadth, and evidence you did not write (done).** Seven tradecraft rules, eight more Sysmon
  event types, Sigma rule import, and replaying recordings made by other people.
- **Chapter 6 — A second operating system (done).** The same engine reading Linux kernel audit records.
  ← *you are here*

---

## Chapter 1 — The engine

### Lesson 0: Why this is a different kind of thing from the rest of Sentinel

Everything in Sentinel so far is a **scanner**. It runs a check — "is the firewall on?", "is this package
out of date?" — looks at the answer *right now*, and records a finding. A scan is a photograph: true at the
instant it was taken, silent about everything between photographs.

Sentinel X is a **sensor**. Instead of asking questions at a moment, it watches a continuous stream of things
the operating system *did* — every process that started, every network connection, every change to a
sensitive setting — and reasons about sequences of them over time. A sensor is a video, not a photograph.

> **Q (student):** Isn't that just "more checks"?
>
> **A (teacher):** No, and the difference is the whole project. A check answers a question about *state*. The
> interesting attacks don't live in any single piece of state — they live in a *sequence of actions*. "Word
> is running" is fine. "Word started PowerShell, which called out to the internet, which then switched off
> Defender" is not fine — but no single one of those facts is a problem on its own. You can only catch it by
> remembering what happened and tying the pieces together. That remembering-and-tying-together is what a
> detection engine is, and it is what commercial tools call EDR (Endpoint Detection and Response).

The industry name for the thing we are building is an EDR engine. The valuable part is not an alarm that goes
off on a single event; it is the **correlation** and the **evidence** behind a conclusion.

### Lesson 1: Telemetry, and where it comes from

The raw material is *telemetry*: a timestamped record of each security-relevant action on the machine. On
Windows the source is **Event Tracing for Windows (ETW)** — a firehose of events that the kernel and
thousands of components emit continuously. We care about a few families:

- **process creation** — a new process started, with its command line and, crucially, *who started it*;
- **network connections** — a process opened a connection, and to where;
- **file and registry changes** — a process wrote a file or changed a setting.

> **Q:** If ETW already emits all this, what is there to build?
>
> **A:** ETW gives you a torrent of low-level, Windows-shaped events in dozens of formats. Three jobs remain,
> and they are the project: (1) **normalise** that torrent into one clean shape you can reason about;
> (2) **correlate** the normalised events into conclusions; (3) **measure** how good those conclusions are.
> Chapter 2 does the collecting. Chapter 1 — this one — does the normalising and correlating, and it does it
> against *invented* streams so we can build and test the brain before we wire up the senses.

> **Q:** Isn't it cheating to build the detection engine before we can collect real events?
>
> **A:** It's the opposite — it's the same discipline the rest of Sentinel already uses. Every check in
> Sentinel is tested against hand-written fixtures shaped like real command output, not against a live
> machine. We do the same here: a *stream* of events, built in code or loaded from a recording, stands in for
> the live collector. The engine cannot tell the difference, which is exactly the point.

### Lesson 2: The event schema — one flat shape, keyed by GUID

Open [`packages/core/src/sentinel_core/telemetry.py`](../packages/core/src/sentinel_core/telemetry.py). The
model `TelemetryEvent` is the contract: every collector must produce this, and the engine only ever consumes
this. Two design decisions are worth dwelling on.

**It is one flat model with a `kind` field, not a class per event type.** A `process_create` and a
`network_connect` share a model; the fields that don't apply are just left unset. This mirrors the existing
`LogEvent` and it buys three things: it serialises to one line of JSON trivially, a new collector can add a
field without breaking old recordings, and storing a mixed stream is simple.

**Every event is keyed by `process_guid`, never by PID.** This is the single most important line in the file.

> **Q:** Why not just use the process ID? Every OS has one.
>
> **A:** Because Windows *reuses* PIDs within seconds. A malicious process can run as PID 4812, exit, and ten
> seconds later your text editor is PID 4812. If you correlated by PID you would blame the editor for the
> malware's network connection. A **GUID** — a unique id the collector assigns from the boot id, PID, and
> creation time (this is what Sysmon does) — is unique for the life of the machine. Correlate by GUID and that
> confusion is impossible. Look at how `ProcessTree` keys everything off `process_guid`.

### Lesson 3: The process tree — the engine's memory of lineage

Open [`packages/detect/src/sentinel_detect/process_tree.py`](../packages/detect/src/sentinel_detect/process_tree.py).

Almost every detection is a question about *relationships between processes*: "what launched this?", "is this
connection coming from a descendant of that suspicious shell?". To answer those you need **lineage**, and
lineage means remembering every process creation and tying each child to its parent. `ProcessTree` is that
memory. Its key method is `ancestry(guid)`, which walks from a process up through its parents.

Three details that look small and are not:

- **Exited processes are kept, not deleted** (just flagged `exited`). Events about a process can arrive just
  after it dies, and a detection needs to describe ancestry that may already be gone.
- **The store is bounded and evicts exited processes first.** A sensor runs forever; memory cannot grow
  forever. When full, we drop the oldest *dead* processes and never evict live lineage to make room.
- **`ancestry` stops on a cycle and on an unknown parent.** Hostile or corrupt input must never make the
  engine loop forever. See `test_ancestry_tolerates_a_cycle`.

> **Q:** Why synthesise a "stub" node for a process we never saw created?
>
> **A:** Because the collector might have started *after* that process did. If a network connection arrives
> from a GUID we have no creation record for, we still want to reason about it, so `ingest` creates a minimal
> stub marked `synthesized=True`. It's honest about what it is, and it keeps the acting process resolvable.

### Lesson 4: Two shapes of rule — stateless and stateful

Open [`packages/detect/src/sentinel_detect/rules.py`](../packages/detect/src/sentinel_detect/rules.py). This is
where events become conclusions, and there are exactly two shapes of logic here.

A **contextual** rule looks at *one event* in the light of the process tree. `OfficeSpawnsInterpreter` is the
simplest: on a process-creation event, if the new process is a script interpreter (`powershell.exe`,
`cmd.exe`, `mshta.exe`, …) and its *parent* is an Office application, that's the classic macro/phishing
execution pattern — fire. It needs lineage, but it does not need to remember *time*.

A **sequence** rule watches for several events that only mean something together, within a time window,
correlated by lineage. That is the hard and interesting case, and it has its own lesson.

> **Q:** The `Rule` base class has an `observe(event, tree, emit)` method. Why that shape?
>
> **A:** It makes rules cheap to add and keeps each rule's state its own. The engine just hands every event to
> every rule's `observe` and gives it a callback to `emit` detections. A stateless rule ignores the callback
> until it sees something; a stateful rule keeps a little dictionary of partial matches between calls. The
> engine doesn't need to know which kind a rule is — that's what makes adding the twentieth rule as easy as
> the first.

### Lesson 5: The worked example — `SuspiciousExecChain`

This is the rule the whole chapter exists to produce. Read `SuspiciousExecChain` in `rules.py` alongside this.

It looks for three stages, **in any order, within a time window, tied together by lineage**:

1. **Unusual execution** — an interpreter is created by an *unusual* parent: an Office app, a
   living-off-the-land binary (`mshta`, `rundll32`, …), or a process running from a user-writable location
   like `\AppData\Local\Temp\` or `\Downloads\`.
2. **Command & control** — that interpreter, *or any descendant of it*, opens an outbound connection to a
   **public** address.
3. **System change** — that interpreter, or a descendant, modifies an autorun entry or a security setting.

When all three have been seen for one lineage, it fires `CRITICAL`, and it carries the three triggering events
and the process ancestry along as evidence.

> **Q:** How does stage 2 know the connection came from "a descendant of" the interpreter? The connection
> event only has its own process's GUID.
>
> **A:** That's where the process tree earns its keep. When a network event arrives, the rule calls
> `tree.ancestry(event.process_guid)` and checks whether any ancestor is an interpreter it is already
> tracking (`_nearest_tracked`). So a connection from `rundll32.exe`, whose grandparent is the tracked
> PowerShell, is correctly tied back to that chain. Run the shipped sample and you'll see exactly this — the
> connection comes from `rundll32`, not PowerShell, and the chain still fires.

> **Q:** Why require *all three* stages? Each one sounds bad on its own.
>
> **A:** Because each one *alone* is also completely ordinary. Admins spawn shells. Shells download things.
> Settings get changed during legitimate work. If you fired on any one, you'd drown the user in false alarms
> and they'd turn you off — which is the real-world failure mode of bad detection. The three *together*, from
> one lineage, inside a few minutes, is a shape that ordinary administration almost never produces. The
> correlation is worth far more than the sum of its parts. That is the thesis of the entire project in one
> rule.

> **Q:** What stops a chain's half-finished state from living in memory forever?
>
> **A:** `_expire` drops any chain whose first event is older than the window (default 10 minutes) relative to
> the current event's timestamp — note: the *event's* clock, not the wall clock, so replays are deterministic.
> `test_chain_expires_outside_the_window` proves a chain spread over 20 minutes never fires.

### Lesson 6: The hardest problem — telling malice from ordinary administration

Open [`packages/detect/src/sentinel_detect/suppression.py`](../packages/detect/src/sentinel_detect/suppression.py).

Here is the uncomfortable truth of detection engineering: **every pattern you look for is also something
legitimate software does.** Your patch-management tool disables real-time protection during an update. Your
deployment script writes autorun keys. A build server spawns interpreters all day. The difference between a
usable detector and an unusable one is almost entirely its ability to say "this exact thing, from this exact
source, is expected here."

That is `Suppression`. Note two deliberate choices:

- Suppression is applied **after** a rule fires, in the engine, and it is scoped **per source**, never per
  behaviour. We stop trusting a *path* (`C:\Program Files\OurAgent\`), never a whole *class of activity*
  ("ignore PowerShell"). Blinding yourself to all PowerShell is how you miss the attack; allow-listing one
  signed tool is how you stay quiet without going blind.
- Every entry must carry a `reason`. An allowlist without reasons rots into a list nobody dares touch.

> **Q:** This is just a glob list. Isn't that primitive compared to machine learning?
>
> **A:** It is primitive, on purpose, for now. The honest order of operations is: get the correlation right and
> provably quiet on ordinary activity first; grow the allowlist as you learn your own environment; reach for
> baselining or ML only when you can *measure* that it beats the simple thing. Chapter 4 builds the
> measurement that would justify that step. Reaching for the fancy tool before you can measure it is how
> projects produce confident, unfalsifiable nonsense.

### Lesson 7: A shared vocabulary — MITRE ATT&CK

Open [`packages/detect/src/sentinel_detect/attack.py`](../packages/detect/src/sentinel_detect/attack.py). Each
rule tags itself with **MITRE ATT&CK** technique ids — `T1059` (Command and Scripting Interpreter), `T1562.001`
(Disable or Modify Tools), and so on. ATT&CK is the industry's shared catalogue of *what attackers do*.

> **Q:** Why bother mapping to ids? The detection works without them.
>
> **A:** Two reasons, both about the future. First, coverage becomes a question you can answer: "which
> techniques do we actually catch, and which are blind spots?" Second, it's the vocabulary the measurement lab
> in Chapter 4 speaks — documented attack tests (like Atomic Red Team) are themselves organised by ATT&CK
> technique, so tagging rules now means we can line detections up against a recognised test corpus later
> instead of inventing our own yardstick.

### Lesson 8: Why everything is a replay, and a gotcha to remember

Open [`packages/detect/src/sentinel_detect/replay.py`](../packages/detect/src/sentinel_detect/replay.py) and
[`engine.py`](../packages/detect/src/sentinel_detect/engine.py).

The engine is driven entirely by the **event stream's own clock**, and `feed_stream` sorts events by
`(timestamp, sequence)` before processing. Together these make a replay *deterministic*: the same stream
produces the same detections every single time. That is what makes the engine testable today and *measurable*
in Chapter 4 — you cannot score something whose output wanders.

Try it yourself:

```bash
uv run sentinel-detect packages/detect/samples/suspicious_chain.jsonl   # three detections, including CRITICAL
uv run sentinel-detect packages/detect/samples/benign_admin.jsonl       # silent, as it should be
```

**A gotcha worth internalising.** While building this, the chain *refused to fire* on a test until the cause
turned out to be the fake "attacker" IP: `203.0.113.10`. That address is in a range reserved for
*documentation*, and Python's `ipaddress.is_global` correctly reports it as not globally routable — so the
engine, also correctly, didn't count it as an outbound-to-the-internet event. The lesson is double: (1) special
ranges — documentation, private, loopback, link-local — are not "the internet", and real detection logic has
to know that (`_is_external_ip` does); (2) when a detector is silent, suspect your *test data* before your
logic. Realistic evil needs a realistically routable address.

### What Chapter 1 gives you, concretely

- A normalised event schema any collector can target (`sentinel_core.telemetry`).
- A process tree that reconstructs lineage safely and within bounded memory.
- Four rules — one Office-macro pattern, one persistence pattern, one defense-tampering pattern, and the
  multi-stage correlation chain — each tagged to ATT&CK and each carrying its evidence.
- A suppression mechanism that keeps ordinary administration quiet.
- A deterministic replay harness, a `sentinel-detect` command, and tests that include *benign* streams which
  must stay silent — the beginnings of the measurement discipline Chapter 4 will formalise.

### Check your understanding

1. A connection to `10.0.0.5` and a connection to `8.8.8.8` reach the same engine. Only one can complete the
   suspicious chain. Which, and why? (Lesson 5 and 8.)
2. Why does correlating by PID instead of GUID eventually produce a wrong accusation? (Lesson 2.)
3. The patch tool at `C:\Program Files\Acme\agent.exe` legitimately disables real-time protection during
   updates and keeps tripping `defense.security_tooling_disabled`. What is the *right* fix, and what is the
   tempting wrong one? (Lesson 6.)
4. Why is the engine driven by the event timestamps rather than the real-world clock? (Lesson 8.)

---

---

## Chapter 2 — The Windows collector

In Chapter 1 we built a brain and fed it invented events. Now we give it senses: a collector that produces
real `TelemetryEvent`s from what actually happened on a Windows machine. This is the part that has to earn the
word *trustworthy*, because every conclusion the engine draws is only as good as the events it was fed.

### Lesson 9: The honest choice — raw ETW, or stand on Sysmon?

The project brief said "build a collector using Event Tracing for Windows." Let's be precise about what that
means, because there's a fork in the road and picking the wrong branch costs months.

**ETW** is Windows' built-in firehose. The kernel and thousands of components are *providers* that emit
events; a *consumer* opens a *session*, subscribes to some providers, and receives their events in real time.
It is genuinely the right foundation — it's how everything on Windows sees process and network activity.

But raw ETW is unforgiving. Each provider has its own schema (some modern manifests, some ancient MOF
classes); the kernel providers that carry process and network events need a privileged session; and — the
detail that matters most for us — the raw kernel process events do **not** hand you a stable process GUID.
You'd have to synthesise one yourself from boot id, PID, and creation time, correctly, under race conditions,
or inherit exactly the PID-reuse bug Chapter 1's whole design exists to avoid.

> **Q (student):** So do we write a raw ETW consumer or not?
>
> **A (teacher):** We stand on **Sysmon**, and here's the reasoning. Sysmon is a free Microsoft tool that is
> *itself* a hardened ETW consumer. It has already solved the fragile parts: it subscribes to the right kernel
> providers, and — crucially — it assigns every process a stable `ProcessGuid`, the exact key our model is
> built on. It writes clean, documented, named-field events to its own event-log channel. Re-implementing that
> from raw ETW would be months of work to arrive at a *worse* version of something Microsoft ships for free.
> So "use ETW" becomes "consume a trustworthy ETW consumer." That is the pragmatic engineering call, and it's
> the one real detection teams make.

> **Q:** Isn't that cheating the "learn the pipeline" goal?
>
> **A:** No — it moves the learning to where the value is. The pipeline has three stages: *subscribe*,
> *normalise*, *correlate*. Sysmon owns `subscribe` and does it better than we could; the learning that's worth
> having is in `normalise` (this chapter) and `correlate` (Chapter 1). If you later need something Sysmon can't
> give — AMSI script contents, a provider Sysmon doesn't cover — *that* is when you drop to a raw ETW consumer
> for that one stream, and you'll do it understanding exactly what you're buying. Building it first, for
> everything, would have been motion mistaken for progress.

### Lesson 10: Normalisation is where you decide what you trust

Open [`packages/agent/src/sentinel_agent/telemetry/sysmon.py`](../packages/agent/src/sentinel_agent/telemetry/sysmon.py).
This module is the *only* Windows-specific knowledge in the entire detection path, and it is deliberately
pure: give `map_sysmon` the fields of one Sysmon event and it returns one of our `TelemetryEvent`s, or `None`
for an event id we don't model yet. No I/O, no global state — which is why it's trivially testable.

Three small pieces of translation carry real weight:

- **GUID normalisation** (`strip_guid`). Sysmon wraps GUIDs in braces (`{a1b2…}`); we store the bare value so
  the key the engine correlates on is consistent no matter which collector produced it.
- **Registry value parsing** (`parse_registry_value`). Sysmon renders a value as `DWORD (0x00000001)`. The
  defense-tamper rule needs to know whether a Defender flag is 1 or 0, so we pull the integer out. A string or
  binary value becomes `None`, kept raw in `value_raw`. This is a tiny function doing load-bearing work: get
  it wrong and either the tamper rule never fires, or it fires on every benign write.
- **Capping** (`_cap`). A real command line can be enormous; our schema has limits. We truncate rather than let
  an over-long field reject the whole event — losing the tail of a command line is fine, dropping the event
  entirely is not. See `test_overlong_command_line_is_truncated_not_rejected`.

> **Q:** Why return `None` for event ids we "don't model yet" instead of storing them anyway?
>
> **A:** Because an event the engine has no rule for is just memory pressure and noise. The schema has room for
> more kinds (file writes, image loads — both already mapped), and adding the next one is a single `if` branch
> plus a test. Storing everything "just in case" is how a sensor drowns itself.

### Lesson 11: Reading the live log — and testing it without Windows

Open [`packages/agent/src/sentinel_agent/telemetry/collector.py`](../packages/agent/src/sentinel_agent/telemetry/collector.py).

`SysmonCollector` reads the live Sysmon channel through the agent's ordinary command runner — the *exact* same
`Get-WinEvent … | ForEach { $_.ToXml() }` mechanism the posture log checks already use — and keeps a
**record-id cursor** in agent state so each call returns only what's new. Two details worth noting:

- **The cursor makes it a tail, not a re-scan.** First run reads a recent window; afterwards it asks only for
  records past the last id it saw. If a log is cleared (record ids restart at 1), it notices the newest id is
  below the cursor and re-reads the window instead of waiting forever. That logic is lifted straight from the
  existing event-log checks, because it was already solved there.
- **It goes through a `CheckContext`, so it's testable without Windows.** This is the same trick as Chapter 1.
  A `FixtureContext` supplies the command's JSON output, and the collector can't tell it isn't talking to a
  real machine — so `test_telemetry_collector.py` exercises the entire read → parse → map path, cursor and
  all, on Linux CI. Look at `test_second_collect_reads_incrementally_from_cursor`: two `collect()` calls, the
  second returning only the newer process, cursor advanced — all from fixtures.

> **Q:** Where does the collector run, and what gets sent to the server?
>
> **A:** The collector runs *with the agent*, on the endpoint, where the privilege and the firehose are. The
> design rule — which Chapter 3 implements — is that the **raw events never leave the machine**; only the
> *detections*, each carrying the few events that triggered it, go to the server. That keeps the volume down
> and matches Sentinel's local-first, privacy-preserving identity: the server learns conclusions, not a
> minute-by-minute record of everything you ran.

### Lesson 12: Try it

The agent grew a command. Point it at the sample Sysmon export that ships with the repo:

```bash
uv run sentinel-agent telemetry --export packages/agent/samples/sysmon_suspicious.xml
```

That file is raw Sysmon event XML (the same shape `wevtutil` or `Get-WinEvent` produces). The command parses
it, maps it, runs the engine, and prints the detections — the full pipeline, end to end, on a file you can
open and read. On a real machine, drop the `--export` flag to read the live Sysmon log instead.

**The gotcha for Chapter 2:** none of this produces a single event unless Sysmon is installed *and configured
to log these event types*. A bare Sysmon install with an empty config logs almost nothing. You want a config
that enables process creation (event 1), network connections (event 3 — off by default in some configs),
registry value sets (event 13), and process termination (event 5). The community configs from
SwiftOnSecurity and Olaf Hartong (`sysmon-modular`) are the usual starting points. The lesson generalises: a
telemetry pipeline is only as good as what the sensor is told to record, and "I got zero events" almost always
means "the sensor wasn't asked for them," not "nothing happened."

### What Chapter 2 gives you, concretely

- A pure, fully-tested mapping from Sysmon's event schema to our `TelemetryEvent` (`telemetry/sysmon.py`).
- A live `SysmonCollector` that tails the Sysmon channel with a cursor, and an `ExportCollector` for saved
  logs — both reusing the agent's existing, trusted command machinery, both driven by fixtures in tests.
- A `sentinel-agent telemetry` command that runs the whole pipeline over live or exported telemetry.
- A realistic sample Sysmon export, and tests that carry raw Sysmon XML all the way to a `CRITICAL` detection.

### Check your understanding

1. We "used ETW" without writing a raw ETW consumer. In one sentence, how — and what would make you write a raw
   consumer later? (Lesson 9.)
2. `parse_registry_value("DWORD (0x00000000)")` returns `0`. Why does that specific value matter to the
   defense-tamper rule, and what would break if the function returned `None` here instead? (Lesson 10 and
   Chapter 1's Lesson 5.)
3. The collector reads live Windows logs, yet its tests run on Linux. What makes that possible, and why is it
   the same idea as Chapter 1? (Lesson 11.)
4. A user runs `sentinel-agent telemetry` on a real machine and gets zero events, though they were clearly
   active. What is the first thing to check, and why isn't it the code? (Lesson 12.)

---

---

## Chapter 3 — Surfacing detections

Until now a detection has lived and died in a terminal. Chapter 3 gives it a home: the agent ships detections
to the server, the server stores them, and the dashboard shows them beside the posture findings — so a person
who wasn't watching the console can still see what happened and triage it.

### Lesson 13: Ship the conclusion, not the firehose

The single most important decision in this chapter is what *doesn't* get sent. The endpoint produces a torrent
of telemetry — thousands of events a minute on a busy machine. None of it leaves the endpoint. Only the
**detections** travel to the server, each carrying the handful of events that triggered it as evidence.

> **Q (student):** Why not send everything to the server and detect there? A central view sounds powerful.
>
> **A (teacher):** Three reasons, and they all point the same way. **Volume:** shipping and storing every
> process and connection is a data-pipeline problem an order of magnitude bigger than the detection problem.
> **Privacy:** Sentinel is local-first; a minute-by-minute record of everything you ran is exactly the kind of
> surveillance it's meant not to be. **Trust boundary:** the endpoint is where the privilege and the raw data
> already are, so detecting there and sending only conclusions keeps the server unprivileged and small. The
> server learns *"a suspicious chain ran on WKS-14, here are the three events,"* not *"here is everything
> WKS-14 did today."* Look at `BehaviorDetection` in the server models: it stores the detection plus its
> `events` and `process_tree` as evidence, and nothing else.

Repeats are folded in, not piled up: the ingest endpoint upserts on `(device, dedup_key)`, bumping a `count`.
One noisy condition becomes one row that says "seen 40 times," not forty rows.

### Lesson 14: Two doors into the server

Open [`packages/server/src/sentinel_server/api/agent.py`](../packages/server/src/sentinel_server/api/agent.py)
(the `/api/agent/detections` route) and
[`packages/server/src/sentinel_server/phases/behavior.py`](../packages/server/src/sentinel_server/phases/behavior.py).

The server has two kinds of caller, and they authenticate differently:

- The **agent** posts detections to `/api/agent/detections`, authenticated by a **device token** (`current_device`).
  A user session cannot post here; a device cannot do anything else.
- A **person** reads and triages through `/api/behavior/*`, authenticated by their **session** (`current_auth`).

This split is deliberate: the machine that writes telemetry has exactly one power (report detections), and the
human who acts on it has exactly the others (list, inspect, acknowledge, dismiss). A detection at or above
*high* also raises a notification through the same system the rest of Sentinel uses — so a critical chain finds
you rather than waiting to be discovered.

### Lesson 15: Evidence travels, and a status is a decision

The read API has a small status workflow — `new`, `acknowledged`, `dismissed` — and the default list hides
dismissed, so triaging something makes it disappear from the working view without deleting the record (the
`status=all` filter brings it back). The detail endpoint returns the full `events` and `process_tree`, so the
reasoning behind a conclusion is one click away. `test_behavior.py` walks the whole path: a device ships real
engine output, the user lists it, opens one to see its three triggering events, and dismisses it.

> **Q:** Dismiss hides it but keeps it. Why not just delete?
>
> **A:** Because "I looked at this and it's fine" is itself information. A deleted detection is indistinguishable
> from one that never happened; a dismissed one tells the next person (and the next audit) that a human judged
> it. Detection work is as much about recording decisions as about raising alarms.

### Lesson 16: The agent run loop — a long-lived engine

Open the `run` command in [`packages/agent/src/sentinel_agent/cli.py`](../packages/agent/src/sentinel_agent/cli.py)
and [`telemetry/pump.py`](../packages/agent/src/sentinel_agent/telemetry/pump.py).

With `--telemetry` (or `telemetry_enabled` in config — **off by default**, like every outbound feature), each
loop cycle reads new Sysmon events, feeds them to a **long-lived** engine, and ships any detections. The engine
is created once, outside the loop, on purpose: its process tree and in-flight sequence state must survive
across cycles, because a chain's three stages can easily land in different reads. `test_telemetry_pump.py`
proves exactly that — a chain whose spawn and network arrive in cycle one and whose tamper arrives in cycle two
still fires, because the same engine saw all three. The collector's cursor lives in agent state, so each cycle
reads only what's new.

### Lesson 17: Try it

On a machine running the agent with Sysmon configured:

```bash
uv run sentinel-agent run --telemetry        # poll for scans AND ship behavioural detections
```

Then open the dashboard's **Behavior** page (in the Detection group): the detections appear with their severity,
ATT&CK techniques, host and count; click one for its explanation, process tree, and triggering events, and
acknowledge or dismiss it. The raw telemetry never left the machine — only what you see did.

### Check your understanding

1. A busy host generates ~3,000 telemetry events a minute. Roughly how many of them reach the server, and why
   is that the whole point? (Lesson 13.)
2. Why can't a stolen device token be used to read other machines' detections, and why can't a user session
   post a detection? (Lesson 14.)
3. The agent's run loop creates the engine *once*, before the loop, not inside it. What breaks if you move it
   inside? (Lesson 16.)

---

## Chapter 4 — The measurement lab

Three chapters built a detector. This one asks the only question that keeps a detector honest: **is it any
good, and how do you know?** A detector you can't measure is one you can't improve, can't defend, and can't
trust — so the lab turns the engine's behaviour into numbers.

### Lesson 18: You can't improve what you don't measure

Open [`packages/detect/src/sentinel_detect/lab.py`](../packages/detect/src/sentinel_detect/lab.py) and
[`corpus.py`](../packages/detect/src/sentinel_detect/corpus.py).

The lab runs a corpus of **labelled scenarios** — streams tagged `malicious` or `benign`, each malicious one
annotated with the rules and ATT&CK techniques it *should* trigger — and scores the engine's output against
those labels. The corpus is small and hand-built, in the exact spirit of
[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team): one named, technique-tagged case at a time.
Adding a scenario is how you turn "I'm pretty sure it handles that" into a number you can watch over time.

> **Q (student):** The corpus scores 100% precision and recall. Doesn't that mean the engine is perfect?
>
> **A (teacher):** No — and the lab is deliberately honest about this. 100% means "correct on the cases we have
> written down." It is a regression guarantee and a coverage statement, not a claim about the real world. The
> value isn't the 100%; it's that the moment a change breaks a case, or you add a scenario the engine *can't*
> handle, the number drops and tells you. A perfect score on an empty corpus is meaningless; the work is
> growing the corpus to look like the threats you care about.

### Lesson 19: The four numbers that matter

Run it:

```bash
uv run python scripts/run_detection_lab.py
```

```
  precision 100%   recall 100%   (TP 14  FP 0  FN 0  TN 11)
  ATT&CK techniques covered: 14/14
  detection latency (s): min 0  median 1  max 4
  throughput: ~170,000 events/s  (5.9 us/event)
```

- **Recall** (TP / (TP+FN)) — of the malicious scenarios, how many we caught. A miss is a false negative: the
  attack we didn't see.
- **Precision** (TP / (TP+FP)) — of everything we fired on, how much was real. A false positive is a benign
  scenario we alarmed on, and precision is the number that decides whether anyone keeps the tool switched on.
- **Technique coverage** — which ATT&CK techniques in the corpus we actually detect. This is the map of what we
  can and can't see, in the industry's shared vocabulary.
- **Detection latency** — how long after a behaviour began the detection fired, in *stream-clock* time (so it's
  deterministic and comparable run to run, not wall-clock noise). For a multi-stage chain this is the gap
  between the first stage and the stage that completed the pattern.

`test_lab.py` also proves the scorer itself is right, not just the engine: a deliberately-missed malicious
scenario is counted as a false negative (recall drops, the technique shows uncovered), and a benign scenario
the engine fires on is counted as a false positive (precision drops). A scorer you haven't tested is just
another thing that can lie to you.

### Lesson 20: Can it keep up?

The last number is overhead: `measure_throughput` feeds a stream of benign events and reports sustained
events-per-second and the per-event cost. It's a rough, honest "can this keep pace with a busy host?" figure,
not a micro-benchmark — but it's the difference between a detector that runs on real machines and one that
falls behind and starts dropping events. The same determinism that makes latency comparable makes this
meaningful: the engine's cost is a property of the events, not of a particular run's luck.

> **Q:** Where does this go next?
>
> **A:** You grow the corpus toward the threats you actually face (more Atomic Red Team techniques, your own
> incident replays), and you watch precision/recall/coverage as you add rules — so every new rule is judged on
> whether it catches more *without* alarming on more benign activity. That trade-off, measured, is the entire
> craft of detection engineering. The lab is the instrument that makes the craft possible; the four chapters
> together — a trustworthy pipeline, a correlation engine, a way to surface conclusions, and a way to measure
> them — are a small but complete endpoint-detection platform.

### Check your understanding

1. The corpus scores 100% recall. Why is that *not* a claim that the engine catches every attack, and what is
   the number actually guaranteeing? (Lesson 18.)
2. A new rule raises recall from 90% to 95% but drops precision from 100% to 80%. Is that a good change? What
   would you need to know to decide? (Lesson 19.)
3. Why is detection latency measured on the event stream's clock rather than the wall clock? (Lesson 19, and
   Chapter 1's Lesson 8.)

---

*The arc is complete: Chapter 1 built the engine, Chapter 2 gave it real senses, Chapter 3 gave its
conclusions a home, and Chapter 4 gave you the instruments to measure them. From here the work is iterative —
grow the corpus, add rules judged against it, and, when a stream Sysmon can't give you matters, write the raw
ETW consumer for that one source (Chapter 2, Lesson 9). The platform is built; what remains is the craft.*

---

## Chapter 5 — Breadth, and evidence you did not write

Four chapters built a careful engine with four rules. This one makes it broad, and then does the thing
Chapter 4 said was missing: it measures the engine against events that somebody else recorded.

### Lesson 21: More senses before more rules

A rule can only reason about events the collector hands it. The collector in `telemetry/sysmon.py` now maps
eight more Sysmon event ids:

| ID | What it records | Why it matters |
| --- | --- | --- |
| 8 | One process starting a thread inside another | Process injection |
| 10 | One process opening a handle to another | Reading LSASS memory to steal credentials |
| 19, 20, 21 | WMI filter, consumer and binding registered | Fileless persistence |
| 22 | A DNS lookup, with the process that made it | Which program contacted which name |
| 23, 26 | A file deleted | The other half of "rewrite every document" |

Two of these needed a decision. Events 8 and 10 involve *two* processes, so the event schema gained
`target_image` and `target_guid`; the actor stays where it always was. WMI events name no process at all, so
they are anchored to a fixed placeholder GUID rather than pretending one exists.

> **Q:** Sysmon only writes event 10 if its configuration asks for it. What does a missing event mean?
>
> **A:** Nothing. Absence of telemetry is not evidence of absence. A machine whose Sysmon configuration does
> not log process access will never fire the LSASS rule, however many times LSASS is dumped. Coverage is a
> property of the rule *and* the configuration feeding it.

### Lesson 22: Seven rules about what was done

`rules_tradecraft.py` holds rules for single recognisable actions: LSASS memory access, a suspicious scheduled
task, a WMI consumer that runs code, a Windows binary used as a downloader, a thread injected by a script
host, backups destroyed, and files encrypted in bulk. Read `LsassAccess` first. Its whole job is narrowing:
it ignores handles without the memory-read right, and it trusts Windows components by *full path*, so a file
named `svchost.exe` in a temp folder is not trusted.

`MassFileEncryption` is the second stateful rule and worth comparing with `SuspiciousExecChain`. That one
correlates *different* events through lineage. This one counts *one* kind of event per process in a sliding
window and fires only when the files share one appended extension. The shared extension is the discriminator:
a compiler writes many files too.

Every one of these rules is paired in `corpus_tradecraft.py` with a benign look-alike that must stay silent:
Defender reading LSASS, an administrator scheduling a backup, `vssadmin list shadows`, an archiver writing
thirty `.docx.zip` files.

### Lesson 23: Borrowing other people's rules

Hand-writing a class per technique does not scale to the few hundred techniques in ATT&CK. The detection
community publishes rules in a shared format, [Sigma](https://github.com/SigmaHQ/sigma), and `sigma.py`
imports the ones we can run:

```bash
git clone --depth 1 https://github.com/SigmaHQ/sigma C:\dev\sigma
uv run sentinel-sigma C:\dev\sigma\rules\windows          # what imports, and why the rest do not
uv run sentinel-agent config --add-sigma-path C:\dev\sigma\rules\windows
```

The importer's most important behaviour is what it refuses. A rule that tests a field we do not capture, or
uses an aggregation we do not implement, is skipped with the reason recorded. Evaluating it anyway would give
you a rule that can never fire and a coverage number that lies. At the time of writing, 1,694 of the 2,427
Windows rules import at level medium and above; most of the rest need PowerShell script-block logs or Windows
channels the collector does not read.

> **Q:** Thousands of free rules. Why not enable them all?
>
> **A:** Because they were written for everyone, not for you. Run against this project's benign scenarios,
> Sigma's `medium` rules fire on five of eleven; its `high` rules on two. That is why import defaults to
> `high`, why imported detections say they are leads, and why suppression applies to them like any other
> rule. They also cost time: about 1,000 events per second with the `high` set loaded, against roughly
> 170,000 without. Fine for a workstation, worth knowing.

### Lesson 24: Evidence you did not write

Chapter 4 ended on an uncomfortable fact: the corpus was written by the same person as the rules. The Sigma
project publishes something that fixes this for the importer: for hundreds of rules, a real event recorded
while the behaviour was performed.

```bash
uv run python scripts/run_sigma_regression.py C:\dev\sigma
```

```
  samples with Sysmon events for an imported rule: 371
  matched by their own rule: 371 (100.0%)
```

The first run scored 98.1%. The seven misses shared one cause, Sigma's rule that `\\` means a single
backslash, and fixing it is the kind of bug a self-written corpus would never have found.

`scripts/replay_dataset.py` asks the two questions that matter about the engine as a whole:

```bash
uv run python scripts/replay_dataset.py C:\datasets\attacks --label malicious   # does it catch real attacks?
wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml > my-week.xml
uv run python scripts/replay_dataset.py my-week.xml --label benign               # how noisy is it here?
```

On the same Sigma recordings the eleven built-in rules alone fire on 27 of 377 (7.2%). That is not a failure;
those samples span hundreds of techniques and the built-in rules cover about a dozen. It is the honest
baseline, and the number to move. The benign replay is the one only you can run: a few days of your own
machine's Sysmon log, where every detection is a false positive or something you ought to look at.

### Check your understanding

1. The LSASS rule trusts `C:\Windows\System32\svchost.exe` but not `svchost.exe`. What attack does matching
   on the full path prevent? (Lesson 22.)
2. A Sigma rule tests `OriginalFileName`. Before this chapter the collector did not record that field. Why is
   skipping the rule better than running it? (Lesson 23.)
3. The regression run says 100%. The dataset replay says 7.2%. Both are true. What does each one measure?
   (Lesson 24.)

---

## Chapter 6 — A second operating system

The engine was written against a schema, not against Windows. This chapter is the test of that claim: a Linux
collector feeding the same engine, with no change to the engine at all.

### Lesson 25: The same shape from a different source

`telemetry/auditd.py` does for Linux what `telemetry/sysmon.py` does for Windows. The kernel audit subsystem
describes one event as several records that share a serial number: a `SYSCALL` record for who did it, an
`EXECVE` record for the arguments, a `SOCKADDR` for where a connection went, `PATH` records for the files
touched. The collector groups them and emits the same `TelemetryEvent` the Sysmon collector does.

Three things had to be solved in the collector so the rules would not have to know:

- **No process GUID.** Linux reuses PIDs and offers nothing like Sysmon's ProcessGuid, so a process is named
  `lx:<pid>:<serial of its exec>`. An `AuditState` object remembers which name each live PID has, and it is
  kept across batches, because a child is often logged in a later batch than its parent.
- **Hex-encoded text.** A value containing a space arrives as bare hexadecimal. `a2="-c"` is text;
  `a2=6375726C...` is the same kind of thing, encoded. Only unquoted values are decoded.
- **Syscall numbers differ by architecture.** `connect` is 42 on x86-64 and 203 on a Raspberry Pi. Process
  creation is recognised by the presence of an `EXECVE` record instead, which is the same everywhere.

> **Q:** The Linux rules live in the same engine as the Windows ones. Why don't they fire on each other's
> events?
>
> **A:** Nothing stops them except what they look for. Windows rules match `powershell.exe` and registry
> paths; Linux rules match `/usr/bin/bash` and `/etc/cron.d/`. A test (`test_windows_and_linux_rules_do_not_cross_fire`)
> runs every scenario in the corpus and fails if a rule ever fires on the other platform's scenario.

### Lesson 26: A false positive the lab caught before you did

The first version of the "defences disabled" rule looked for `history -c` anywhere in a command line. The
benign scenario written beside it included `git commit -m 'history -c fix'`, and the lab reported 95%
precision. The fix was not a cleverer pattern. It was asking *which program can perform this action*:
`history -c` is a shell built-in, so it only counts inside a shell's command line; `ufw disable` only counts
when the program is `ufw` or a shell. Each pattern in `rules_linux.py` now carries the programs it applies to.
The same thing happened with `/etc/cron.d.bak/` matching a pattern meant for `/etc/cron.d/`.

Both were found by a benign case written *before* the rule was trusted. That is the habit to keep.

### What has not been proven

Everything in this chapter was tested against recorded and synthetic audit records, including both shapes
the journal stores them in. It has not been run against a live Linux machine. The first thing to do on the
Raspberry Pi is `sentinel-agent telemetry`, and to compare what it prints with `journalctl _TRANSPORT=audit`.

### Check your understanding

1. Why does `AuditState` have to outlive a single call to the collector? (Lesson 25.)
2. A rule for `systemctl stop auditd` fires on `grep -r "systemctl stop auditd" /etc`. What is the general
   fix, and where is it implemented? (Lesson 26.)


---

## Chapter 7 — Attacking your own sensor

Six chapters built a sensor and measured whether it finds attacks. This chapter asks a different question:
what happens when the attacker knows the sensor is there? An audit of the whole pipeline
([docs/audit/findings/detect.md](audit/findings/detect.md)) reproduced each problem below before anything was
changed. Every lesson here is a mistake this project actually made.

### Lesson 27: The input is written by the adversary

A command line is not data about an attack. It is text the attacker typed. Everything the engine reads
(command lines, file names, registry values, timestamps) is chosen by the person it is trying to catch.

The worst finding was small. A detection has a field for the process it concerns, limited to 300 characters.
A rule copied a command line into it. One command line longer than that made the rule raise an error, the
error escaped the engine, and the collector, which only moves its bookmark after a batch succeeds, read
the same record again. And again. Detection stopped until the agent was restarted, and all it took was one
long command.

Three separate defences now sit on that path, because each alone is one mistake away from failing:

- text that goes into a detection is clipped (`_clip` in `rules.py`), and long dedup keys are replaced by a
  prefix plus a hash, so the key stays unique but bounded;
- the engine wraps each rule: a rule that fails on an event is counted in `engine.rule_errors`, logged once
  with its traceback, and the other rules still see the event;
- the collector skips a record it cannot map and still advances.

> **Q:** If the first fix stops the error, why keep the other two?
>
> **A:** Because the first fix covers the one field that was found. The second covers every rule that will
> ever be written, including imported ones. The third covers records that fail before any rule runs. A sensor
> that one malformed record can stop is a sensor with an off switch the attacker can reach.

### Lesson 28: Time is input too

Every rule's window ("these three things within two minutes") is measured in event time, which is what makes
replays exact. But event time comes from the event. One record stamped in the year 2099 made every
half-finished chain look ancient, and they were all thrown away. The engine now drops events more than a day
ahead of the real clock and counts them (`dropped_future_events`). Old timestamps are left alone: replaying
last year's recording must keep working.

### Lesson 29: Worst case, not average case

Two data structures were fast in every test and catastrophically slow in production conditions.

**The process tree.** When full, it made room by scanning for the oldest exited process: a walk over every
node, on every insert. A tree is full precisely when a machine has been running for a while, so the steady
state of a long-running agent was 16 to 55 process creations per second. The fix keeps exited processes in
their own ordered list, so eviction takes the same time whatever the size.

**Wildcards.** A Sigma value like `*\temp\*\*.exe` was turned into a regular expression with `.*` for each
star. On text that almost matches, a regular expression engine tries every way of dividing the text between
the stars. With four stars and 2,000 characters that was six seconds; with more, hours. The replacement
(`_glob_match` in `sigma.py`) walks the text once and only ever returns to the most recent star, so its cost
is at most text length times pattern length.

> **Q:** The lab measured over 100,000 events per second. How did it miss both?
>
> **A:** It measured the cases it was given: a tree that never filled and rules with no wildcards under
> hostile text. A throughput number describes one workload. The question to ask of any structure is "what is
> the most expensive input, and who gets to choose it?"

### Lesson 30: Sent is not delivered

The engine reports a behaviour once and then stays quiet about repeats for an hour. The agent posted the
detections to the server and did not look at the answer. If the server was restarting, the detection was
gone: the engine believed it had reported it, and would not say it again.

The agent now keeps an **outbox**. Detections go in when the engine produces them and come out only when the
server has accepted them. That is "at least once" delivery, and it has a price: the server may receive the
same detection twice (the answer was lost, not the request). So the server has to be **idempotent**: a
detection whose last-seen time is not newer than what is stored changes nothing.

> **Q:** Why not make delivery "exactly once" and skip the idempotency?
>
> **A:** Because over a network you cannot tell "the server never got it" from "the server got it and the
> reply was lost". You can only choose which mistake to risk: losing it or sending it twice. A security tool
> chooses twice, and makes twice harmless.

### Lesson 31: A decision should expire

Dismissing a detection means "I looked, this is fine". The server stored that against the behaviour's key and
then swallowed every later occurrence with the same key, forever. Dismiss a script writing to a startup
folder in June and the server said nothing when different malware did the same in December.

A dismissal now covers an episode, not eternity: if the same behaviour comes back after 24 quiet hours, the
detection is reopened and the user is notified again. A quick repeat stays dismissed.

### Lesson 32: A lock that the burglar can re-key

The audit log is a hash chain whose head is signed with a key kept outside the database. The verifier had a
flaw that is easy to miss: when it found entries without a signature it helpfully signed them. So an attacker
who could edit the database file rewrote history, rebuilt the chain, deleted the signatures, and asked the
product to verify. It came back "verified", signed with the real key.

The fix has three parts, all outside the database: an **anchor** recording the last sealed position, a keyed
**tag** on every entry so rows cannot be invented, and one rule: *verification never writes*. The twelve
attacks in `test_audit_anchor.py` each perform the tampering with plain SQL and then run the product's own
check.

### What has not been proven

None of this was run on Windows. The engine fixes are platform-neutral and tested; the collector's behaviour
under a real, busy Sysmon log is not measured. Engine state and the outbox still live in memory, so a restart
at the wrong moment can lose a chain in progress or an unsent detection. That is the next piece of work.

### Check your understanding

1. One long command line used to stop detection entirely. Name the three places that now prevent it and say
   what each one covers that the others do not. (Lesson 27.)
2. Why does the engine drop events from the far future but accept events from the far past? (Lesson 28.)
3. The process tree was fast in the lab and slow on a real machine. What was different? (Lesson 29.)
4. The server receives the same detection twice. What does it do, and why is that the right design rather
   than a workaround? (Lesson 30.)
5. Why must an audit verifier never write to what it verifies? (Lesson 32.)

---

## Chapter 8 — Measuring before fixing

Chapter 7 fixed things that were broken. This chapter is about rules that worked exactly as written and were
still wrong, and about the order of work that keeps you honest.

### Lesson 33: Put the failure in the corpus first

The audit listed ordinary programs that set off the highest-severity rule, and one-step variations of attacks
that every rule missed. The tempting move is to fix the rules. The better move is to add those cases to the
labelled corpus first and run the lab:

```
before:  precision 90%   recall 73%   (TP 19  FP 2  FN 7  TN 16)
after:   precision 100%  recall 100%  (TP 26  FP 0  FN 0  TN 18)
```

The "before" line is the point. For six chapters the lab said 100% and 100%, and it was true of the corpus and
false of the world, because the same person wrote the rules and the cases. A score only means something
against cases the rule's author did not choose. Each new case is now permanent: a later change that breaks
one shows up as a number going down.

> **Q:** The corpus counts a scenario as detected if its rule fires once. One scenario has three variations.
> What can hide?
>
> **A:** Two broken variations behind one working one. That is why `test_rule_variations.py` asserts each
> variation by itself. The corpus measures the rule set; the unit tests pin the individual behaviours.

### Lesson 34: Trust where a program lives, not what it is called

The Linux persistence rule ignored files written by package managers, recognised by name: `apt`, `dpkg`,
`systemd`. So malware saved as `/tmp/apt` was trusted. The Windows credential rule had already learned this
(Lesson 22) and the Linux rule had not. A trusted writer must now run from a system folder such as
`/usr/bin`; the same name anywhere else is reported with *higher* confidence, because pretending to be a
system tool is itself a sign.

`crontab` shows the other half of the problem. It is how people edit their own schedule and also the standard
one-line way to persist. It cannot be trusted and it cannot be an alarm. So it is reported at medium severity
and low confidence, with text that says both things. Severity and confidence exist for exactly this.

### Lesson 35: Read the command, not the words

`grep -r "systemctl stop auditd" /etc` contains the words of an attack and is a search. The tamper rule looked
for the words anywhere in a shell's command line. It now splits the string the way a shell would
(`_simple_commands`): quotes are honoured, `;`, `&&` and `|` separate commands, `sudo` and `VAR=value`
prefixes are skipped, and a nested `sh -c` is opened. A pattern is only tried against a command whose
*program* is one that can do the thing.

### Lesson 36: Names can be changed; some cannot

Copying `powershell.exe` to `ps.exe` defeated every rule that looked at the file name. A Windows executable
carries the name it was built with inside the file, and Sysmon reports it as `OriginalFileName`. The agent had
been collecting that field all along and no rule read it. `_true_name` now prefers it when it names a program
the rules care about.

### Lesson 37: A suppression is a decision about one actor

"Trust Word" used to silence an entire attack chain, because Word appeared somewhere in the evidence. A
suppression is now judged against the process that did the thing. A folder prefix means that folder (not
`AcmeEvil` for `Acme`), `*` stays inside one folder name, and a bare file name is refused unless you say you
mean it in any folder. Until this chapter the agent also had no way to add one; now
`sentinel-agent config --suppress` does it, and requires a reason.

### Lesson 38: Remembering across a restart

The agent saves three things to a private file: the process tree, the record of what it has reported, and the
detections the server has not yet accepted. The save happens *before* the collector's bookmark moves. If the
agent dies between the two, it re-reads a few events (harmless, they are already reported). In the other
order it would have moved past events whose detections were never written down.

What is still lost: a chain that a multi-event rule is half way through. That state lives inside each rule,
and saving it is future work.

### Check your understanding

1. Why add a failing case to the corpus before fixing the rule? (Lesson 33.)
2. `/tmp/apt` writes a cron job. Why is the confidence higher than for `bash` doing the same? (Lesson 34.)
3. Which of these should the tamper rule report: `bash -c 'echo "ufw disable" >> notes.txt'`,
   `bash -c 'cd /tmp && sudo systemctl stop auditd'`? Why? (Lesson 35.)
4. State is saved before the bookmark moves. What goes wrong in the other order? (Lesson 38.)

---

## Chapter 9 — Learning what is normal

Every rule so far encodes what attackers do on any machine. This chapter adds the other kind of knowledge:
what *this* machine does. It is the first step toward anomaly detection, and it is mostly a lesson in how
little to claim.

### Lesson 39: Use statistics that outliers cannot bend

To ask "is this value unusual?" the obvious tool is the mean and the standard deviation. They fail in exactly
the situation you care about: the unusual values you have already seen stretch the standard deviation, so the
next one looks normal. `robust_score` uses the **median** and the **median absolute deviation** instead. Up to
half the history can be wild without moving either.

For things that change for good (a new workload, a new habit), `Ewma` keeps an average that leans toward
recent values. Its one rule: score first, update second, or a spike is compared with itself.

### Lesson 40: A baseline starts knowing nothing

`PairBaseline` counts how often each (parent program, child program) pair occurs on a device. On day one it
has seen nothing, so *everything* is new. Reporting all of it would be worthless, so the baseline is not
`ready` until it has seen enough program starts over enough days. That waiting period is called **cold
start**, and every anomaly system has one whether or not it admits it.

Two more pieces of housekeeping keep it honest over time. Counts are halved periodically, so a habit you
dropped a year ago fades (this is **concept drift**), and the table cannot grow without bound. And it can be
reset, with a generation number, for the day you realise it was learning during an incident.

> **Q:** What does a baseline learn if the machine was already compromised when it started?
>
> **A:** That the intruder is normal. A baseline has no idea what is good, only what is frequent. This is the
> deepest limit of anomaly detection and the reason it supplements rules and never replaces them.

### Lesson 41: Measure with data the model did not see

It would be easy to train the baseline on the corpus and then score the corpus: every benign scenario would
pass, because the baseline had memorised it. That is **leakage**, and it is how impressive, meaningless
numbers get made. `evaluate_pair_baseline` holds each benign scenario out in turn: learn from the others,
then test on the one it has never seen.

```
process baseline alone: flags 11 of 26 malicious and 5 of 18 benign scenarios
```

Read that plainly. It catches under half the attacks and raises a false alarm on more than a quarter of
ordinary scenarios. It is a weak signal. So it ships switched off, at low severity, with an explanation that
says "a statistical observation, not a known attack pattern". And the number describes a small hand-written
corpus; it says nothing yet about a real machine. Recording a real one is the next step, and until then no
"detection rate" appears anywhere in this project.

> **Q:** Why not use a more powerful model (an isolation forest, a neural network) to get better numbers?
>
> **A:** Better numbers on what? With no independent data there is nothing to show an improvement on. A
> complex model would fit the corpus better and tell you less. Complexity has to be earned by beating the
> simple method on data neither has seen.

### Check your understanding

1. Three spikes are already in the history. Why does the mean-based score miss the fourth and the median-based
   one catch it? (Lesson 39.)
2. What is cold start, and what would happen without the `ready` check? (Lesson 40.)
3. Why is "train on the corpus, test on the corpus" worthless, and what does leave-one-out change? (Lesson 41.)
