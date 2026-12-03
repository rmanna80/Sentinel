# Architecture audit

Date: 2026-12-03. What the system is today, which parts of the design hold, and which will not carry the work
the directive asks for. Proposed changes are in [ROADMAP.md](../../ROADMAP.md).

## Shape

```
 browser ──HTTP, loopback──▶ server (FastAPI) ──▶ SQLite (WAL)
                               ▲      │
        polls for jobs, posts  │      └─ optional outbound: vulnerability sources, breach check,
        results and detections │         advisory feed, local model (each off until switched on)
                               │
                             agent ──▶ allowlisted commands, registry, files in allowed folders
                               │
                               └─ Sentinel X: Sysmon / auditd reader ─▶ process tree ─▶ rules ─▶ detections
```

- **One contract package.** `sentinel_core` defines the models both sides exchange, the command table, target
  validation, redaction and the telemetry schema. Agent and server import it; neither imports the other.
- **The agent pulls.** The server never connects to an agent. The agent polls for scan jobs, runs checks from a
  registry, and posts results. Every command it can run is a named entry with typed parameters.
- **Detection runs on the agent.** Raw telemetry stays on the device; only detections with their supporting
  events travel to the server.
- **The server is a monolith with feature modules.** Core routes live in `api/`; thirteen features (`phases/`)
  register their own routes and tables. One SQLite database, migrations through Alembic.
- **The dashboard is a static bundle** served by the server; it talks to the same origin only. Its API types
  are generated from the server's OpenAPI description, so a contract change breaks the build, not the user.

## What holds

| Decision | Why it is right for this product |
| --- | --- |
| Pull-only agent, no listening port | Removes the whole class of "server commands device" attacks. The directive's "no arbitrary remote command execution" is a property of the structure, not of a filter. |
| Allowlisted command table in the shared package | The server cannot ask for something the agent does not already know how to do. Review of new capability happens in one file. |
| Detection on the device, detections only to the server | Keeps command lines and file paths of ordinary activity off the server. Bounds server storage. |
| Loopback by default, host and origin checks | A browser on another machine, or a hostile page in this browser, cannot drive the API. |
| Findings carry evidence, kind and confidence | The score and the assistant can both say what a claim rests on. |
| Deterministic engine driven by event time | Replays are exact, which is what makes the corpus and regression runs meaningful. |

## What will not stretch

These are structural limits, not bugs. Each blocks a later phase of the directive.

1. **Single machine by construction.** The server binds to loopback, the elevated agent refuses any other
   address, sessions and throttles assume one local user, and device identity is a bearer token. Multi-device
   use (Phase 7) needs mutual TLS with a private certificate authority, per-device certificates with
   revocation, and roles. None of that exists and the directive rightly forbids opening the port before it
   does.
2. **Telemetry by polling.** The Windows reader starts PowerShell every cycle to query the Sysmon log. Latency
   is the polling interval; cost grows with event volume; and it depends on Sysmon being installed. A real
   sensor needs an event subscription (ETW or the event log subscription API) in a long-lived process, and the
   Linux side needs the same treatment in place of reading audit records in batches.
3. **Engine state lives in memory.** A restart forgets chains in progress and the outbox of unsent detections
   (D-11). The agent already has a small state store; the engine does not use it.
4. **One process, one database writer.** SQLite in WAL mode is the right choice for one machine. Ingest holds
   a write transaction per batch (DA-09) and retention covers two tables (DA-10). At several devices this
   needs batching and a retention policy for every growing table before it needs a different database.
5. **No response path.** Nothing in the system can act: the agent has no write operations at all. That is a
   strength today. Phase 8 (response) must add a separate, approval-gated, reversible action channel without
   turning the read-only command table into a general one.
6. **Rules are code.** Built-in rules are Python classes. Sigma import covers single-event rules only. There is
   no versioned rule package, no per-rule enable switch from the dashboard, and suppression cannot be configured
   from the server (D-16).
7. **The feature modules are named after build phases** (`phases/`), not after what they do, and several are
   over a thousand lines (`vuln_matcher.py` is about 1,300). This is a maintenance cost, not a defect; splitting
   them is worth doing when each is next changed, not as a project of its own.

## Trust boundaries, as they are

| Boundary | Authenticated by | Weakest point found | State |
| --- | --- | --- | --- |
| Browser to server | Session cookie, CSRF token, origin and host checks | Throttle shared by all local clients (SA-11) | Open, low |
| Agent to server | Bearer token from the OS credential store | Token readable by a proxy named in the environment (AG-02) | Fixed |
| Standard user to elevated agent | File permissions on the protected install | Credential library loaded user-controlled code (AG-01); configuration still read from the user's profile (AG-06) | Fixed; in part |
| Telemetry to engine | None: event content is attacker-influenced | One long field stopped detection (D-01) | Fixed |
| Database to audit verifier | Signing key and anchor outside the database | Verifier re-signed forgeries (DA-01, DA-02) | Fixed |
| Stored text to the assistant | Tool output is fenced as data; no write tools | A citation can be valid while the sentence is wrong (DA-06) | Open |
| Server to outside services | Each integration off by default; address checks | Loopback exception is a prefix test (SA-05), unreachable today | Open, low |
