# Threat model

Who Sentinel defends against, what it protects, what it assumes, and what it does not claim. The controls
themselves are listed boundary by boundary in [docs/security-model.md](docs/security-model.md); this page is
the reasoning behind them and the risks that remain. Each control named here was exercised during the
repository audit ([docs/audit/SECURITY_AUDIT.md](docs/audit/SECURITY_AUDIT.md)).

## What is being protected

| Asset | Why it matters |
| --- | --- |
| The machine Sentinel runs on | A security tool with a remote-control weakness is worse than no tool. The agent must never become a way to run commands, read arbitrary files or scan other people's networks. |
| Collected security data | Software inventory, open findings, log events and detections are a map of how to attack the machine. |
| Credentials Sentinel holds | The admin password hash, session tokens, device tokens, integration API keys, the SMTP password and the audit signing key. |
| The integrity of what Sentinel reports | A finding wrongly shown as resolved, a detection silently dropped, or an audit log quietly edited defeats the purpose. |
| The user's privacy | Nothing about the machine leaves it unless the user turned on the integration that sends it. |

## Trust boundaries

```mermaid
flowchart LR
    subgraph machine["One machine, one signed-in user"]
        browser["Browser (dashboard)"]
        server["Server\n127.0.0.1 only, standard rights,\nstarts no process"]
        agent["Agent\nstandard rights, read-only,\nregistered checks only"]
        elevated["Elevated agent\nprotected copy, exits after one scan"]
        db[("SQLite database\n+ credential store")]
        ollama["Ollama (loopback)"]
    end
    internet["Integrations\n(off by default, logged)"]
    evidence["Collected evidence\nlogs, file names, advisories"]

    browser -- "session cookie + CSRF token" --> server
    agent -- "device token, pull-based jobs" --> server
    elevated -- "device token" --> server
    server --- db
    server -- "read-only tool results as data" --> ollama
    server -. "HTTPS, fixed hosts, global switch" .-> internet
    evidence -. "untrusted" .-> agent
    evidence -. "untrusted" .-> server
```

Every arrow is a place where one side must not trust the other:

- the server does not trust the browser (another site may be driving it), the agent's uploads, anything read
  from an integration, or the model's output;
- the agent does not trust the server (it validates every parameter itself and only knows its registered
  checks), and does not trust the content of what it reads;
- nothing trusts collected evidence. A log line, a file name, a process command line, an advisory headline or
  a Wi-Fi network name is attacker-controlled text. It is stored, shown and searched, never executed and never
  treated as an instruction.

## Who the adversary is

| Adversary | Can do | Sentinel's position |
| --- | --- | --- |
| A website the user visits, or a DNS-rebinding page | Send requests to `127.0.0.1` from the user's browser | **Defended.** Loopback-only bind, Host header check, no CORS, `SameSite=Strict` session cookie, CSRF token on every state change. |
| Another device on the network | Try to connect to the server | **Defended.** The server refuses to listen on anything but loopback. |
| Someone who controls text Sentinel collects (a log entry, a file name, a hostname, a breach title, a news headline) | Plant instructions or markup in evidence | **Defended.** Evidence is data: escaped in the dashboard, wrapped as untrusted for the model, never run. The model has read-only tools, and what it cites is checked against real records. |
| A malicious or compromised integration response | Return oversized, malformed or misleading data | **Defended** against oversize and malformed input (bounded, validated, fixed HTTPS hosts, no redirects). **Not defended** against a trusted source publishing wrong vulnerability data; provenance is recorded so it can be traced. |
| A stolen device token | Call the agent API as that device | **Limited.** It can upload results and detections for that one device, not read anything, not act as a user, not touch another device. Revocation is one click. |
| Another local user on a shared computer | Read files in the data folder, connect to the loopback port | **Partly defended.** They cannot sign in or pass the Host/CSRF checks without credentials; data files are created private to the owning user. The loopback port itself is reachable by every local user: on a shared machine the password is the boundary. |
| Code running as the signed-in user | Read the database, the credential store and the agent's token; edit files in the repository | **Out of scope.** That code already has everything the user has. The audit log's signature and anchor stop someone who can only write the database file; code that can also read the credential store can forge both. |
| An administrator, or code running elevated | Anything | **Out of scope.** |
| A malicious rule or fixture supplied by the user | Sigma rules with expensive regular expressions; huge recordings | **Limited.** Rules are parsed with a safe loader and can only match events; wildcard matching has a fixed worst case and a regular expression that repeats a repeating group is refused. Other expensive expressions are still possible: import rules from a source you trust. |

## Assumptions

1. The operating system account that runs Sentinel is not already compromised.
2. The machine is single-user, or the other users are trusted not to guess the dashboard password.
3. The user reads what a finding says before acting on it. Sentinel never changes the machine; a wrong or
   missing finding costs attention, not data.
4. Sysmon (Windows) or the audit subsystem (Linux) is configured to record the events Sentinel X needs. With
   no telemetry there are no behavioural detections, and Sentinel says so rather than showing an empty, clean
   page as good news.

## What Sentinel deliberately does not do

- **Remote access.** There is no TLS and no network listener. Remote agents need mutual TLS and device
  certificates first; until that exists the loopback bind is the control everything else rests on.
- **Response actions.** The agent still cannot stop a process, quarantine a file, block a connection or change
  a setting. One action now exists outside it: a separately installed program, `sentinel-responder`, can
  switch network adapters off and back on when the server on this computer orders it, and by the owner's
  decision the server may order that by itself on two listed signs once armed. It is a new privileged
  component, so it widens what a compromise of the server could do: an attacker who controls the server
  process could disconnect the computer (a nuisance) or, during an isolation, reconnect it. It cannot be made
  to run anything else. It has not been run on Windows yet. See `docs/design/response.md`.
- **Prevention.** Sentinel X detects and explains; it does not block. Detection happens after the event.
- **Tamper-proof telemetry.** An attacker with administrator rights can stop Sysmon, clear logs or kill the
  agent. Log clearing and protection being switched off are themselves detected, when the evidence survives.

## Residual risks, stated plainly

| Risk | Why it remains | What reduces it |
| --- | --- | --- |
| A detection engine restart loses multi-stage chains that were in progress | Correlation state is held in memory | The window is minutes long; single-event rules are unaffected |
| More events than one read can carry between two polls | The collector reads a bounded batch | The cursor only advances past what was read, so the remainder is picked up on the next cycle |
| A local model states something the evidence does not support | Language models do this | Citations are validated, severity and status claims are checked against the record, and every answer links to its sources; the deterministic explanations work without any model |
| "No vulnerabilities found" read as "not vulnerable" | Coverage is uneven by source | Software with no data source is shown as "no source", never as clean |
| A perfect lab score read as real-world accuracy | The corpus is small and written by the same people as the rules | The lab reports its corpus size and says what the number means; independent datasets are replayed separately |
| A restored backup looks like a truncated audit log | The record of the last sealed entry is kept outside the database, so an older database is behind it | `verify-audit` reports the mismatch and nothing new is sealed until the owner runs `reanchor-audit`; this is the intended behaviour |
| A detection is never delivered because the agent stopped while the server was down | Unsent detections wait in memory (up to 2,000) | They are re-sent every cycle while the agent runs; persisting them is on the roadmap |
| The elevated agent reads its server address and identity from the user's profile | An administrator-only configuration needs a Windows install change | The address is re-validated and must be this computer; user-supplied folders, rules and telemetry are ignored when elevated |

## Reporting a problem with this model

If you can break one of the "Defended" rows, that is a vulnerability: see [SECURITY.md](SECURITY.md).
