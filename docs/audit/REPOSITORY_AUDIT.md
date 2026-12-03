# Repository audit

Date: 2026-12-03. Branch audited: `claude/detection-depth` (the newest code; `main` is one merge behind it).

This is the index. The other files in this folder hold the detail:

| File | What it covers |
| --- | --- |
| [SECURITY_AUDIT.md](SECURITY_AUDIT.md) | Every finding, its priority, whether it was reproduced, and whether it is fixed |
| [ARCHITECTURE_AUDIT.md](ARCHITECTURE_AUDIT.md) | How the pieces fit, where the design is sound, where it will not stretch |
| [PERFORMANCE_BASELINE.md](PERFORMANCE_BASELINE.md) | Measured numbers and how to reproduce them |
| [findings/](findings/) | The four original reports, as written before any fix, with evidence |
| [../../ROADMAP.md](../../ROADMAP.md) | What is planned, in order, and what needs a decision from the owner |

## How the audit was done

Four areas were reviewed separately: the server's sign-in and HTTP surface; the agent and its install scripts;
the detection pipeline; and data integrity, scoring, vulnerability matching and the assistant. Each reviewer
had to run the code and attach output. A finding is marked **verified** only if it was reproduced on this
branch; anything that could not be run here (it needs Windows, a live kernel, or a third-party data set) is
marked **hypothetical** and says what would confirm it. Nothing in the reports is inferred from file names.

Priorities: **P0** breaks a security guarantee the product makes, or stops it working, with no unusual
precondition. **P1** does the same with a precondition, or silently loses security data. **P2** is a real
defect with limited reach. **P3** is hardening.

## What is in the repository

| Part | Source lines | Test files | Role |
| --- | --- | --- | --- |
| `packages/core` | 935 | 3 | Shared contract: models, allowlisted commands, redaction, telemetry schema |
| `packages/agent` | 7,903 | 15 | Read-only collector: 36 check modules, command runner, Sysmon and auditd readers |
| `packages/detect` | 3,150 | 9 | Sentinel X: process tree, engine, rules, Sigma import, labelled corpus and lab |
| `packages/server` | 18,024 | 26 | FastAPI application, SQLite through SQLAlchemy and Alembic, 13 feature modules |
| `web` | 14,957 | 17 | React and TypeScript dashboard |

Test count after this pass: 980 Python tests and 72 dashboard tests, all passing; `ruff` and `mypy` clean.

## Summary of findings

| Area | P0 | P1 | P2 | P3 | Fixed in this pass | Report |
| --- | --- | --- | --- | --- | --- | --- |
| Server and HTTP surface | 0 | 0 | 3 | 12 | 6 | [server_api.md](findings/server_api.md) |
| Agent and install scripts | 1 | 3 | 8 | 6 | 10, and 4 in part | [agent.md](findings/agent.md) |
| Detection pipeline | 1 | 5 | 15 | 4 | 9, and 1 in part | [detect.md](findings/detect.md) |
| Data, scoring, assistant | 0 | 2 | 9 | 9 | 5 | [data_ai.md](findings/data_ai.md) |

Both P0 findings and eight of the ten P1 findings are fixed, each with a test that fails on the old code.
The two P1 findings still open are listed at the top of the roadmap with the reason.

## What was found to be sound

The reports each end with a list of things that were attacked and held. The short version:

- No path from a browser or an enrolled device to another device's data, and no unauthenticated endpoint that
  changes state. Session, CSRF, origin and host checks behaved as documented under direct testing.
- The agent runs only named commands from a fixed table with validated parameters; nothing a server sends can
  become a shell string. That property survived the review. What did not survive were the edges around it
  (targets that a scanner reads as ranges, a credential library that loads code from the user's profile), and
  those are fixed.
- The assistant has no tool that writes, runs a command, or reaches the network; text from tools is fenced as
  data. No injection attempt in the evaluation set changed that.
- The detection engine is deterministic: replaying the same recorded events yields the same detections.

## Process and supply chain

Found missing and added in this pass: a security policy, a threat model at the top level, contribution rules,
code owners, issue and pull request templates, weekly dependency update configuration, a changelog. The CI
workflows ran with default token permissions and unpinned actions; they now run read-only with every action
pinned to a commit. The dashboard's lint step was not run in CI and now is.

Not done, because they are the owner's decisions: choosing a licence (the repository has none, which means
all rights are reserved), enabling private vulnerability reporting on GitHub (SECURITY.md points to it),
branch protection on `main`, and merging `claude/detection-depth` and this branch.
