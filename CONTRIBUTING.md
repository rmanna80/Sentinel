# Contributing

Read [docs/dev-conventions.md](docs/dev-conventions.md) first: it is the working agreement for agent checks,
server modules, detection rules and tests. This page is the short version of how a change gets in.

## Before you write code

- Sentinel is read-only by design. A change that makes the agent write, delete, stop or quarantine anything,
  or that lets the server start a process, needs a design discussion first, not a pull request.
- Nothing is executed from untrusted input: not from the server to the agent, not from collected evidence to
  the AI assistant, not from the internet to the rules.
- No outbound request without an entry on the Integrations page, an off-by-default switch, and a line on the
  Outbound data page. Use `integrations/http.py:request(...)`; never `httpx` directly.
- No placeholder features. A page, button or endpoint ships only when it does what it says with real data.

## Set up and check your work

```bash
uv sync                                    # Python 3.12 and every dependency
uv run ruff check packages scripts         # lint (includes Bandit security rules)
uv run mypy packages/core/src packages/detect/src packages/agent/src packages/server/src
uv run pytest                              # about two minutes
cd web && npm ci && npm run lint && npm test && npm run build
```

CI runs the same commands on Linux and Windows. A change is ready when all of them pass.

## What every change needs

- **Tests that would fail without it.** For security behaviour that means a test for the allowed case, the
  refused case, the wrong-caller case and the malformed-input case. Never delete or weaken a test to make a
  build pass.
- **Fixtures, not live systems.** Agent checks and collectors are tested against hand-written output in the
  real format (see `sentinel_agent/testing.py`). Say in the fixture that it is hand-written.
- **A migration** for any schema change, and `uv run pytest packages/server/tests/test_migrations.py` green.
- **Documentation** in the same change: `docs/checks.md` is generated (`uv run python scripts/gen_checks_doc.py`);
  the rest is hand-maintained. State the limits of what you added.
- **Measurements, if you claim speed or accuracy.** `scripts/run_detection_lab.py` for detection quality,
  `scripts/perf_baseline.py` for performance. Report the numbers and the machine.

## Detection rules

A rule needs an id, ATT&CK technique ids, at least one malicious scenario and one benign scenario in the lab
corpus, and an explanation a non-specialist can act on. A rule that fires on ordinary administration is a
bug even if it also catches the attack.

## Commits and pull requests

One coherent change per pull request. Say what changed, why, how you tested it, and what it does not do.
