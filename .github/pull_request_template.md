## What changed and why

## How it was tested

- [ ] `uv run ruff check packages scripts` and `uv run mypy ...` pass
- [ ] `uv run pytest` passes; new behaviour has tests for the allowed, refused and malformed cases
- [ ] `cd web && npm run lint && npm test && npm run build` pass (if the dashboard changed)
- [ ] Schema change has a migration and `test_migrations.py` passes (if models changed)

## Security and privacy

- [ ] The agent still only reads; the server still starts no process
- [ ] No new outbound request, or it is off by default, listed on the Integrations page and logged
- [ ] Nothing collected from a device is treated as an instruction

## Limits

What this change does not do, and anything a user should know before relying on it.
