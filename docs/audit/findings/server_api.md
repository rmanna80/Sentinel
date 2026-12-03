# Sentinel audit: server authentication, authorization and HTTP surface

Scope: `packages/server/src/sentinel_server/{app,deps,config,db,cli}.py`, `security/`, `api/`, every router in `phases/`,
`integrations/http.py`, `services/secrets.py`, `phases/field_data.py`, `phases/reports.py`. Read against
`docs/security-model.md` and `docs/architecture.md`. Repository was not modified. No full test suite run.

Paths below are relative to `packages/server/src/sentinel_server/`. All "VERIFIED" items were reproduced with the
FastAPI TestClient scripts listed at the end (Linux, umask 022, FastAPI 0.162) unless marked "code reading".

## Overall result

No P0 or P1 defect found. The core model holds: all 127 API route/method pairs were enumerated and every one except
the six intended public ones depends on `current_auth` or `current_device`; CSRF is enforced inside `current_auth`
for every non-GET; device tokens and user sessions are not interchangeable; device A cannot touch device B's scan.
There is no string-built SQL, no subprocess, no pickle/yaml/eval, no redirects, and no CORS. Findings are three P2
items (file permissions at rest on POSIX, an enrollment-code race, unvalidated settings values) and a set of P3
hardening items.

## Findings

### SA-01 (P2, VERIFIED) Data folder, setup token and database are created world-readable on POSIX
- Where: `config.py:73-75` `Settings.ensure_dirs`; `app.py:77` `_prepare_setup_token`; SQLite file created by `db.py:21 init_engine`.
- Evidence (`t2_auth.py`): after `create_app` with umask 022: data dir `0o755`, `setup-token.txt` `0o644`,
  `sentinel.db`, `-wal`, `-shm` `0o644`, `reports/` and `logs/` `0o755`. Only `secrets.json` is `0o600`.
- Impact: on a Linux/Raspberry Pi host with more than one account and a traversable home directory, another local
  user can read `setup-token.txt` and complete `POST /api/auth/setup` first (the exact threat the "First run" row
  names), or read the database: evidence, findings, monitored email addresses, Argon2 hashes, and the per-session
  CSRF tokens, which are stored in clear (`models.py:69`). Session and device tokens are hashed, so they do not leak.
  Windows is not affected in the default location (`%LOCALAPPDATA%` is per-user).
- Fix: create the data dir with mode `0o700` (and `chmod` an existing one), write the setup token with
  `os.open(..., O_CREAT|O_EXCL|O_WRONLY, 0o600)`, and set `os.umask(0o077)` in `cmd_serve` before the engine is created.

### SA-02 (P2, VERIFIED) Enrollment codes are not single-use under concurrency
- Where: `api/agent.py:45-62` `enroll` (check at line 48, mark used at line 59, no lock or conditional update).
- Evidence (`t2_auth.py`): one fresh code, 8 parallel `POST /api/agent/enroll` -> statuses `[200, 200, 403 x6]`
  and two `Device` rows, each with its own valid device token.
- Impact: the doc's "single use" does not hold for simultaneous requests. Someone who sees the code (it is shown on
  screen and passed as `--code` on a command line) can enroll alongside the real agent without making the real
  enrollment fail, which is the signal the owner would otherwise notice. The second device then holds a valid token
  for `/api/agent/*` (its own device only).
- Fix: consume the code atomically: `UPDATE enrollment_codes SET used_at=:t WHERE id=:id AND used_at IS NULL` and
  proceed only if `rowcount == 1` (or `BEGIN IMMEDIATE` around the read on SQLite).

### SA-03 (P2, VERIFIED) `PUT /api/settings/{key}` validates key names only, not value types
- Where: `api/admin.py:69-83` `put_setting` (only `integrations` gets `_validate_integrations`, line 86).
- Evidence (`t3_inputs.py`):
  - `PUT /api/settings/field_data {"own_ssids":[1,null]}` -> 200; afterwards `GET /api/field/known-networks` and
    `GET /api/field/summary` raise `ValidationError` (500) and `POST /api/field/captures` raises
    `AttributeError: 'int' object has no attribute 'strip'` (500) (`phases/field_data.py:178-181`).
  - `PUT /api/settings/notifications {"timezone":7,"quiet_hours_enabled":"yes","smtp_host":["x"],"smtp_port":"abc",...}`
    -> 200; the notifications background tick then raises `TypeError` every cycle (`phases/notifications.py:105-109`
    `_tz` catches only `ZoneInfoNotFoundError`/`ValueError`), so digest email stops; test-email reports an AttributeError.
  - `retention {"log_event_days":-5,"metric_days":"1e9"}` and `integrations {"osv":{"enabled":false,"blob":"x"*100000}}`
    are stored as sent (retention is read defensively by `_days`, so that one is harmless).
- Impact: an authenticated request (or a dashboard bug) can leave pages and a background job failing until the
  value is overwritten through the API; nothing rejects or repairs it. Authenticated only, so not a privilege issue.
- Fix: one Pydantic model per settings group (types, ranges, `Literal` severities, `HH:MM`, `ZoneInfo` check, port
  1-65535, list item types) and `extra="forbid"` for nested integration objects; make readers tolerant as well.

### SA-04 (P3, VERIFIED) Secrets fallback file is world-readable between write and chmod
- Where: `services/secrets.py:30-37` `_write_fallback` (`write_text` then `os.chmod(0o600)`).
- Evidence (`t4_prod.py`): a watcher thread observed modes `['0o600', '0o644']` on `secrets.json` during first writes.
- Impact: brief window in which HIBP/NVD keys, the SMTP password (and the audit signing key if it lives in this file)
  are readable by other local users; compounded by SA-01's 0755 folder. Final state is correct (0600).
- Fix: `os.open(tmp, O_WRONLY|O_CREAT|O_EXCL, 0o600)`, write, `os.replace(tmp, p)`.

### SA-05 (P3, VERIFIED as function behaviour; not reachable from any current caller) Outbound gate's loopback exception is a string prefix test
- Where: `integrations/http.py:81` `request`: `url.startswith("http://127.0.0.1")`.
- Evidence (`t3_inputs.py`, mock transport): `http://127.0.0.1.evil.example/x` and `http://127.0.0.1@evil.example/x`
  are sent over plain HTTP; `http://example.com/` and `ftp://x/` are refused.
- Impact: none today. Every caller uses a constant HTTPS base URL with `quote()`d path parts, and MSRC's
  response-supplied URL is pinned to `https://api.msrc.microsoft.com` (`integrations/msrc.py:97-101`). It is a trap
  for a future integration that takes a URL from settings or a response.
- Fix: parse with `urlsplit`; allow `https`, or `http` only when `hostname == "127.0.0.1"` and no userinfo.

### SA-06 (P3, VERIFIED) Unhandled exceptions reachable from request input return bare 500s
- `GET /%00` (anonymous) -> `ValueError: embedded null byte` in `app.py:153` `spa` (`Path.resolve()`); HTTP 500.
- Any integer path parameter above 2^63, for example `GET /api/scans/99999999999999999999999` (signed in) ->
  `OverflowError` in `db.get` (`api/scans.py:105` and every `{..._id}` route); HTTP 500.
- `POST /api/agent/metrics` with `"value": NaN` -> `IntegrityError NOT NULL metric_samples.value`
  (`api/agent.py:203`), the whole batch is lost; `Infinity` and `1e400` are stored and later serialise as `null`.
- `POST /api/field/captures` with `observations[].data = {"ssid": 5}` or `{"bssid": 7}` -> `AttributeError`
  (`phases/field_data.py:222` lets `data` override `bssid`/`ssid`; lines 87-88 assume strings).
- `PATCH /api/tasks/{id} {"title": null}` sets a NOT NULL column to NULL (`api/findings.py:205`; code reading).
- 500 responses carry no security headers (`content-security-policy`, `x-frame-options` absent), because Starlette's
  `ServerErrorMiddleware` sits outside `SecurityHeadersMiddleware`. The body is only "Internal Server Error": no
  stack trace or internals leak.
- Fix: reject NUL in `spa` (return the shell/404); bound ids with `Path(ge=1, le=2**63-1)`; `allow_inf_nan=False` on
  `MetricSample.value`; build `ap` as `{**o.data, "bssid": ..., "ssid": ...}` and coerce to `str`; refuse null
  `title`; add a catch-all `Exception` handler that returns JSON 500 so the header middleware applies.

### SA-07 (P3, VERIFIED) Request bodies are read and validated before authentication; oversize chunked uploads answer 400, not 413
- Where: FastAPI reads the body before resolving `Depends(current_auth/current_device)`; `security/middleware.py:88-142`.
- Evidence: anonymous malformed JSON gets 422 (not 401) on 34 of 56 state-changing routes (`t1_routes.py`). An
  anonymous client may send up to 32 MB to any `/api/agent/*` route and have it buffered and JSON-parsed before the
  token is checked (20 MB accepted and parsed, `t2_auth.py`). Chunked 3 MB to `/api/auth/login` and chunked 33 MB to
  `/api/agent/metrics` are refused, but as `400 "There was an error parsing the body"`: FastAPI converts the
  middleware's `BodyTooLarge` (line 129) into its own 400 before line 140 can send the 413.
- Impact: the size limit itself is effective, including for chunked bodies (the doc claim holds). The cost is a
  pre-auth memory/CPU allowance of 32 MB per request for local callers and a misleading status code.
- Fix: in the middleware, for `/api/agent/` paths other than `/enroll`, require an `Authorization: Bearer` header
  before granting the 32 MB allowance (else use 2 MB); send the 413 from `limited_receive`'s caller by tracking
  the overflow flag and replacing the response start, or raise `HTTPException(413)` instead of a private exception.

### SA-08 (P3, VERIFIED) `/api/openapi.json` is served to anonymous clients in production mode
- Where: `app.py:111-112` (`docs_url` is disabled in production, `openapi_url` is not).
- Evidence (`t4_prod.py`, mode=production): anonymous `GET /api/openapi.json` -> 200 with 103 paths; `/api/docs` -> 404.
- Impact: full route and schema inventory without signing in. Loopback and Host-checked, so low.
- Fix: `openapi_url=None` in production (the web types are generated at build time), or put it behind `current_auth`.

### SA-09 (P3, VERIFIED) Expired sessions are only deleted when presented; CSRF token stored in clear
- Where: `deps.py:36-56` `current_auth`; `app.py:45-60` `BackgroundLoop.run_once`; `models.py:69`.
- Evidence (`t2_auth.py`): a session row expired 29 days ago is still present after a background tick. The
  `csrf_token` column equals the token returned to the browser.
- Impact: slow table growth; with SA-01, a reader of the database learns live CSRF tokens (useless without the
  session cookie, which is hashed).
- Fix: delete `expires_at <= now` and idle-expired rows in the background loop; store `sha256(csrf)` or derive the
  CSRF token as an HMAC of the session token.

### SA-10 (P3, VERIFIED) `change-password` has no attempt limit; a locked account answers differently
- Where: `api/auth.py:136-152` `change_password`; `api/auth.py:104-105` `login`.
- Evidence: 12 consecutive wrong `current_password` values all return 403, no 429 or lockout. A locked existing user
  returns 423 (before any hashing) while an unknown user returns 401.
- Impact: a holder of a stolen live session can guess the password at Argon2 speed without limit; the 423 confirms a
  username exists once it is locked. Both minor for a single-user tool.
- Fix: apply `rate_limiter` and the failed-login counter to `change_password`; for locked accounts do the dummy
  verify and return the same 401 (or accept the 423 and document it).

### SA-11 (P3, VERIFIED; follows from the documented design) Sign-in throttle and lockout are shared by every local client
- Where: `api/auth.py:95-96,104-113`; `deps.py:70` `client_ip` (always 127.0.0.1).
- Evidence: after 5 bad logins from one client, a different client with the correct password gets 429; after 10
  failures the correct password gets 423 for 15 minutes. Existing sessions keep working.
- Impact: any local process can keep the owner from signing in. A web page cannot: a cross-site POST cannot carry a
  JSON content type without a preflight, and `text/plain` bodies are rejected with 422 before the limiter runs
  (verified). Recovery exists (`sentinel-server reset-password` clears the lock).
- Fix (optional): document it; or exempt a correct password from the per-IP limiter by checking the limiter after
  verification for known users.

### SA-12 (P3, VERIFIED) Agent endpoints: silent truncation and unbounded fields
- Where: `api/agent.py:202` (`body[:50]`), `:166` (`body[:MAX_DETECTIONS_PER_POST]`), `:66-71` `hello`;
  `sentinel_core/models.py` `HostInfo`, `CheckDescriptor`, `AgentHello` (no length limits).
- Evidence (`t6_agent.py`): 60 metrics posted -> 204, 50 stored. `hello` with 20,000 checks and a 100,000-character
  hostname -> 204, all stored; `GET /api/checks` then returns 11.7 MB and every `POST /api/scans` loads that catalog.
- Impact: needs a valid device token. Extra samples are dropped without an error, which differs from the doc's
  "refused whole, never truncated" stance for results; a misbehaving agent can bloat the device row.
- Fix: `Field(max_length=...)` on `HostInfo` strings, `AgentHello.checks`, `Detection.events`; return 413/422 when
  a metrics or detections batch exceeds the cap instead of slicing.

### SA-13 (P3, VERIFIED by code reading) List endpoints without pagination or row caps
- `GET /api/devices` (`api/devices.py:55`, plus one posture query set per device), `GET /api/tasks`
  (`api/findings.py:190`), `GET /api/iocs` (`phases/detection.py:1344`; imports are 10,000 per call with no total cap),
  `GET /api/email/identities` and `/identities/{id}/history` (`phases/email_security.py:405,536`),
  `GET /api/devices/{id}/metrics` (`api/devices.py:114`: loads every sample for up to 90 days into memory before
  down-sampling; `metric` list length unbounded), `GET /api/dashboard/overview` (loads every open finding),
  `GET /api/scans/{id}/export`, `/api/export/findings`, `/api/audit/export` (whole result in memory, by design).
- Impact: response size and memory grow with data volume; authenticated only. `limit`/`offset` on the paged routes
  are bounded correctly (`limit=100000` and `offset=-1` -> 422).
- Fix: add `limit`/`offset` to the listed routes, aggregate metrics in SQL, count open findings with `GROUP BY`.

### SA-14 (P3, HYPOTHETICAL) Session cookie is host-scoped, not port-scoped
- Where: `api/auth.py:45-48` (`SameSite=Strict; HttpOnly; Path=/`, no `Secure`, no `__Host-` prefix).
- Reasoning: browsers ignore ports for cookies and for "same-site". Another HTTP service on `127.0.0.1`/`localhost`
  at a different port receives `sentinel_session` on any request the browser makes to it, and with the raw token it
  can call `GET /api/auth/state` to obtain the CSRF token. Pages from such a service are also same-site, so they can
  trigger Sentinel's GET routes with the cookie attached, including ones with side effects (audit rows on the export
  and download routes; an outbound call via `GET /api/email/pwned-range/{prefix}`, rate limited to 30/min). They
  cannot read responses or send the CSRF header (no CORS; preflight returns 405, verified).
- Not reproduced (needs a browser and a second local service). The docs do not mention this limit.
- Fix: document it; consider binding the session to a second secret the page holds in memory (sent as a header on
  every request, GETs included) so the cookie alone is not sufficient.

### SA-15 (P3, VERIFIED) Assistant URL is validated by two different rules
- Where: `api/admin.py:86-100` `_validate_integrations` vs `phases/assistant.py:117-132` `check_local_url`.
- Evidence: `PUT /api/settings/integrations` accepts `http://[::1]:11434`, `http://127.0.0.1` (no port) and
  `http://127.0.0.1:11434?x=1`; the runtime check refuses all three, so the assistant silently reports "unavailable".
  All hostile forms (`127.0.0.1:11434@evil`, `evil#@127.0.0.1`, `127.0.0.1.evil`, `127.1`, `0.0.0.0`, `https`,
  backslash userinfo, trailing-dot localhost) are refused by both.
- Impact: none for security (fails closed); a confusing saved-but-unusable setting.
- Fix: call `check_local_url` from `_validate_integrations`.

## Documented limitations (not defects)
- No TLS, cookie without `Secure` over HTTP on loopback; single user, no roles: stated under "Not in scope".
- Code running as the signed-in user can read the credential store / secrets file: stated in the audit-log row.
- SMTP host/port are free-form and `smtp_starttls` can be turned off (credentials then go in clear): email is an
  explicit, user-configured outbound channel that obeys the global switch and is logged.
- Device tokens do not expire or rotate; revocation is the control.

## Verified sound
- Route coverage: 127 route/method pairs; only `GET /api/auth/state`, `POST /api/auth/setup`, `POST /api/auth/login`,
  `POST /api/agent/enroll`, `GET /api/health` and the SPA fallback have no auth dependency (`t1_routes.py`).
- Anonymous access and device token on user routes -> 401; user session on agent routes -> 401; session without or
  with wrong CSRF header, or with another session's CSRF token -> 403 (`deps.py:36-56`).
- Object-level: device 1's token on device 2's scan (`plan`, `heartbeat`, `complete`) -> 404; `jobs/next` only
  returns the caller's scans (`api/agent.py:103-107`). Assistant conversations are owner-checked (`phases/assistant.py` `_own`).
- Tokens: sessions and device tokens are 256-bit `secrets.token_urlsafe(32)`, stored only as SHA-256; enrollment
  codes 60-bit, stored hashed, 15-minute expiry, reuse and expiry -> 403, 10 attempts/min then 429 (`security/__init__.py`, `api/agent.py:43`).
- Setup: 96-bit token, constant-time compare, rate limited, second setup -> 409, token file removed after use (`api/auth.py:66-88`).
- Sessions: 30-minute idle and 12-hour absolute expiry enforced; logout deletes the row; password change removes
  every other session; CLI reset removes all (`deps.py`, `api/auth.py`, `cli.py:59-84`).
- Cookie: `HttpOnly; SameSite=strict; Path=/; Max-Age=43200`; `Secure` set when the scheme is https.
- Passwords: Argon2id, t=3, m=64 MiB, p=4, 16-byte salt; 12-character minimum; dummy-hash path for unknown users,
  measured medians 222 ms (unknown) vs 238 ms (known), within noise (`t5_timing.py`).
- Login limiter: 5/min then 429; lockout after 10 failures; `X-Forwarded-For` does not change the limiter key and
  uvicorn runs with `proxy_headers=False` (`cli.py:44`).
- Host check: wrong host, wrong port, missing port, empty, trailing dot, userinfo and comma-joined values -> 421;
  case-insensitive match; `testserver` only in test mode; covers websockets (`security/middleware.py:23-47`).
- Bind: `cmd_serve` refuses a non-loopback host and always passes `127.0.0.1` to uvicorn (`cli.py:37-45`).
- No CORS: preflight -> 405 with no `Access-Control-*`. Cross-site "simple" POSTs (`text/plain`, no content type)
  are rejected with 422 before any handler logic.
- Body limit: `Content-Length` over 2 MB -> 413; chunked bodies are counted and cut off; 32 MB applies only under `/api/agent/`.
- Security headers on normal responses: CSP (`script-src 'self'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`,
  `nosniff`, `no-referrer`, COOP/CORP, `Cache-Control: no-store` on `/api/*`; no `Server` header.
- SPA fallback: encoded `../` forms, `//etc/passwd`, `/assets/../../x` all return the shell; `/api/*` unknown -> 404 (`app.py:149-156`).
- Reports: file names are server-generated UUIDs, checked by regex and parent directory on read and delete; a stored
  name tampered to `../secrets.json` -> 403 on download and no file touched on delete; download name is slugged (`phases/reports.py:68-81`).
- Field upload: CSV capped at 1.5 M characters and 5,000 rows; only the AP table is parsed; nothing is written to disk.
- SQL: all queries go through SQLAlchemy expressions with bound parameters; no f-string or `text()` SQL in the server.
- No `subprocess`, `pickle`, `yaml`, `eval`/`exec`, `os.system` or `RedirectResponse` anywhere in `sentinel_server`.
- Outbound: every integration URL is a constant HTTPS origin; `follow_redirects=False`; global switch checked first;
  MSRC document URL pinned to its host; Ollama client is loopback-only with `trust_env=False` and re-checked before each use.
- Secrets: API accepts only three fixed names, never returns values, audit records the name only (`api/admin.py:24,113-137`).
- CSV exports neutralise formula prefixes (`services/report_builder.py:90-103`, `phases/email_security.py:549`).
- Error responses: `HTTPException` details only; unhandled errors return "Internal Server Error" with no trace.
- Scoped scans: `POST /api/scans` refuses network/malware types, parameters and scoped check ids; schedules accept
  only `full|posture|inventory|logs` (`api/scans.py:50-74`, `phases/schedules.py:45`).

## Repro scripts
Run from `/home/claude/sentinel` with `.venv/bin/python <script>`; each builds an isolated server in a temp data dir.
- `server_api/common.py` (harness)
- `server_api/t1_routes.py` (route inventory, auth matrix)
- `server_api/t2_auth.py` (permissions, sessions, limits, enrollment race, object-level, Host, body size, SPA)
- `server_api/t3_inputs.py` (settings, assistant URL, outbound gate, metrics, captures, reports)
- `server_api/t4_prod.py` (production mode, 500 handling, secrets-file race)
- `server_api/t5_timing.py` (login timing)
- `server_api/t6_agent.py` (agent-side limits)
