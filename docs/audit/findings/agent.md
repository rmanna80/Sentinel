# Sentinel audit: agent execution security, network scope, install/elevation scripts

Scope: `packages/core/src/sentinel_core`, `packages/agent/src/sentinel_agent` (runner, context, transport, config, cli,
telemetry, network/malware/secrets checks), `packages/server/src/sentinel_server/phases/network.py`, `api/scans.py`,
`api/agent.py` (job hand-out, detections), `scripts/*.ps1`, `scripts/*.sh`.
Method: code reading against `docs/security-model.md`, `docs/architecture.md`, `docs/dev-conventions.md`, plus scratch
scripts run with the repo venv on Linux (`.../scratchpad/audit/agent/t1.py` .. `t4.py`, and the `kr/` keyring PoC).
Nothing under `/home/claude/sentinel` was modified. The full test suite was not run.

Evidence classes: **VERIFIED** = reproduced by script here, or an unambiguous code reading with a concrete failing
input. **HYPOTHETICAL** = needs real Windows (or real nmap/journald volumes) to confirm.

Paths below are relative to `/home/claude/sentinel/`.

---

## Findings

### AG-01  P0  VERIFIED (mechanism reproduced on Linux under `python -I`; Windows path by code reading of keyring)
**The elevated agent imports Python code from a user-writable folder (keyring config), defeating the "protected copy" model**

- Where: `packages/agent/src/sentinel_agent/config.py:103-115` (`load_token`), called from
  `packages/agent/src/sentinel_agent/cli.py:279` (`cmd_run`) before any elevation logic; launcher at
  `scripts/install-elevated-agent.ps1:84` (`python -I -m sentinel_agent run --elevated`).
- Evidence: `load_token` calls `keyring.get_password(...)`. On first use keyring 25.7.0 runs
  `init_backend -> load_env() or load_config()`. `load_config` reads `keyringrc.cfg` from
  `platform_.config_root()`, which on Windows is `%LOCALAPPDATA%\Python Keyring` (`keyring/util/platform_.py:6-11,24`)
  and on Linux `$XDG_CONFIG_HOME/python_keyring`. `_load_keyring_path` then does `sys.path.insert(0, <keyring-path>)`
  (`keyring/core.py:196-200`) and imports the class named by `default-keyring`. `PYTHON_KEYRING_BACKEND` is honoured too
  (`core.py:150-153`); `-I` does not block either, because they are not `PYTHON*` interpreter variables.
  Reproduction (scratch `kr/`): a `keyringrc.cfg` with `default-keyring=evilkr.K` and `keyring-path=<user dir>`, then
  `python -I -m sentinel_agent run --elevated --idle-exit 1` wrote the proof file:
  `code from user-writable dir ran in pid 30219 euid 0 isolated=1`.
- Expected (security-model.md line 11): the elevated agent "cannot run code a standard user can change ... in Python's
  isolated mode".
- Impact: any process running as the signed-in user plants two files under the user's own profile; the next time the
  user approves the UAC prompt for `elevated-scan.ps1`, that code runs with administrator rights. Precondition: code
  already running as the standard user (exactly the threat the document names).
- Fix: never let keyring auto-discover in elevated mode. Either read the credential with a direct Win32 `CredReadW`
  ctypes call, or import and instantiate `keyring.backends.Windows.WinVaultKeyring` explicitly and pass it to
  `keyring.set_keyring()` before any other keyring call (this skips `load_env`/`load_config`). Better still, give the
  elevated run its own token/config in an admin-only location (see AG-06) and add a test that runs the elevated entry
  point with a hostile `keyringrc.cfg`.

### AG-02  P1  VERIFIED
**Agent-to-server traffic (device token, findings, evidence) follows `HTTP_PROXY`/`ALL_PROXY`, even for 127.0.0.1**

- Where: `packages/agent/src/sentinel_agent/transport.py:36-41` (`ServerClient.__init__`: `httpx.Client(...)` with the
  default `trust_env=True`).
- Evidence (t3.py): with `HTTP_PROXY=http://127.0.0.1:<p>` set, `ServerClient("http://127.0.0.1:1", token).next_job()`
  was received by the proxy listener as `GET http://127.0.0.1:1/api/agent/jobs/next?elevated=true HTTP/1.1` (the
  request carries `Authorization: Bearer <device token>`); same for `http://localhost:1`. httpx does not exempt
  loopback unless `NO_PROXY` says so.
- Expected: "talks only to the local server"; elevated agent "talks only to a server on 127.0.0.1"; "Out of the box
  nothing is sent anywhere".
- Impact: on any machine with a proxy variable set (common on corporate machines and developer shells) the plain-HTTP
  loopback session, including the bearer token and every result, is sent to that proxy host, or the agent simply cannot
  reach its server. For the elevated agent the variable can come from the user's own environment block, so the
  loopback check at `cli.py:298` does not keep admin-only data on the machine. HYPOTHETICAL extension: on Windows
  `urllib.request.getproxies()` also reads the WinINET registry proxy, so a system proxy may have the same effect.
- Fix: `httpx.Client(..., trust_env=False)` in `ServerClient` (optionally only when the URL is loopback). Add a test
  with `HTTP_PROXY` set.

### AG-03  P1  VERIFIED (validator); nmap semantics per nmap's documented target syntax (nmap is not installed here)
**Nmap octet-range targets pass as "hostnames": the /16 cap and the link-local/multicast blocks are bypassed on both sides**

- Where: `packages/core/src/sentinel_core/commands.py:31-33,71-81` (`_HOSTNAME_RE`, `validate_target`);
  `packages/agent/src/sentinel_agent/checks/network/scope.py:52-59,77-83` (`_as_network`, `check_target`);
  `packages/agent/src/sentinel_agent/checks/network/nmap.py:32-42` (`NmapParams._valid`);
  server `packages/server/src/sentinel_server/phases/network.py:163-171,295-305` (`parse_host`, `plan_targets`).
- Evidence (t1.py): `NmapParams(targets=[...])` ACCEPTS `"0-255.0-255.0-255.0-255"`, `"10.0-255.0-255.1-254"`,
  `"169.254.169.254-254"`, `"169.254.169-169.254"`; the rendered argv is
  `['-sT','-T3','--top-ports','100','-sV','--version-light','-oX','-','0-255.0-255.0-255.0-255']`. Each label
  (`0-255`) is a legal DNS label, `ipaddress` rejects it, `inet_aton_address` returns None, so `refusal()` is never
  consulted. Nmap reads `a-b` inside an octet as a range, so these are the whole IPv4 space, 16M hosts, and the
  metadata address. For comparison `10.0.0.0/15` and `169.254.169.254` are REJECTED.
  Server side (t4.py): `192.168.1.1-254` is stored as a `host` scope entry, classified as one public hostname, counted
  as `1` address, with no large-range warning and a preview/estimate for a single host.
- Expected: security-model.md line 23: "The agent also refuses ranges wider than /16 ... link-local addresses".
- Impact: a compromised or buggy server (or a user typing nmap range syntax into the scope page) makes the agent scan
  arbitrarily large ranges and addresses the agent promises never to contact; the dashboard preview understates the
  scan.
- Fix: in `validate_target`, reject a hostname whose final label has no letter (real TLDs are alphabetic; the pure
  numeric `inet_aton` spellings are already handled separately and can stay as an explicit branch), or reject any
  target in which every label matches `^[0-9x-]+$`. Add the four strings above as negative tests for agent and server.

### AG-04  P2  VERIFIED
**HTTP-header check: Unicode full stops turn a "hostname" into a blocked IP after validation**

- Where: `packages/agent/src/sentinel_agent/checks/network/headers.py:25-37` (`HeaderParams._valid`), `:48-56`
  (`fetch_headers`).
- Evidence (t1.py, t2.py): `HeaderParams(urls=["http://169\u3002254\u3002169\u3002254/"])` is accepted (the host is
  neither an IP nor an `inet_aton` form, and unlike the nmap/TLS paths `validate_target` is not applied here), while
  `httpx.URL(...).host == "169.254.169.254"` (IDNA treats U+3002 as a dot). Live proof with a blocked address:
  `http://0.0.0.0:<port>/` is rejected, `http://0\u30020\u30020\u30020:<port>/` is accepted and `fetch_headers`
  returned status 200 from a local listener.
- Server side is not affected (`parse_url` runs `validate_target`, which rejects it), so this needs a malicious or
  buggy server: it is a hole in the agent's own "whatever the server sent" limits.
- Impact: response status and headers of link-local/metadata endpoints, or of 0.0.0.0, can be fetched and uploaded.
- Fix: run `validate_target(parts.hostname)` in `HeaderParams` (ASCII hostname grammar), and apply `check_target` to
  `httpx.URL(v).host` as well, so the value checked is the value used.

### AG-05  P2  VERIFIED
**The output cap is applied only after the child exits: unbounded memory, and the timeout overshoots**

- Where: `packages/agent/src/sentinel_agent/safe_commands.py:96-110` (`SafeCommandRunner.run`).
- Evidence (t2.py): a spec with `max_output_bytes=1000`, `timeout=3` whose program writes continuously ended as
  `CommandTimedOut ... exceeded 3s after 6.8s; peak RSS grew by 4677 MB`. `proc.communicate()` buffers everything; the
  `len(out_b) > spec.max_output_bytes` test at line 109 is only reached when the process ends by itself.
- Impact: any command with large output (nmap `-oX -` on a /16 with a 900 s timeout, `journalctl -n 20000`,
  `clamscan` over a big tree with an 1800 s timeout, `Get-WinEvent` XML) can take the agent's memory before the cap
  means anything. stderr has no cap at all until it is sliced to 4000 characters afterwards.
- Fix: read stdout/stderr in reader threads with a running byte count; kill the process and raise as soon as the
  budget is exceeded; check the deadline in the same loop.

### AG-06  P2  VERIFIED (code reading) for the trust in the user profile; HYPOTHETICAL for the junction/symlink write
**The elevated agent takes its server URL, token, read-allowlist roots, state and log file from the user's profile, and accepts any check id**

- Where: `packages/agent/src/sentinel_agent/config.py:23-32` (`agent_home`: `SENTINEL_AGENT_HOME`, else
  `%LOCALAPPDATA%\Sentinel\agent`), `:52-58` (`AgentConfig.load`); `cli.py:52-61` (`_setup_logging` opens
  `agent.log` there before anything else), `cli.py:275-302` (`cmd_run`), `cli.py:115-118` (`is_loopback_url`: any
  port); `context.py:217-219` (`project_paths` and `malware_scan_paths` from that file extend the read allowlist);
  `runner.py:67-77` (`build_plan` runs whatever `check_ids` the server sends; nothing limits an `--elevated` run to
  `requires_elevation` checks); `config.py:137-143` (`FileState.set` writes `state.tmp`/`state.json`).
- Evidence: the code comment at `cli.py:299` already concedes "The server URL comes from a file the standard user can
  edit". The only control is "host is 127.0.0.1/localhost/::1"; the port is free, so any process of that user can
  listen on another loopback port, point `agent.json` at it, supply its own token file, and be the "server" for the
  elevated run.
- Impact: (a) a fake local server hands the elevated agent any registered check with its own parameters, e.g. nmap
  and TLS/HTTP probes run as administrator, or `dev.secrets`/`dev.dependencies`/`malware.clamav` over folders the
  attacker listed in `agent.json` (file names, line numbers of secrets and ClamAV hits in admin-only folders flow
  back). (b) HYPOTHETICAL: an administrator process creating and rotating `agent.log` and replacing `state.json`
  inside a user-writable folder is the classic junction/object-symlink redirect to an arbitrary file write.
  (c) HYPOTHETICAL: with a separate administrator account (over-the-shoulder UAC) the elevated process has a different
  `%LOCALAPPDATA%`, finds no `agent.json`, and exits "Not enrolled".
- Fix: for `--elevated`, read server URL/port and device id from an admin-only file written by
  `install-elevated-agent.ps1` (e.g. `%ProgramData%\Sentinel`, ACL checked), ignore `project_paths`,
  `malware_scan_paths`, `sigma_rule_paths` and `SENTINEL_AGENT_HOME`, drop every planned check whose class does not set
  `requires_elevation`, and do not write logs/state under the user profile.

### AG-07  P1  HYPOTHETICAL (needs Windows; supporting fact verified on Linux)
**`install-elevated-agent.ps1` moves the venv and its Python after creating them, so the protected agent likely cannot start**

- Where: `scripts/install-elevated-agent.ps1:48-49` (Python installed to `staging\python`), `:71-77` (venv created at
  `staging\agent`), `:92-97` (both moved to `C:\Program Files\Sentinel\agent` and `...\python`, `staging` deleted),
  launcher `:82-84` (`agent\Scripts\python.exe`).
- Evidence: a uv venv records the absolute location of its base interpreter (verified here: `uv venv` wrote
  `home = /usr/bin` into `pyvenv.cfg` and a link to the absolute interpreter path). After the move the recorded
  location is `C:\Program Files\Sentinel\staging\python\cpython-3.12...`, which no longer exists; the venv's
  `Scripts\python.exe` is a launcher that resolves the real interpreter from that record.
- Impact: every elevated scan would fail at start ("No Python at ..."), so BitLocker, Secure Boot and Security-log
  checks never run. Not a privilege problem (the stale path is under Program Files).
- Fix: build at the final paths (install Python straight into `$dest\python-<id>` and create the venv at
  `$dest\agent-<id>`, then switch a small launcher/pointer file), or skip the venv and install with
  `uv pip install --target` next to a Python that is never moved. Add a post-install smoke test:
  `& $python -I -c "import sentinel_agent"` and fail the install if it does not run.

### AG-08  P2  HYPOTHETICAL (Windows)
**The elevated launcher is itself a PowerShell script that inherits the user's `PSModulePath` and environment**

- Where: `scripts/elevated-scan.ps1:27-30`; launcher body `scripts/install-elevated-agent.ps1:80-86`
  (`Join-Path`, `Write-Host`, `Start-Sleep` run elevated).
- Evidence: `safe_commands.py:152-158` documents the exact risk ("a planted module named like a built-in one ... would
  be auto-loaded in place of the real cmdlet, including in an elevated scan") and pins `PSModulePath` for the agent's
  child processes, but the elevated `powershell.exe -NoProfile -File elevated-run.ps1` that starts the agent runs three
  cmdlets with the inherited module path (user `Documents\WindowsPowerShell\Modules` first). Not executed here.
- Impact: if module auto-loading resolves one of those cmdlets from the user's module folder, user-writable code runs
  elevated before Python starts.
- Fix: do not use PowerShell for the elevated hop: `Start-Process -FilePath <protected python.exe> -ArgumentList
  '-I','-m','sentinel_agent','run','--elevated','--idle-exit','30' -Verb RunAs`; or make the launcher's first statement
  a plain assignment that pins `$env:PSModulePath` to the System32 and Program Files module folders.

### AG-09  P2  VERIFIED
**Behavioural detections are uploaded and stored without any redaction**

- Where: agent `packages/agent/src/sentinel_agent/telemetry/pump.py:21-27`, `transport.py:85-89`
  (`send_detections`); server `packages/server/src/sentinel_server/api/agent.py:158-196` (`ingest_detections`).
  `finalize_output` (`runner.py:110-126`) is only on the check-result path.
- Evidence (t2.py): a detection whose triggering event has
  `command_line="powershell -enc AAAA; $env:password=Hunter2; curl -H 'Authorization: Bearer abcdefgh12345678'"`
  was passed to `send_detections` with the secret intact; the server handler stores `det.events` and
  `det.process_tree` (`model_dump`) with no call to `redact`.
- Expected: security-model.md line 24: "secrets redacted on the agent and again on the server".
- Fix: redact `command_line`, `details`, and process-tree command lines in `run_cycle` (or `send_detections`) and
  again in `ingest_detections`.

### AG-10  P2  VERIFIED
**Redaction misses common secret shapes; findings and error text are not redacted at all**

- Where: `packages/core/src/sentinel_core/redaction.py:8-15`; `packages/agent/src/sentinel_agent/runner.py:110-126`.
- Evidence (t2.py), all returned unchanged: `{"password": "hunter2"}` as text (JSON quoting defeats
  `password\s*[=:]`), `mysql -u root -pHunter2 db`, `--password Hunter2`, `sshpass -p Hunter2`,
  `curl -u admin:Hunter2`, `https://bob:Hunter2@host/path`, `postgres://bob:Hunter2@db/x`, Slack `xoxb-...` and Google
  `AIza...` tokens (which `dev.secrets` itself recognises). Dict keys `db_password`, `client_secret`, `access_token`,
  `private_key`, `Set-Cookie` are not treated as secret (`_SECRET_KEYS` is an exact-match list). The HTTP-header check
  uploaded `set-cookie: session=SECRETSESSION123` unredacted. `Authorization: Basic <b64>` becomes
  `Authorization=[REDACTED] <b64>`: the scheme word is redacted and the credential is kept.
  `finalize_output` redacts evidence and events only; finding titles/impact, `skip_reason` and `error_message`
  (which carries up to 300 characters of command stderr, `runner.py:288`) are sent as they are.
- Impact: Run-key command lines (`win.startup` evidence), event-log command lines and response headers can carry
  credentials into the database, exports and reports.
- Fix: match optional quotes around key and value; add URL userinfo, `-p<value>`/`--password <value>`, Basic auth,
  Slack/Google token patterns; make `_SECRET_KEYS` a substring match (`password`, `secret`, `token`, `cookie`,
  `private_key`); run findings and error strings through `redact_text`.

### AG-11  P2  HYPOTHETICAL (depends on real record sizes)
**Record-count caps are not aligned with the 8 MB byte cap, and an over-limit read never advances its cursor**

- Where: `packages/core/src/sentinel_core/commands.py:98` (default `max_output_bytes=8_000_000`, never overridden);
  `packages/agent/src/sentinel_agent/checks/windows/eventlogs.py:28,56-61,130-145` (2000 events with full XML);
  `checks/linux/authlog.py:20-26` (5000 journal entries); `telemetry/collector.py:41-47,153-161` (20,000 audit
  entries); `safe_commands.py:109-110`.
- Reasoning: a Security 4624 event is about 2.5 KB of XML; Windows PowerShell 5.1 `ConvertTo-Json` writes every
  `<`, `>`, `'` as a 6-byte `\u00xx` escape, giving roughly 4 KB per event, i.e. about 8 MB for 2000 events. journald
  JSON entries are about 1 to 2 KB, so 20,000 audit entries are 20 MB or more and 5000 sshd entries are near the cap.
  When the cap is exceeded the runner raises `CommandFailed`; the check becomes a skip (`eventlogs.py:144`) or a
  `CollectorError`, the cursor is not saved, and the next run issues the identical query (`-Oldest -MaxEvents 2000`
  after the same cursor, or `--after-cursor` + `-n`) and fails the same way.
- Impact: on a busy host log collection or telemetry can stop permanently and silently-as-skip; someone who wants to
  blind telemetry only has to generate a burst of audit records.
- Fix: size the count caps from the byte cap (or raise `max_output_bytes` for these specs), and on "too large" retry
  with a halved count so the cursor always moves.

### AG-12  P2  VERIFIED (code reading); exploitation HYPOTHETICAL
**`install-elevated-agent.ps1` weakens the integrity of what it installs as administrator**

- Where: `scripts/install-elevated-agent.ps1:27` (`uv` taken from `PATH`), `:29-37` (`git status --porcelain -- packages`),
  `:39` (work folder under `GetTempPath()`), `:64` (`uv export ... --no-hashes`), `:76` (`uv pip install -r` without
  `--require-hashes`).
- Evidence: the change warning only looks at `packages/`; an edited `uv.lock` or root `pyproject.toml` (which decide
  every third-party package in the protected copy) is not reported. The check is skipped without a message when git
  is absent or the folder is not a repository, which is the case for the release zip built by
  `scripts/package-release.sh`. The lock file's sha256 hashes are dropped before installation. In a same-user
  elevated shell `uv.exe` (normally under the user profile) and the temp folder holding the built wheels are
  user-writable between build (`:60`) and install (`:76`).
- Fix: check the whole repository (and say so when no check is possible); export with hashes and install with
  `--require-hashes`; build in a folder created under `$dest\staging`; print the resolved `uv` path and require
  confirmation if it is under the user profile.

### AG-13  P3  VERIFIED
**One record the model rejects stops Sysmon telemetry for good**

- Where: `packages/agent/src/sentinel_agent/telemetry/collector.py:82-100` (`SysmonCollector.collect`),
  `telemetry/sysmon.py:90-91,180` (GUIDs and pid not capped/clamped), `cli.py:262-269,356-357`.
- Evidence (t3.py): a batch whose second record has a 200-character `ProcessGuid` makes `collect()` raise pydantic
  `ValidationError`; `cursor saved: None`. `ProcessId=-4` or `DestinationPort=70000` do the same. `_telemetry_step`
  only catches `CollectorError`, so the run loop logs "poll failed", skips the job poll for that iteration, and
  re-reads the same record every cycle. Sysmon itself should not emit such values, so live exploitability is
  hypothetical; saved exports and datasets can.
- Fix: wrap `map_sysmon` per record in `try/except ValidationError` (count and skip), cap GUID fields, and still
  advance the cursor.

### AG-14  P3  VERIFIED
**Offline telemetry parsers fail badly on hostile files**

- Where: `telemetry/sysmon.py:233` (`re.findall(r"<Event\b.*?</Event>", ..., re.DOTALL)`), `telemetry/auditd.py:125-126`
  (`parse_line`), `telemetry/sysmon.py:288-297` (`parse_evtx_json`).
- Evidence (t3.py): unterminated `<Event` openings are quadratic: 40 KB took 1.1 s, 80 KB 3.0 s, 160 KB 11.8 s (a
  1 MB file would run for minutes). `type=SYSCALL msg=audit(99999999999999999999.000:1): ...` raises `OverflowError`;
  a 5000-digit serial raises `ValueError`; `"[" * 100000` raises `RecursionError` in `parse_evtx_json`. All abort the
  whole file instead of skipping a record. Reached through `sentinel-agent telemetry --export` and
  `dataset.load_recording`; the live journal path is limited to `_TRANSPORT=audit` records.
- Fix: scan for `<Event` / `</Event>` with `str.find`; wrap `parse_line` conversions in `try/except (ValueError,
  OverflowError)`; catch `RecursionError` beside `JSONDecodeError`; cap the file size read.

### AG-15  P3  VERIFIED
**Device-token fallback file is world-readable for a moment; agent home and `agent.json` are created with default permissions; `run` does not re-validate the server URL**

- Where: `packages/agent/src/sentinel_agent/config.py:95-99` (`store_token`: `write_text` then `chmod 0600`),
  `:31` (`mkdir` default mode), `:60-62` (`save`); `cli.py:275-302`.
- Evidence (t2.py): mode seen just before the chmod was `0o644` (umask 022); home directory `0o755`; `agent.json`
  `0o644`. `chmod` errors are suppressed, so a failed chmod leaves the token at 0644. `AgentConfig.load()` returned
  `server_url="http://evil.example:80"` untouched and `cmd_run` builds `ServerClient` from it without calling
  `validate_server_url` (only `enroll` does), so the documented "refuses plain HTTP to anything but 127.0.0.1" holds
  at enrollment only.
- Fix: create the token with `os.open(path, O_WRONLY|O_CREAT|O_TRUNC, 0o600)`; create the home with mode 0700; call
  `validate_server_url(config.server_url)` in `cmd_run`.

### AG-16  P3  VERIFIED
**File-read allowlist: private keys without a `.key`/`.pem` suffix are read; prefix match without separator; check-then-open race**

- Where: `packages/agent/src/sentinel_agent/context.py:26-27` (`_LINUX_READ_ROOTS`, `_DENY_SUFFIXES`), `:213-227`
  (`_allowed`), `:229-233` (`read_text`); `checks/common/secrets_scan.py:38,196-197`.
- Evidence (t2.py): in a configured project folder `id_rsa`, `id_ed25519`, `key.pem.bak` and a `.txt` holding a
  private key are all `allowed` and their contents returned by `read_text` (`dev.secrets` deliberately opens `id_rsa`,
  `id_dsa`, `id_ecdsa`), against "private keys and shadow files are never read" (security-model.md line 26). Contents
  are not uploaded, only path/line/rule. `"/usr/lib/os-release-evil"` is `allowed` because that root has no trailing
  separator. Swapping the file for a symlink between `_allowed()` and `open()` returned the outside file's content
  (`'TOP'`): the resolved path is re-opened by name, with no `O_NOFOLLOW`/fd-based recheck. `/proc/` is a root as a
  whole, so `/proc/<pid>/environ` and `/proc/1/cmdline` are readable through `read_text`; no check asks for them
  today, so this is depth only.
- Fix: either narrow the documentation ("files named *.key/*.pem/*_key and shadow files") or deny by content/name
  list (`id_*`, `*.pem*`, `*.key*`); compare roots with a separator; open with `O_NOFOLLOW` on the final component and
  re-verify `os.path.realpath(f"/proc/self/fd/{fd}")` (Windows: `GetFinalPathNameByHandle`) before reading; list the
  specific `/proc` and `/sys` files instead of the trees.

### AG-17  P3  VERIFIED
**"Strict" parameter validators accept trailing newlines and free-form IPv6 zone text**

- Where: `packages/core/src/sentinel_core/commands.py:34-35,49-52,55-62` (`$` instead of `\Z`/`fullmatch`), `:63-67`
  (PATH), `:71-78` (`ipaddress` accepts any zone id).
- Evidence (t1.py): `JOURNAL_CURSOR "s=abc\n"` and `PORT_LIST "22\n"` are accepted and returned with the newline;
  `PATH "/tmp/x\n--remove=yes"` is accepted; `TARGET "::1%a b;c"` is accepted by the agent and stored by the server as
  a scope host. Each is still one argv element with no shell, so this is not command injection; it contradicts the
  stated guarantee and the values reach `reconcile_scope`, evidence and audit text.
- Fix: use `re.fullmatch`; reject control characters in PATH; reject `%` in targets (or allow only
  `[A-Za-z0-9_.-]{1,16}` zone ids).

### AG-18  P3  VERIFIED
**`cmd_run` exits with a traceback when the server is not up yet; `_kill` only kills the direct child**

- Where: `packages/agent/src/sentinel_agent/cli.py:303-307` (only `AuthError` is caught around `client.hello`);
  `safe_commands.py:142-149`.
- Evidence: the PoC run ended in an uncaught `httpx.ConnectError` from `hello()` (after three retries, about 3 s).
  With `register-startup.ps1` the agent task starts 30 s after the server task; a slow server start ends the agent
  (the task's three restarts soften this). `_kill` calls `proc.kill()` on the one PID; a grandchild that inherited the
  pipes keeps running and `communicate(timeout=5)` is swallowed (HYPOTHETICAL for PowerShell children on Windows).
- Fix: treat a transport error in `hello` like a failed poll and keep looping; on Windows start children in a job
  object (or `CREATE_NEW_PROCESS_GROUP` plus `taskkill /T`), on Linux `start_new_session=True` and `killpg`.

---

## Documented limitations (not counted as defects)

- Hostnames are never resolved by the agent or server, so a name that resolves to a link-local, loopback or
  out-of-scope address is scanned, and DNS can change between approval and scan (`scope.py:8`, `network.py:5-6`, and
  the preview warning at `network.py:380-383`). Note only that security-model.md line 23 ("link-local addresses (which
  covers cloud metadata endpoints)") reads broader than the code: it covers literal addresses only. A fix would be to
  resolve on the agent, test every address with `refusal()`, and connect to the vetted address.
- `64:ff9b::a9fe:a9fe` (NAT64) and `::169.254.169.254` (IPv4-compatible) are accepted; they reach the metadata
  address only through a NAT64 gateway or not at all.
- The device token and the fake-server scenario for the non-elevated agent: everything is the same user, by design.
- No TLS between agent and server; single-user tool (security-model.md "Not in scope").
- A check's Python thread cannot be killed after its timeout; only its commands are cancelled (runner design).

## Verified sound

- Only one process-start site in the agent, always `shell=False`, argv list, stdin closed: `safe_commands.py:87-95`; no `subprocess`/`os.system`/`eval`/`pickle` anywhere in the server package (grep).
- Each check gets a runner that knows only its own `commands`; an undeclared spec raises `CommandRefused`: `cli.py:88-91`, `safe_commands.py:71-76`.
- Executables resolve to fixed absolute paths (Windows folders from `GetSystemWindowsDirectoryW`/`SHGetKnownFolderPath`, not environment; Linux fixed directory list plus a tool allowlist): `executables.py:33-159`.
- Child environment is an allowlist with `PATH`, `SystemRoot`, `ComSpec` and `PSModulePath` pinned; `PYTHONPATH`, `COR_*`, proxy variables are not passed to children: `safe_commands.py:170-201`.
- Non-INT parameters must be a whole argument (enforced when the spec is constructed), leading `-` refused, INT renders digits only, substitution is single-pass: `commands.py:39-48,101-127`. Tried: `-iL`, ` -iL`, `a\n-oN`, `*.example.com`, `10.0.0.1,10.0.0.2`, homoglyph and full-width hostnames, `True`, all rejected (t1.py).
- PowerShell scripts are import-time constants in single-quoted contexts; the only runtime value is an integer cursor: `eventlogs.py:35-62`.
- Numeric IPv4 spellings (`2852039166`, `0xa9fea9fe`, `0251.0376.0251.0376`, `0`, `0.0`), trailing-dot forms, IPv4-mapped IPv6, zone-scoped link-local (`fe80::1%eth0`), multicast, `/15` and `/63` are all rejected by the agent: `scope.py:32-74` (t1.py).
- Header check: user-info URLs rejected, redirects not followed, body not downloaded, percent-encoded and soft-hyphen/zero-width host tricks do not reach a blocked IP (httpx rejects or keeps them literal): `headers.py:25-56` (t1.py).
- Server parameters are re-validated on the agent with the agent's own pydantic models; unknown check ids are ignored; a check needing parameters without them is skipped: `runner.py:67-107`.
- Server side: generic/custom scans cannot carry parameters or scoped checks; network scans require an enabled scope entry, the typed authorization sentence for public targets, and `acknowledged: true`; IPv6 discovery refused; CIDR limited to /16 and /64; URL host normalised through `validate_target`: `api/scans.py:19-74`, `phases/network.py:151-196,283-323,409-430,471-487`.
- Malware scan paths come only from the agent's own configuration, never from the server: `checks/malware/clamav.py:51-62`.
- Symlinks and `..` cannot escape the read allowlist at check time (`link.txt`, `dirlink/secret.txt`, `/proc/self/root/etc/shadow`, `/etc/../home` all denied); `/etc/shadow`, host keys, `.key`/`.pem` denied: `context.py:213-227` (t2.py).
- Secrets scan uploads path, line number and rule name only, never the matched value: `checks/common/secrets_scan.py:280-295,344-356`.
- Event and nmap XML go through defusedxml; an entity-expansion document raises `EntitiesForbidden` and nothing expands: `eventlogs.py:19,65-68`, `nmap.py:7,58` (t3.py).
- Evidence is redacted and capped at 256 KB, events capped at 5000 per check before upload: `runner.py:110-126`.
- Elevated launcher uses `python -I` (confirmed `sys.flags.isolated == 1`), `-NoProfile`, System32 PowerShell and Program Files from known folders, and the install script re-checks the folder ACL: `elevated-scan.ps1:17-30`, `install-elevated-agent.ps1:84,102-113`.
- Elevated runs refuse a non-loopback server URL by exact host match (`127.0.0.1.evil.com` and user-info forms do not pass): `cli.py:115-118,298-301`.
- Telemetry and metrics are disabled in elevated runs; Sigma folders are therefore not loaded elevated: `cli.py:315,331`.
- Startup tasks run with `RunLevel Limited` as the signed-in user: `register-startup.ps1:15`.
- Log cursors are committed only after the server accepted the result: `cli.py:93-98`, `config.py:157-193`.
