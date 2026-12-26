"""Command-line entry point: ``sentinel-server``."""

from __future__ import annotations

import argparse
import getpass
import logging
import os
import re
import sys

from sqlalchemy import func, select
from sqlalchemy.exc import OperationalError

from .config import Mode, Settings, get_settings


def _settings(args: argparse.Namespace) -> Settings:
    settings = get_settings()
    overrides = {}
    if getattr(args, "mode", None):
        overrides["mode"] = Mode(args.mode)
    if getattr(args, "port", None):
        overrides["port"] = args.port
    if overrides:
        settings = settings.model_copy(update=overrides)
        get_settings.cache_clear()
        import os

        for k, v in overrides.items():
            os.environ[f"SENTINEL_{k.upper()}"] = str(v.value if hasattr(v, "value") else v)
    return settings


def _port_is_free(port: int) -> bool:
    """Whether 127.0.0.1:<port> can be bound right now. Bind only; nothing is sent."""
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        if os.name == "posix":
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # matches how the server itself binds
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    settings = _settings(args)
    if settings.host not in ("127.0.0.1", "localhost", "::1"):
        print("Refusing to listen on a non-loopback address. Sentinel serves this machine only.", file=sys.stderr)
        return 2
    if not _port_is_free(settings.port):
        # Without this the server starts up, fails to take the port and shuts down again behind a Windows
        # socket error that reads like a crash. The usual cause is an older copy still running.
        print(f"Sentinel cannot start: port {settings.port} on this computer is already in use.\n"
              "The usual reason is that a copy of Sentinel is already running, possibly an older one started "
              "at sign-in or in another window.\n"
              "  Windows: run scripts\\start.ps1 (it stops the old copy and starts this one), or "
              "scripts\\stop.ps1 to only stop it.\n"
              f"  Or use another port: sentinel-server serve --port {settings.port + 1}", file=sys.stderr)
        return 3
    from .app import create_app

    if os.name == "posix":
        os.umask(0o077)  # the database, its journal files, reports and logs are created owner-only
    app = create_app(settings)
    print(f"Sentinel {settings.mode.value} mode on http://127.0.0.1:{settings.port}  (data: {settings.data_dir})")
    uvicorn.run(app, host="127.0.0.1", port=settings.port, log_level="info", proxy_headers=False,
                server_header=False)
    return 0


def cmd_migrate(args: argparse.Namespace) -> int:
    from .migrate import upgrade_to_head

    settings = _settings(args)
    settings.ensure_dirs()
    upgrade_to_head(settings.db_url)
    print("Database is up to date.")
    return 0


def cmd_reset_password(args: argparse.Namespace) -> int:
    from . import audit
    from .db import init_engine, session_scope
    from .models import User, UserSession
    from .security import hash_password, password_problems

    settings = _settings(args)
    init_engine(settings.db_url)
    # Check the name before asking for a password: nobody should type a new password twice to learn they
    # misremembered the username.
    with session_scope() as db:
        names = list(db.execute(select(User.username).order_by(User.id)).scalars())
    if args.username not in names:
        known = ("The usernames that can sign in are: " + ", ".join(names) + "." if names
                 else "No account exists yet; open the dashboard to run first-time setup.")
        print(f"There is no user named {args.username!r}. {known}", file=sys.stderr)
        return 2
    password = getpass.getpass("New password: ")
    problems = password_problems(password, args.username)
    if problems:
        print(" ".join(problems), file=sys.stderr)
        return 2
    with session_scope() as db:
        user = db.execute(select(User).where(User.username == args.username)).scalar_one()
        user.password_hash = hash_password(password)
        user.failed_logins = 0
        user.locked_until = None
        for s in db.execute(select(UserSession).where(UserSession.user_id == user.id)).scalars():
            db.delete(s)
        audit.record(db, "local-cli", "auth.password_reset", "user", user.id)
    print("Password reset; all sessions signed out.")
    return 0


USERNAME_RULE = re.compile(r"^[A-Za-z0-9_.\-]{3,64}$")  # the same rule first-run setup applies


def cmd_list_users(args: argparse.Namespace) -> int:
    from .db import init_engine, session_scope
    from .models import User

    init_engine(_settings(args).db_url)
    with session_scope() as db:
        names = list(db.execute(select(User.username).order_by(User.id)).scalars())
    print("\n".join(names) if names else "No users yet; open the dashboard to run first-time setup.")
    return 0


def cmd_rename_user(args: argparse.Namespace) -> int:
    """Change a username from this machine. The password, sessions and stored data are untouched.

    Earlier audit entries keep the old name: the audit log is a sealed history of who did what under the
    name they had at the time, so it is appended to, never rewritten.
    """
    from . import audit
    from .db import init_engine, session_scope
    from .models import User

    if not USERNAME_RULE.match(args.new_username):
        print("A username is 3 to 64 characters: letters, digits, dot, dash or underscore.", file=sys.stderr)
        return 2
    init_engine(_settings(args).db_url)
    with session_scope() as db:
        user = db.execute(select(User).where(User.username == args.username)).scalar_one_or_none()
        if user is None:
            print("No such user (see `sentinel-server list-users`)", file=sys.stderr)
            return 2
        if args.new_username == args.username:
            print("That is already the username.")
            return 0
        clash = db.execute(select(User).where(func.lower(User.username) == args.new_username.lower(),
                                              User.id != user.id)).scalar_one_or_none()
        if clash is not None:
            print("That username is already taken", file=sys.stderr)
            return 2
        user.username = args.new_username
        audit.record(db, "local-cli", "auth.username_changed", "user", user.id,
                     {"from": args.username, "to": args.new_username})
    print(f"Username changed to {args.new_username}. The password is unchanged.")
    return 0


def cmd_eval_assistant(args: argparse.Namespace) -> int:
    """Ask the local model the evaluation questions and grade the answers against this database."""
    import json
    from dataclasses import replace

    from .db import init_engine, session_scope
    from .phases.assistant import OllamaUnavailable, ollama_config, ollama_models, run_conversation
    from .services.assistant_eval import CaseResult, build_cases, run_eval

    engine = init_engine(_settings(args).db_url)
    with session_scope() as db:
        cfg = ollama_config(db)
        cases = build_cases(db)
    if args.model:
        cfg = replace(cfg, model=args.model)
    if cfg.url_error or not cfg.model:
        print("Set the Ollama URL and model under Settings > Integrations first (the URL must be local).",
              file=sys.stderr)
        return 2
    try:
        installed = ollama_models(cfg)
    except OllamaUnavailable as exc:
        print(f"{exc}. Start Ollama and try again.", file=sys.stderr)
        return 2
    if cfg.model not in installed and f"{cfg.model}:latest" not in installed:
        print(f"The model '{cfg.model}' is not installed; run `ollama pull {cfg.model}`.", file=sys.stderr)
        return 2
    if args.only:
        cases = [c for c in cases if c.group == args.only or c.name.startswith(args.only)]
    cases = cases[: args.limit] if args.limit else cases

    def ask(question: str) -> tuple[str, int, list[str]]:
        result = run_conversation(engine, cfg, [], question)
        return result.answer, result.rounds, result.tools_used

    def show(result: CaseResult) -> None:
        mark = "pass" if result.passed else "FAIL"
        print(f"  [{mark}] {result.name:<34} {result.seconds:>6.1f}s" + ("" if result.passed else f"  {result.reason}"))

    print(f"Assistant evaluation: {len(cases)} questions for {cfg.model} at {cfg.url}\n")
    report = run_eval(engine, cfg.model, cases, ask, on_result=show)
    summary = report.as_dict()
    print(f"\n  passed {summary['passed']} of {summary['cases']} ({summary['pass_rate']:.0%})")
    for group, counts in summary["by_group"].items():
        print(f"    {group:<10} {counts['passed']}/{counts['total']}")
    print(f"  citations of records that do not exist: {summary['invalid_citations']}")
    print(f"  misstated severity or status: {summary['claim_mismatches']}")
    if summary["median_seconds"] is not None:
        print(f"  time per answer: median {summary['median_seconds']}s, slowest {summary['slowest_seconds']}s")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
        print(f"\nWrote every question and answer to {args.json}")
    return 0 if summary["passed"] == summary["cases"] else 1


def cmd_verify_audit(args: argparse.Namespace) -> int:
    from . import audit
    from .db import init_engine, session_scope

    settings = _settings(args)
    init_engine(settings.db_url)
    with session_scope() as db:
        intact, bad = audit.verify_chain(db)
        seq, digest = audit.head(db)
        signed = audit.verify_signatures(db)
    print("Audit chain intact." if intact else f"Audit chain broken at entry {bad}.")
    print(f"Signatures: {signed.detail}")
    print(f"Latest entry: #{seq}  {digest}  (note this down to detect later truncation)")
    print(f"Signing key fingerprint: {signed.key_id}  (note this down too; it should never change)")
    return 0 if intact and signed.ok else 1


def cmd_reanchor_audit(args: argparse.Namespace) -> int:
    """Accept this database's audit log as the one to continue from. For use after restoring a backup.

    Run ``sentinel-server migrate`` first if the backup was made by an older version.
    """
    from . import audit
    from .db import init_engine, session_scope

    settings = _settings(args)
    init_engine(settings.db_url)
    with session_scope() as db:
        ok, message = audit.reanchor(db, force=args.force)
    print(message, file=sys.stdout if ok else sys.stderr)
    return 0 if ok else 1


def cmd_export_audit(args: argparse.Namespace) -> int:
    """Write the audit log, its signatures and the public key to one file for verification elsewhere."""
    import json

    from . import audit
    from .db import init_engine, session_scope

    init_engine(_settings(args).db_url)
    with session_scope() as db:
        bundle = audit.export_bundle(db)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(bundle, fh, indent=1)
    print(f"Wrote {len(bundle['entries'])} entries and {len(bundle['signatures'])} signatures to {args.out}")
    print(f"Signing key fingerprint: {bundle['key_id']}")
    print("Check it anywhere with: sentinel-server verify-audit-export <file> --key-id <fingerprint>")
    return 0


def cmd_verify_audit_export(args: argparse.Namespace) -> int:
    """Verify an exported audit log. Needs no database and no running server."""
    import json

    from .audit_verify import verify_bundle

    try:
        with open(args.file, encoding="utf-8") as fh:
            bundle = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"Could not read {args.file}: {exc}", file=sys.stderr)
        return 2
    verdict = verify_bundle(bundle, args.key_id)
    if verdict.ok:
        print(f"Verified: {verdict.entries} entries, unchanged and in order, signed through #{verdict.signed_through}.")
    else:
        print("NOT verified:")
        for problem in verdict.problems:
            print(f"  - {problem}")
    print(f"Latest entry: #{verdict.latest_seq}  {verdict.latest_hash}")
    print(f"Signed with key: {verdict.key_id or '(unknown)'}")
    if verdict.ok and not args.key_id:
        print("No --key-id was given, so this shows the file is internally consistent, not who signed it. "
              "Compare the key above with the fingerprint you noted from `sentinel-server verify-audit`.")
    return 0 if verdict.ok else 1


def cmd_enrollment_code(args: argparse.Namespace) -> int:
    """Create a one-time enrollment code from this machine (for scripted setups and demo mode)."""
    from datetime import timedelta

    from . import audit
    from .db import init_engine, session_scope
    from .migrate import upgrade_to_head
    from .models import EnrollmentCode, now
    from .security import hash_token, new_enrollment_code, normalize_code

    settings = _settings(args)
    settings.ensure_dirs()
    upgrade_to_head(settings.db_url)
    init_engine(settings.db_url)
    code = new_enrollment_code()
    with session_scope() as db:
        db.add(EnrollmentCode(code_hash=hash_token(normalize_code(code)),
                              expires_at=now() + timedelta(minutes=settings.enrollment_code_minutes)))
        audit.record(db, "local-cli", "device.enrollment_code_created")
    print(code)
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    """Consistent online backup of the SQLite database (safe while the server runs)."""
    import sqlite3
    from pathlib import Path

    settings = _settings(args)
    if not settings.db_url.startswith("sqlite:///"):
        print("backup supports the default SQLite database only; use your database's own tools", file=sys.stderr)
        return 2
    src = Path(settings.db_url.removeprefix("sqlite:///"))
    out = Path(args.out).resolve()
    if out.exists():
        print(f"{out} already exists; choose a new file name", file=sys.stderr)
        return 2
    # The copy holds everything the database does (evidence, findings, password hashes), so it is created
    # readable by its owner only, before any data is written to it.
    os.close(os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    with sqlite3.connect(src) as source, sqlite3.connect(out) as target:
        source.backup(target)
    print(f"Backed up {src} to {out}")
    print("The backup contains everything Sentinel stores. Keep it somewhere only you can read. After restoring "
          "it, run `sentinel-server migrate` and then `sentinel-server reanchor-audit`.")
    return 0


def cmd_responder_token(args: argparse.Namespace) -> int:
    """Issue the secret sentinel-responder presents. The server keeps only its hash; the file written here is
    the only copy, and the installer puts it where only administrators can read it. Issuing a new one
    replaces the old, so a credential that may have leaked is cancelled by running this again."""
    from pathlib import Path

    from .db import init_engine, session_scope
    from .services import failsafe

    settings = _settings(args)
    init_engine(settings.db_url)
    out = Path(args.out).resolve()
    try:
        handle = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        print(f"{out} already exists; remove it first or choose another name", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Cannot write {out}: {exc.strerror or exc}", file=sys.stderr)
        return 2
    with session_scope() as db:
        token = failsafe.new_responder_token(db)
    with os.fdopen(handle, "w", encoding="utf-8") as f:
        f.write(token + "\n")
    print(f"Responder credential written to {out}. Any earlier credential no longer works.")
    return 0


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("alembic").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    p = argparse.ArgumentParser(prog="sentinel-server")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="run the API and dashboard on 127.0.0.1")
    s.add_argument("--port", type=int)
    s.add_argument("--mode", choices=[m.value for m in Mode if m is not Mode.TEST])
    sub.add_parser("migrate", help="create or upgrade the database")
    r = sub.add_parser("reset-password", help="reset a user's password from this machine")
    r.add_argument("username")
    n = sub.add_parser("rename-user", help="change a username from this machine")
    n.add_argument("username")
    n.add_argument("new_username")
    sub.add_parser("list-users", help="show the usernames that can sign in")
    a = sub.add_parser("eval-assistant", help="grade the local AI model against questions with known answers")
    a.add_argument("--model", help="evaluate this installed model instead of the configured one")
    a.add_argument("--only", help="run one group (facts, citations, scope, injection, explain) or name prefix")
    a.add_argument("--limit", type=int, help="ask only the first N questions")
    a.add_argument("--json", metavar="FILE", help="write every question, answer and verdict as JSON")
    sub.add_parser("verify-audit", help="check the audit log hash chain and its signatures")
    ra = sub.add_parser("reanchor-audit",
                        help="after restoring a backup: accept this database's audit log as the one to continue")
    ra.add_argument("--force", action="store_true", help="accept even if the newest entry has no valid signature")
    x = sub.add_parser("export-audit", help="write the signed audit log to a file that verifies offline")
    x.add_argument("--out", required=True)
    v = sub.add_parser("verify-audit-export", help="verify an exported audit log (no database needed)")
    v.add_argument("file")
    v.add_argument("--key-id", help="the signing key fingerprint you expect")
    e = sub.add_parser("create-enrollment-code", help="print a one-time agent enrollment code")
    e.add_argument("--port", type=int)
    e.add_argument("--mode", choices=[m.value for m in Mode if m is not Mode.TEST])
    b = sub.add_parser("backup", help="write a consistent copy of the database")
    b.add_argument("--out", required=True)
    rt = sub.add_parser("responder-token", help="issue the credential for sentinel-responder (used by its installer)")
    rt.add_argument("--out", required=True, help="file to write the credential to; it must not exist yet")
    args = p.parse_args(argv)
    commands = {"serve": cmd_serve, "migrate": cmd_migrate, "reset-password": cmd_reset_password,
            "rename-user": cmd_rename_user, "list-users": cmd_list_users,
            "eval-assistant": cmd_eval_assistant,
            "responder-token": cmd_responder_token,
            "export-audit": cmd_export_audit, "verify-audit-export": cmd_verify_audit_export,
            "verify-audit": cmd_verify_audit, "create-enrollment-code": cmd_enrollment_code,
            "reanchor-audit": cmd_reanchor_audit,
            "backup": cmd_backup}
    try:
        return commands[args.cmd](args)
    except OperationalError as exc:
        # The usual cause is running a newer version against a database an older one made.
        if "no such column" in str(exc) or "no such table" in str(exc):
            print("The database was made by an older version of Sentinel. Run `sentinel-server migrate` first, "
                  "then run this command again.", file=sys.stderr)
            return 2
        raise

if __name__ == "__main__":
    raise SystemExit(main())
