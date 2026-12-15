"""Database engine and session handling."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    pass


log = logging.getLogger(__name__)

# SQLite allows one writer at a time. A transaction that writes and then stays open (while it waits for the
# network, a subprocess or another connection) blocks every other write: sign-ins, agent check-ins, scans.
# These hooks time each write transaction, so a long one is named in the log instead of only showing up as
# "database is locked" in whichever request happened to be waiting behind it.
SLOW_WRITE_SECONDS = 5.0
STRICT_NESTED_WRITES = False  # tests turn this on
violations: list[str] = []  # every lock-discipline breach seen, kept so a swallowed one still fails a test
_WRITE_VERBS = ("INSERT", "UPDATE", "DELETE", "REPLACE", "BEGIN IMMEDIATE", "BEGIN EXCLUSIVE")
_writes: dict[int, tuple[int, float, str]] = {}  # id(dbapi connection) -> (thread, started, first statement)
_writes_lock = threading.Lock()


def write_lock_held_by_this_thread() -> str | None:
    """The statement that opened a write transaction this thread still holds, if any (SQLite only)."""
    me = threading.get_ident()
    with _writes_lock:
        return next((stmt for thread, _, stmt in _writes.values() if thread == me), None)


def _track_writes(engine: Engine) -> None:
    @event.listens_for(engine, "before_cursor_execute")
    def _begin(conn: Any, _cursor: Any, statement: str, *_: Any) -> None:
        if not statement.lstrip().upper().startswith(_WRITE_VERBS):
            return
        key = id(conn.connection.dbapi_connection)
        me = threading.get_ident()
        with _writes_lock:
            other = next((s for k, (thread, _, s) in _writes.items() if thread == me and k != key), None)
            _writes.setdefault(key, (me, time.monotonic(), " ".join(statement.split())[:120]))
        if other is not None:
            # The first connection cannot finish until this function returns, and this one cannot start
            # until the first finishes: it waits out the whole busy timeout, and so does every other writer.
            message = (f"a second database connection tried to write while this thread's first one was still "
                       f"in a write transaction (first: {other}; second: {' '.join(statement.split())[:120]})")
            violations.append(message)
            if STRICT_NESTED_WRITES:
                with _writes_lock:
                    _writes.pop(key, None)
                raise AssertionError(message)
            log.error("%s. Everything that writes is blocked for up to 30 s.", message)

    def _end(conn: Any) -> None:
        with _writes_lock:
            held = _writes.pop(id(conn.connection.dbapi_connection), None)
        if held is None:
            return
        seconds = time.monotonic() - held[1]
        if seconds >= SLOW_WRITE_SECONDS:
            log.warning("a database write transaction stayed open for %.1f s (thread %s); other writes had to "
                        "wait. It began with: %s", seconds, threading.current_thread().name, held[2])

    event.listen(engine, "commit", _end)
    event.listen(engine, "rollback", _end)


_engine: Engine | None = None
_SessionLocal: sessionmaker[Session] | None = None


def init_engine(url: str) -> Engine:
    global _engine, _SessionLocal
    connect_args = {"check_same_thread": False, "timeout": 30} if url.startswith("sqlite") else {}
    engine = create_engine(url, connect_args=connect_args, pool_pre_ping=True)
    if url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_conn: Any, _record: Any) -> None:
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.execute("PRAGMA busy_timeout=30000")
            cur.close()

        _track_writes(engine)

    _engine = engine
    _SessionLocal = sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)
    return engine


def get_engine() -> Engine:
    if _engine is None:
        raise RuntimeError("database not initialised")
    return _engine


def get_db() -> Iterator[Session]:
    if _SessionLocal is None:
        raise RuntimeError("database not initialised")
    db = _SessionLocal()
    try:
        yield db
    finally:
        db.close()


@contextmanager
def session_scope() -> Iterator[Session]:
    if _SessionLocal is None:
        raise RuntimeError("database not initialised")
    db = _SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
