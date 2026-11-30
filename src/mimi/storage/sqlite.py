"""SQLite connection helpers shared by the registry and assistant stores."""

from __future__ import annotations

import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

_SCHEMA_VERSION = 1


def _enable_wal(connection: sqlite3.Connection) -> None:
    """Switch to WAL, tolerating concurrent first-open races.

    Changing journal mode needs an exclusive lock and ignores busy_timeout; when several
    threads initialize the same new database, the loser observes "database is locked".
    It is safe to continue only once the file is already in WAL mode.
    """
    deadline = time.monotonic() + 10.0
    while True:
        try:
            mode = connection.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if str(mode).lower() == "wal":
                return
            raise RuntimeError("SQLite journal mode is not WAL")
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc).lower() or time.monotonic() >= deadline:
                raise
        if str(connection.execute("PRAGMA journal_mode").fetchone()[0]).lower() == "wal":
            return
        time.sleep(0.01)


def connect(path: str | Path) -> sqlite3.Connection:
    """Open a short-lived connection; callers must close it deterministically."""
    db_path = Path(path)
    db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    connection = sqlite3.connect(db_path, timeout=10.0, isolation_level=None)
    try:
        os.chmod(db_path, 0o600)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=10000")
        _enable_wal(connection)
        connection.execute("PRAGMA synchronous=FULL")
    except BaseException:
        connection.close()
        raise
    return connection


@contextmanager
def db_connection(path: str | Path) -> Iterator[sqlite3.Connection]:
    connection = connect(path)
    try:
        yield connection
    finally:
        connection.close()


@contextmanager
def transaction(connection: sqlite3.Connection, *, immediate: bool = True) -> Iterator[None]:
    connection.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
    try:
        yield
    except BaseException:
        connection.rollback()
        raise
    else:
        connection.commit()


def initialize(path: str | Path, schema: str) -> None:
    # executescript() commits an existing transaction before executing. Execute complete
    # statements ourselves so schema creation AND the version marker stay atomic, including
    # the first concurrent requests for an Assistant. complete_statement handles triggers.
    with db_connection(path) as connection, transaction(connection):
        version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        if version > _SCHEMA_VERSION:
            raise RuntimeError("database schema is newer than this program")
        if version == 0:
            statement = ""
            for character in schema:
                statement += character
                if character == ";" and sqlite3.complete_statement(statement):
                    connection.execute(statement)
                    statement = ""
            if statement.strip():
                raise ValueError("incomplete database schema statement")
            connection.execute(f"PRAGMA user_version={_SCHEMA_VERSION}")
