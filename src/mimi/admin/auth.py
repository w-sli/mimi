"""Console authentication: no default password, hashed session tokens, failure throttling."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from mimi.storage.sqlite import db_connection, initialize, transaction

_ITERATIONS = 260_000
_SCHEMA = """
CREATE TABLE console_admin (
  admin_id INTEGER PRIMARY KEY CHECK(admin_id=1),
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  password_iterations INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE console_sessions (
  token_hash TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER
);
"""


class AuthError(PermissionError):
    pass


@dataclass(frozen=True, slots=True)
class ConsoleSession:
    token: str
    expires_at: int


def _hash_password(password: str, salt: bytes, iterations: int) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations).hex()


class ConsoleAuth:
    def __init__(self, path: str | Path, *, session_ttl_seconds: int = 8 * 3600,
                 max_failures: int = 5, failure_window_seconds: int = 300) -> None:
        if type(session_ttl_seconds) is not int or not 300 <= session_ttl_seconds <= 7 * 86400:
            raise ValueError("session ttl outside allowed range")
        if type(max_failures) is not int or not 1 <= max_failures <= 100:
            raise ValueError("max_failures outside allowed range")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.session_ttl_seconds = session_ttl_seconds
        self.max_failures = max_failures
        self.failure_window_seconds = failure_window_seconds
        self._failures: dict[str, list[float]] = {}
        # Serialize admission and outcome together: locking only the failure dict
        # would let concurrent guesses all pass the same throttle check.
        self._login_lock = threading.Lock()
        initialize(self.path, _SCHEMA)

    @staticmethod
    def _token_hash(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def is_configured(self) -> bool:
        with db_connection(self.path) as db:
            return db.execute("SELECT 1 FROM console_admin").fetchone() is not None

    @staticmethod
    def _validate_password(password: str) -> None:
        if not isinstance(password, str) or not 12 <= len(password) <= 256:
            raise ValueError("password must contain 12 to 256 characters")
        if password.strip() != password:
            raise ValueError("password cannot start or end with whitespace")

    def setup(self, password: str) -> None:
        """First-run only; an existing console password is never replaced implicitly."""
        self._validate_password(password)
        salt = os.urandom(16)
        now = int(time.time())
        with db_connection(self.path) as db, transaction(db):
            if db.execute("SELECT 1 FROM console_admin").fetchone() is not None:
                raise AuthError("console administrator is already configured")
            db.execute("INSERT INTO console_admin VALUES(1,?,?,?,?,?)", (
                _hash_password(password, salt, _ITERATIONS), salt.hex(), _ITERATIONS, now, now,
            ))

    def _throttle(self, key: str) -> None:
        now = time.monotonic()
        recent = [value for value in self._failures.get(key, ())
                  if now - value < self.failure_window_seconds]
        if len(recent) >= self.max_failures:
            raise AuthError("too many failed console logins; try again later")
        self._failures[key] = recent

    def _record_failure(self, key: str) -> None:
        self._failures.setdefault(key, []).append(time.monotonic())

    def login(self, password: str, *, client: str = "local") -> ConsoleSession:
        with self._login_lock:
            self._throttle(client)
            with db_connection(self.path) as db:
                row = db.execute("SELECT * FROM console_admin").fetchone()
            if row is None:
                raise AuthError("console administrator is not configured")
            candidate = _hash_password(password, bytes.fromhex(row["password_salt"]),
                                       int(row["password_iterations"]))
            if not hmac.compare_digest(candidate, row["password_hash"]):
                self._record_failure(client)
                raise AuthError("invalid console credentials")
            token = secrets.token_urlsafe(32)
            with db_connection(self.path) as db, transaction(db):
                now = int(time.time())
                inserted = db.execute(
                    "INSERT INTO console_sessions(token_hash,created_at,expires_at,revoked_at) "
                    "SELECT ?,?,?,NULL FROM console_admin WHERE admin_id=1 "
                    "AND password_hash=? AND password_salt=? AND password_iterations=?",
                    (self._token_hash(token), now, now + self.session_ttl_seconds,
                     row["password_hash"], row["password_salt"], row["password_iterations"]),
                ).rowcount
                if inserted != 1:
                    self._record_failure(client)
                    raise AuthError("invalid console credentials")
            self._failures.pop(client, None)
            return ConsoleSession(token, now + self.session_ttl_seconds)

    def authenticate(self, token: str | None) -> bool:
        if not isinstance(token, str) or not 20 <= len(token) <= 200:
            return False
        now = int(time.time())
        with db_connection(self.path) as db:
            row = db.execute(
                "SELECT 1 FROM console_sessions WHERE token_hash=? AND expires_at>? "
                "AND revoked_at IS NULL", (self._token_hash(token), now),
            ).fetchone()
        return row is not None

    def revoke(self, token: str) -> None:
        with db_connection(self.path) as db, transaction(db):
            db.execute("UPDATE console_sessions SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL",
                       (int(time.time()), self._token_hash(token)))

    def change_password(self, token: str, current: str, new: str) -> None:
        if not self.authenticate(token):
            raise AuthError("invalid console session")
        self._validate_password(new)
        with db_connection(self.path) as db:
            row = db.execute("SELECT * FROM console_admin").fetchone()
        if row is None:
            raise AuthError("console administrator is not configured")
        candidate = _hash_password(current, bytes.fromhex(row["password_salt"]),
                                   int(row["password_iterations"]))
        if not hmac.compare_digest(candidate, row["password_hash"]):
            raise AuthError("invalid console credentials")
        salt = os.urandom(16)
        password_hash = _hash_password(new, salt, _ITERATIONS)
        with db_connection(self.path) as db, transaction(db):
            now = int(time.time())
            session = db.execute(
                "SELECT 1 FROM console_sessions WHERE token_hash=? AND expires_at>? "
                "AND revoked_at IS NULL", (self._token_hash(token), now),
            ).fetchone()
            if session is None:
                raise AuthError("invalid console session")
            updated = db.execute(
                "UPDATE console_admin SET password_hash=?,password_salt=?,"
                "password_iterations=?,updated_at=? WHERE admin_id=1 "
                "AND password_hash=? AND password_salt=? AND password_iterations=?",
                (password_hash, salt.hex(), _ITERATIONS, now,
                 row["password_hash"], row["password_salt"], row["password_iterations"]),
            ).rowcount
            if updated != 1:
                raise AuthError("invalid console credentials")
            # Password rotation invalidates every existing console session.
            db.execute("UPDATE console_sessions SET revoked_at=? WHERE revoked_at IS NULL", (now,))
