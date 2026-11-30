"""Per-assistant isolated short-term and shared long-term memory store."""

from __future__ import annotations

import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mimi.models.identity import PrincipalKey
from mimi.storage.sqlite import db_connection, initialize, transaction

_ASSISTANT_ID = re.compile(r"^[0-9a-f]{32}$")
_SESSION_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_UNSET = object()
_SCHEMA = """
CREATE TABLE sessions (
  principal_key TEXT NOT NULL,
  session_id TEXT NOT NULL,
  generation TEXT NOT NULL,
  active INTEGER NOT NULL CHECK(active IN (0,1)),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY(principal_key,session_id)
);
CREATE UNIQUE INDEX ux_active_session ON sessions(principal_key) WHERE active=1;
CREATE TABLE session_messages (
  principal_key TEXT NOT NULL,
  session_id TEXT NOT NULL,
  sequence INTEGER NOT NULL,
  role TEXT NOT NULL,
  content TEXT NOT NULL,
  timestamp INTEGER NOT NULL,
  PRIMARY KEY(principal_key,session_id,sequence),
  FOREIGN KEY(principal_key,session_id) REFERENCES sessions(principal_key,session_id)
    ON DELETE CASCADE
);
CREATE TABLE memory_records (
  memory_id TEXT PRIMARY KEY,
  content TEXT NOT NULL,
  source_principal TEXT NOT NULL,
  source_actor TEXT NOT NULL,
  source_request TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER,
  deleted_at INTEGER
);
CREATE INDEX ix_memory_active ON memory_records(deleted_at,expires_at,created_at);
CREATE TABLE memory_proposals (
  proposal_id TEXT PRIMARY KEY,
  content TEXT NOT NULL,
  source_principal TEXT NOT NULL,
  source_actor TEXT NOT NULL,
  source_request TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','accepted','rejected','expired')),
  decided_by TEXT,
  decided_at INTEGER
);
CREATE TABLE tool_approvals (
  approval_id TEXT PRIMARY KEY,
  requester TEXT NOT NULL,
  principal_key TEXT NOT NULL,
  binding_revision INTEGER NOT NULL,
  policy_revision INTEGER NOT NULL,
  tool_name TEXT NOT NULL,
  arguments_json TEXT NOT NULL,
  arguments_sha256 TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','approved','rejected','expired','executed')),
  approved_by TEXT,
  decided_at INTEGER,
  result_code TEXT
);
"""


@dataclass(frozen=True, slots=True)
class SessionSnapshot:
    assistant_id: str
    principal: PrincipalKey
    session_id: str
    generation: str


@dataclass(frozen=True, slots=True)
class SessionInfo:
    session_id: str
    generation: str
    active: bool
    created_at: int
    updated_at: int
    expires_at: int
    message_count: int


class AssistantMemoryStore:
    """The database path is derived only from a generated Assistant UUID."""

    def __init__(
        self,
        data_dir: str | Path,
        assistant_id: str,
        *,
        session_ttl_seconds: int = 30 * 24 * 3600,
        max_short_messages: int = 200,
    ) -> None:
        if not isinstance(assistant_id, str) or not _ASSISTANT_ID.fullmatch(assistant_id):
            raise ValueError("Assistant id must be a generated 128-bit hex id")
        if type(session_ttl_seconds) is not int or not 60 <= session_ttl_seconds <= 365 * 86400:
            raise ValueError("session_ttl_seconds outside allowed range")
        if type(max_short_messages) is not int or not 2 <= max_short_messages <= 100_000:
            raise ValueError("max_short_messages outside allowed range")
        self.assistant_id = assistant_id
        self.session_ttl_seconds = session_ttl_seconds
        self.max_short_messages = max_short_messages
        root = Path(data_dir) / "assistants"
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = root / assistant_id
        if path.exists() and path.is_symlink():
            raise ValueError("Assistant storage path cannot be a symlink")
        path.mkdir(mode=0o700, exist_ok=True)
        self.path = path / "assistant.sqlite3"
        initialize(self.path, _SCHEMA)

    def capture_session(
        self, principal: PrincipalKey, session_id: str | None = None,
    ) -> SessionSnapshot:
        if principal.scope == "group" and session_id not in {None, "main"}:
            raise ValueError("group Principal has only the main session")
        key = principal.storage_key()
        now = int(time.time())
        automatic = session_id is None
        with db_connection(self.path) as db:
            with transaction(db):
                if session_id is None:
                    row = db.execute(
                        "SELECT session_id,generation,expires_at FROM sessions "
                        "WHERE principal_key=? AND active=1", (key,),
                    ).fetchone()
                    if row is None:
                        session_id = "main"
                    else:
                        session_id = row["session_id"]
                        if int(row["expires_at"]) <= now:
                            db.execute(
                                "DELETE FROM session_messages WHERE principal_key=? AND session_id=?",
                                (key, session_id),
                            )
                            db.execute(
                                "UPDATE sessions SET generation=?,updated_at=?,expires_at=? "
                                "WHERE principal_key=? AND session_id=?",
                                (secrets.token_hex(16), now, now + self.session_ttl_seconds,
                                 key, session_id),
                            )
                            row = None
                        if row is not None:
                            return SessionSnapshot(self.assistant_id, principal, session_id,
                                                   row["generation"])
                if not _SESSION_ID.fullmatch(session_id):
                    raise ValueError("invalid session id")
                row = db.execute(
                    "SELECT generation,expires_at,active FROM sessions WHERE principal_key=? AND session_id=?",
                    (key, session_id),
                ).fetchone()
                if row is not None and not row["active"]:
                    # Automatic routing must never strand a Principal after cleanup:
                    # reactivate its default session with a fresh generation.
                    if automatic or session_id == "main":
                        generation = secrets.token_hex(16)
                        db.execute(
                            "UPDATE sessions SET active=1,generation=?,updated_at=?,expires_at=? "
                            "WHERE principal_key=? AND session_id=?",
                            (generation, now, now + self.session_ttl_seconds, key, session_id),
                        )
                        return SessionSnapshot(self.assistant_id, principal, session_id, generation)
                    raise RuntimeError("session is inactive; switch explicitly")
                if row is None:
                    db.execute("UPDATE sessions SET active=0,generation=? WHERE principal_key=? AND active=1",
                               (secrets.token_hex(16), key))
                    generation = secrets.token_hex(16)
                    db.execute(
                        "INSERT INTO sessions VALUES(?,?,?,?,?,?,?)",
                        (key, session_id, generation, 1, now, now,
                         now + self.session_ttl_seconds),
                    )
                    return SessionSnapshot(self.assistant_id, principal, session_id, generation)
                if int(row["expires_at"]) <= now:
                    db.execute(
                        "DELETE FROM session_messages WHERE principal_key=? AND session_id=?",
                        (key, session_id),
                    )
                    generation = secrets.token_hex(16)
                    db.execute(
                        "UPDATE sessions SET generation=?,updated_at=?,expires_at=? "
                        "WHERE principal_key=? AND session_id=?",
                        (generation, now, now + self.session_ttl_seconds, key, session_id),
                    )
                    return SessionSnapshot(self.assistant_id, principal, session_id, generation)
                return SessionSnapshot(self.assistant_id, principal, session_id, row["generation"])

    @staticmethod
    def _assert_active_generation(db, key: str, expected) -> None:
        if expected is _UNSET:
            return
        row = db.execute("SELECT generation FROM sessions WHERE principal_key=? AND active=1",
                         (key,)).fetchone()
        if (row["generation"] if row is not None else None) != expected:
            raise RuntimeError("active session changed; reload before editing")

    def create_session(self, principal: PrincipalKey, name_hint: str = "", *,
                       expected_generation=_UNSET) -> SessionSnapshot:
        if principal.scope == "group":
            return self.capture_session(principal, "main")
        key = principal.storage_key()
        now = int(time.time())
        session_id = f"sess_{secrets.token_hex(8)}"
        generation = secrets.token_hex(16)
        with db_connection(self.path) as db:
            with transaction(db):
                self._assert_active_generation(db, key, expected_generation)
                db.execute("UPDATE sessions SET active=0,generation=? WHERE principal_key=? AND active=1",
                           (secrets.token_hex(16), key))
                db.execute(
                    "INSERT INTO sessions VALUES(?,?,?,?,?,?,?)",
                    (key, session_id, generation, 1, now, now,
                     now + self.session_ttl_seconds),
                )
        return SessionSnapshot(self.assistant_id, principal, session_id, generation)

    def switch_session(self, principal: PrincipalKey, session_id: str, *,
                       expected_generation=_UNSET) -> SessionSnapshot:
        if principal.scope == "group" and session_id != "main":
            raise ValueError("group Principal has only the main session")
        key = principal.storage_key()
        now = int(time.time())
        with db_connection(self.path) as db:
            with transaction(db):
                row = db.execute(
                    "SELECT generation,expires_at FROM sessions WHERE principal_key=? AND session_id=?",
                    (key, session_id),
                ).fetchone()
                self._assert_active_generation(db, key, expected_generation)
                if row is None:
                    raise KeyError("session not found")
                if int(row["expires_at"]) <= now:
                    db.execute("DELETE FROM session_messages WHERE principal_key=? AND session_id=?",
                               (key, session_id))
                db.execute("UPDATE sessions SET active=0,generation=? WHERE principal_key=? AND active=1",
                           (secrets.token_hex(16), key))
                generation = secrets.token_hex(16)
                db.execute(
                    "UPDATE sessions SET active=1,generation=?,updated_at=?,expires_at=? "
                    "WHERE principal_key=? AND session_id=?",
                    (generation, now, now + self.session_ttl_seconds, key, session_id),
                )
        return SessionSnapshot(self.assistant_id, principal, session_id, generation)

    def list_sessions(self, principal: PrincipalKey) -> list[SessionInfo]:
        key = principal.storage_key()
        now = int(time.time())
        with db_connection(self.path) as db:
            with transaction(db):
                db.execute(
                    "DELETE FROM session_messages WHERE principal_key=? AND session_id IN "
                    "(SELECT session_id FROM sessions WHERE principal_key=? AND expires_at<=?)",
                    (key, key, now),
                )
                db.execute("DELETE FROM sessions WHERE principal_key=? AND expires_at<=?", (key, now))
                # Expired-session cleanup must leave exactly one usable active session.
                if db.execute("SELECT 1 FROM sessions WHERE principal_key=? AND active=1",
                              (key,)).fetchone() is None:
                    first = db.execute(
                        "SELECT session_id FROM sessions WHERE principal_key=? "
                        "ORDER BY created_at,session_id LIMIT 1", (key,),
                    ).fetchone()
                    if first is not None:
                        db.execute(
                            "UPDATE sessions SET active=1,generation=?,updated_at=?,expires_at=? "
                            "WHERE principal_key=? AND session_id=?",
                            (secrets.token_hex(16), now, now + self.session_ttl_seconds,
                             key, first["session_id"]),
                        )
                rows = db.execute(
                    "SELECT s.*,COUNT(m.sequence) AS message_count FROM sessions s "
                    "LEFT JOIN session_messages m USING(principal_key,session_id) "
                    "WHERE s.principal_key=? GROUP BY s.principal_key,s.session_id "
                    "ORDER BY s.created_at,s.session_id", (key,),
                ).fetchall()
        return [SessionInfo(row["session_id"], row["generation"], bool(row["active"]),
                            int(row["created_at"]), int(row["updated_at"]),
                            int(row["expires_at"]), int(row["message_count"])) for row in rows]

    def delete_session(self, principal: PrincipalKey, session_id: str, *,
                       expected_generation=_UNSET) -> None:
        if principal.scope == "group":
            raise ValueError("group session cannot be deleted")
        key = principal.storage_key()
        with db_connection(self.path) as db:
            with transaction(db):
                self._assert_active_generation(db, key, expected_generation)
                rows = db.execute(
                    "SELECT session_id,active FROM sessions WHERE principal_key=?", (key,)
                ).fetchall()
                if session_id == "main" or len(rows) <= 1:
                    raise ValueError("cannot delete the default or final session")
                changed = db.execute(
                    "DELETE FROM sessions WHERE principal_key=? AND session_id=?",
                    (key, session_id),
                ).rowcount
                if not changed:
                    raise KeyError("session not found")
                if any(bool(row["active"]) and row["session_id"] == session_id for row in rows):
                    db.execute(
                        "UPDATE sessions SET active=1,generation=? WHERE principal_key=? "
                        "AND session_id=(SELECT session_id FROM sessions WHERE principal_key=? "
                        "ORDER BY created_at,session_id LIMIT 1)", (secrets.token_hex(16), key, key),
                    )

    def export_session(self, principal: PrincipalKey, session_id: str) -> dict[str, Any]:
        """Read a live session without switching it or extending its TTL."""
        with db_connection(self.path) as db, transaction(db):
            row = db.execute("SELECT * FROM sessions WHERE principal_key=? AND session_id=? "
                             "AND expires_at>?", (principal.storage_key(), session_id,
                                                   int(time.time()))).fetchone()
            if row is None:
                raise KeyError("session not found or expired")
            messages = db.execute("SELECT role,content,timestamp FROM session_messages "
                                  "WHERE principal_key=? AND session_id=? ORDER BY sequence",
                                  (principal.storage_key(), session_id)).fetchall()
            return {"format_version": 1, "assistant_id": self.assistant_id,
                    "principal": principal.storage_key(), "session_id": session_id,
                    "messages": [dict(item) for item in messages]}

    def is_current(self, snapshot: SessionSnapshot) -> bool:
        self._check_assistant(snapshot)
        with db_connection(self.path) as db:
            row = db.execute(
                "SELECT 1 FROM sessions WHERE principal_key=? AND session_id=? "
                "AND generation=? AND active=1 AND expires_at>?",
                (snapshot.principal.storage_key(), snapshot.session_id, snapshot.generation,
                 int(time.time())),
            ).fetchone()
        return row is not None

    def load(self, snapshot: SessionSnapshot) -> list[dict[str, Any]]:
        self._check_assistant(snapshot)
        key, sid = snapshot.principal.storage_key(), snapshot.session_id
        now = int(time.time())
        with db_connection(self.path) as db:
            row = db.execute(
                "SELECT generation,expires_at FROM sessions WHERE principal_key=? AND session_id=? AND active=1",
                (key, sid),
            ).fetchone()
            if row is None or row["generation"] != snapshot.generation:
                raise RuntimeError("stale session generation")
            if int(row["expires_at"]) <= now:
                raise RuntimeError("session expired")
            rows = db.execute(
                "SELECT role,content,timestamp FROM session_messages "
                "WHERE principal_key=? AND session_id=? ORDER BY sequence DESC LIMIT ?",
                (key, sid, self.max_short_messages),
            ).fetchall()
        return [dict(row) for row in reversed(rows)]

    def append(self, snapshot: SessionSnapshot, entries: list[dict[str, Any]]) -> bool:
        self._check_assistant(snapshot)
        if not isinstance(entries, list) or any(
            not isinstance(item, dict)
            or set(item) - {"role", "content", "timestamp"}
            or not isinstance(item.get("role"), str)
            or not isinstance(item.get("content"), str)
            or len(item["content"]) > 100_000
            for item in entries
        ):
            raise ValueError("invalid short-term memory entries")
        key, sid = snapshot.principal.storage_key(), snapshot.session_id
        now = int(time.time())
        with db_connection(self.path) as db:
            with transaction(db):
                row = db.execute(
                    "SELECT generation,expires_at FROM sessions WHERE principal_key=? AND session_id=? AND active=1",
                    (key, sid),
                ).fetchone()
                if row is None or row["generation"] != snapshot.generation:
                    return False
                if int(row["expires_at"]) <= now:
                    return False
                last = db.execute(
                    "SELECT COALESCE(MAX(sequence),0) AS seq FROM session_messages "
                    "WHERE principal_key=? AND session_id=?", (key, sid),
                ).fetchone()["seq"]
                db.executemany(
                    "INSERT INTO session_messages VALUES(?,?,?,?,?,?)",
                    [(key, sid, int(last) + i + 1, item["role"], item["content"],
                      int(item.get("timestamp", now))) for i, item in enumerate(entries)],
                )
                db.execute(
                    "DELETE FROM session_messages WHERE principal_key=? AND session_id=? "
                    "AND sequence NOT IN (SELECT sequence FROM session_messages "
                    "WHERE principal_key=? AND session_id=? ORDER BY sequence DESC LIMIT ?)",
                    (key, sid, key, sid, self.max_short_messages),
                )
                db.execute(
                    "UPDATE sessions SET updated_at=?,expires_at=? "
                    "WHERE principal_key=? AND session_id=?",
                    (now, now + self.session_ttl_seconds, key, sid),
                )
        return True

    def clear(self, snapshot: SessionSnapshot) -> SessionSnapshot:
        self._check_assistant(snapshot)
        key, sid, now = snapshot.principal.storage_key(), snapshot.session_id, int(time.time())
        generation = secrets.token_hex(16)
        with db_connection(self.path) as db:
            with transaction(db):
                row = db.execute(
                    "SELECT generation FROM sessions WHERE principal_key=? AND session_id=? "
                    "AND active=1 AND expires_at>?",
                    (key, sid, now),
                ).fetchone()
                if row is None or row["generation"] != snapshot.generation:
                    raise RuntimeError("stale session generation")
                db.execute(
                    "DELETE FROM session_messages WHERE principal_key=? AND session_id=?", (key, sid)
                )
                db.execute(
                    "UPDATE sessions SET generation=?,updated_at=?,expires_at=? "
                    "WHERE principal_key=? AND session_id=?",
                    (generation, now, now + self.session_ttl_seconds, key, sid),
                )
        return SessionSnapshot(self.assistant_id, snapshot.principal, sid, generation)

    def propose_memory(
        self, *, principal: PrincipalKey, actor_id: str, request_id: str,
        content: str, ttl_seconds: int = 7 * 86400,
    ) -> str:
        """Create a pending candidate; it is not searchable until owner-confirmed."""
        if not isinstance(content, str) or not content.strip() or len(content) > 20_000:
            raise ValueError("memory proposal must contain 1..20000 characters")
        if type(ttl_seconds) is not int or not 60 <= ttl_seconds <= 30 * 86400:
            raise ValueError("proposal TTL outside allowed range")
        proposal_id = secrets.token_hex(16)
        now = int(time.time())
        with db_connection(self.path) as db:
            db.execute(
                "INSERT INTO memory_proposals VALUES(?,?,?,?,?,?,?,'pending',NULL,NULL)",
                (proposal_id, content.strip(), principal.storage_key(), actor_id, request_id,
                 now, now + ttl_seconds),
            )
        return proposal_id

    def decide_memory_proposal(
        self, proposal_id: str, *, approver_actor: str,
        allowed_approvers: frozenset[str], accept: bool,
    ) -> str | None:
        if type(accept) is not bool:
            raise ValueError("accept must be a boolean")
        if approver_actor not in allowed_approvers:
            raise PermissionError("only an authorized Assistant owner may decide")
        now = int(time.time())
        with db_connection(self.path) as db:
            with transaction(db):
                row = db.execute(
                    "SELECT * FROM memory_proposals WHERE proposal_id=?", (proposal_id,)
                ).fetchone()
                if row is None:
                    raise KeyError("memory proposal not found")
                if row["state"] != "pending":
                    raise RuntimeError("memory proposal is no longer pending")
                if int(row["expires_at"]) <= now:
                    db.execute(
                        "UPDATE memory_proposals SET state='expired',decided_at=? "
                        "WHERE proposal_id=?", (now, proposal_id),
                    )
                    return None
                state = "accepted" if accept else "rejected"
                db.execute(
                    "UPDATE memory_proposals SET state=?,decided_by=?,decided_at=? "
                    "WHERE proposal_id=? AND state='pending'",
                    (state, approver_actor, now, proposal_id),
                )
                if not accept:
                    return None
                content = row["content"]
                import hashlib
                memory_id = secrets.token_hex(16)
                db.execute(
                    "INSERT INTO memory_records VALUES(?,?,?,?,?,?,?,?,NULL)",
                    (memory_id, content, row["source_principal"], row["source_actor"],
                     row["source_request"], hashlib.sha256(content.encode()).hexdigest(),
                     now, None),
                )
                return memory_id

    def search_memory(self, query: str, *, limit: int = 10) -> list[dict[str, Any]]:
        if not isinstance(query, str) or not query.strip() or len(query) > 1000:
            return []
        if type(limit) is not int or not 1 <= limit <= 50:
            raise ValueError("limit must be between 1 and 50")
        now = int(time.time())
        needle = f"%{query.strip().replace('%', '\\%').replace('_', '\\_')}%"
        with db_connection(self.path) as db:
            rows = db.execute(
                "SELECT memory_id,content,source_principal,source_actor,source_request,"
                "content_sha256,created_at FROM memory_records WHERE deleted_at IS NULL "
                "AND (expires_at IS NULL OR expires_at>?) AND content LIKE ? ESCAPE '\\' "
                "ORDER BY created_at DESC LIMIT ?", (now, needle, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_memory(self, *, limit: int = 100) -> list[dict[str, Any]]:
        """Console export/listing; only the owning Assistant's database is opened."""
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("invalid memory list limit")
        now = int(time.time())
        with db_connection(self.path) as db:
            rows = db.execute(
                "SELECT memory_id,content,source_principal,source_actor,source_request,"
                "content_sha256,created_at FROM memory_records WHERE deleted_at IS NULL "
                "AND (expires_at IS NULL OR expires_at>?) ORDER BY created_at DESC LIMIT ?",
                (now, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def iter_memory(self):
        """Stream every live record for an authenticated export without truncation."""
        now = int(time.time())
        with db_connection(self.path) as db:
            cursor = db.execute(
                "SELECT memory_id,content,source_principal,source_actor,source_request,"
                "content_sha256,created_at FROM memory_records WHERE deleted_at IS NULL "
                "AND (expires_at IS NULL OR expires_at>?) ORDER BY created_at,memory_id", (now,),
            )
            while rows := cursor.fetchmany(100):
                yield from (dict(row) for row in rows)

    def export_own_memory(
        self, principal: PrincipalKey, actor_id: str, *, cursor: str = "",
    ) -> dict[str, Any]:
        """One complete entry per page, filtered in SQL by trusted provenance.

        Pagination is a live view, not a frozen snapshot: each approved page applies
        current deletion/expiry checks. A cursor is only a position, never authority.
        """
        if not isinstance(cursor, str) or (cursor and not re.fullmatch(
                r"(?:accepted|pending):[0-9a-f]{32}", cursor)):
            raise ValueError("invalid memory export cursor")
        kind, item_id = cursor.split(":", 1) if cursor else ("", "")
        key, now = principal.storage_key(), int(time.time())
        with db_connection(self.path) as db:
            rows = db.execute(
                "WITH own AS ("
                "SELECT 'accepted' AS kind,memory_id AS item_id,content,source_request,created_at "
                "FROM memory_records WHERE source_principal=? AND source_actor=? "
                "AND deleted_at IS NULL AND (expires_at IS NULL OR expires_at>?) "
                "UNION ALL "
                "SELECT 'pending' AS kind,proposal_id AS item_id,content,source_request,created_at "
                "FROM memory_proposals WHERE source_principal=? AND source_actor=? "
                "AND state='pending' AND expires_at>?) "
                "SELECT * FROM own WHERE (kind,item_id)>(?,?) ORDER BY kind,item_id LIMIT 2",
                (key, actor_id, now, key, actor_id, now, kind, item_id),
            ).fetchall()
        records = [dict(row) for row in rows[:1]]
        next_cursor = f"{rows[0]['kind']}:{rows[0]['item_id']}" if len(rows) > 1 else None
        return {"format_version": 1, "assistant_id": self.assistant_id,
                "source_principal": key, "source_actor": actor_id, "records": records,
                "next_cursor": next_cursor,
                "next_command": f"/导出记忆 {next_cursor}" if next_cursor else None}

    def forget_own_memory(self, principal: PrincipalKey, actor_id: str, item_id: str) -> bool:
        """Erase only the requester's source item; owner status grants no extra reach."""
        if not isinstance(item_id, str) or not re.fullmatch(r"[0-9a-f]{32}", item_id):
            raise ValueError("invalid memory item id")
        key, now = principal.storage_key(), int(time.time())
        with db_connection(self.path) as db, transaction(db):
            record = db.execute(
                "SELECT content,source_request FROM memory_records WHERE memory_id=? "
                "AND source_principal=? AND source_actor=? AND deleted_at IS NULL",
                (item_id, key, actor_id),
            ).fetchone()
            source = record or db.execute(
                "SELECT content,source_request FROM memory_proposals WHERE proposal_id=? "
                "AND source_principal=? AND source_actor=? AND state IN ('pending','accepted') "
                "AND content!=''", (item_id, key, actor_id),
            ).fetchone()
            if source is None:
                return False
            if record is not None:
                db.execute(
                    "UPDATE memory_records SET content='',deleted_at=? WHERE memory_id=? "
                    "AND source_principal=? AND source_actor=? AND deleted_at IS NULL",
                    (now, item_id, key, actor_id),
                )
            else:
                # The candidate may have been accepted while its deletion awaited
                # owner approval. Erase the promoted record in the same transaction.
                db.execute(
                    "UPDATE memory_records SET content='',deleted_at=? WHERE source_principal=? "
                    "AND source_actor=? AND source_request=? AND content=? AND deleted_at IS NULL",
                    (now, key, actor_id, source["source_request"], source["content"]),
                )
            # Accepted proposals retain a copy of the text. Erase that copy too,
            # and seal equivalent pending candidates from the same source turn.
            db.execute(
                "UPDATE memory_proposals SET content='',state=CASE WHEN state='pending' "
                "THEN 'rejected' ELSE state END,"
                "decided_by=CASE WHEN state='pending' THEN ? ELSE decided_by END,"
                "decided_at=CASE WHEN state='pending' THEN ? ELSE decided_at END "
                "WHERE source_principal=? AND source_actor=? AND source_request=? AND content=?",
                (actor_id, now, key, actor_id, source["source_request"], source["content"]),
            )
            return True

    def list_proposals(self, *, limit: int = 100) -> list[dict[str, Any]]:
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("invalid proposal list limit")
        now = int(time.time())
        with db_connection(self.path) as db:
            rows = db.execute(
                "SELECT proposal_id,content,source_principal,source_actor,source_request,"
                "created_at,expires_at,state FROM memory_proposals WHERE state='pending' AND expires_at>? "
                "ORDER BY created_at DESC LIMIT ?", (now, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def proposal_state(self, proposal_id: str) -> str:
        with db_connection(self.path) as db:
            row = db.execute(
                "SELECT state FROM memory_proposals WHERE proposal_id=?", (proposal_id,)
            ).fetchone()
        if row is None:
            raise KeyError("memory proposal not found")
        return str(row["state"])

    def delete_memory(self, memory_id: str) -> bool:
        now = int(time.time())
        with db_connection(self.path) as db:
            return db.execute(
                "UPDATE memory_records SET deleted_at=? WHERE memory_id=? AND deleted_at IS NULL",
                (now, memory_id),
            ).rowcount == 1

    def _check_assistant(self, snapshot: SessionSnapshot) -> None:
        if snapshot.assistant_id != self.assistant_id:
            raise ValueError("session snapshot belongs to another Assistant")
