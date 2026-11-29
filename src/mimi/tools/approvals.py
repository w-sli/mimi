"""One-shot, revision-bound high-risk tool approvals."""

from __future__ import annotations

import asyncio
import json
import secrets
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable

from mimi.audit.trail import AuditTrail, parameter_fingerprint
from mimi.models.identity import RequestContext
from mimi.storage.sqlite import db_connection, initialize, transaction


class ApprovalExpired(TimeoutError):
    """A one-shot approval passed its deadline without a valid decision."""

_SCHEMA = """
CREATE TABLE tool_approvals (
  approval_id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  session_generation TEXT NOT NULL,
  principal_key TEXT NOT NULL,
  assistant_id TEXT NOT NULL,
  requester TEXT NOT NULL,
  binding_revision INTEGER NOT NULL,
  assistant_revision INTEGER NOT NULL,
  policy_revision INTEGER NOT NULL,
  tool_name TEXT NOT NULL,
  tool_revision INTEGER NOT NULL,
  arguments_json TEXT NOT NULL,
  arguments_sha256 TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','approved','rejected','expired','executing','consumed','invalidated')),
  approved_by TEXT,
  decided_at INTEGER,
  approval_message_id TEXT,
  result_code TEXT,
  execution_deadline INTEGER
);
CREATE INDEX ix_tool_approval_pending ON tool_approvals(principal_key,state,expires_at);
CREATE UNIQUE INDEX ux_approval_message_id ON tool_approvals(principal_key,approval_message_id) WHERE approval_message_id IS NOT NULL;
CREATE TABLE approval_deliveries (
  approval_id TEXT NOT NULL REFERENCES tool_approvals(approval_id),
  destination TEXT NOT NULL,
  message_id TEXT NOT NULL,
  owner_key TEXT NOT NULL,
  PRIMARY KEY(destination,message_id)
);
"""


@dataclass(frozen=True, slots=True)
class ApprovalRecord:
    approval_id: str
    request_id: str
    session_id: str
    session_generation: str
    principal_key: str
    assistant_id: str
    requester: str
    binding_revision: int
    assistant_revision: int
    policy_revision: int
    tool_name: str
    tool_revision: int
    arguments: dict[str, Any]
    arguments_sha256: str
    created_at: int
    expires_at: int
    state: str
    approved_by: str | None
    approval_message_id: str | None
    result_code: str | None
    reused: bool = False

    def card_text(self) -> str:
        """Complete operation details, delivered only to authorized owners' private chats."""
        parameters = json.dumps(self.arguments, ensure_ascii=False, sort_keys=True, indent=2)
        return (
            f"高风险操作待审批\n原因：该工具被系统标记为高风险，执行前须由所有者核对。\n"
            f"主体：{self.principal_key}\n助手：{self.assistant_id}\n发起人：{self.requester}\n"
            f"工具：{self.tool_name}\n审批编号：{self.approval_id}\n"
            f"到期时间（Unix 秒）：{self.expires_at}\n参数（完整 JSON）：\n{parameters}\n"
            f"参数摘要：{self.arguments_sha256}\n"
            f"所有者可引用本卡回复 /同意 或 /拒绝，或发送 /审批 {self.approval_id} 允许|拒绝。"
        )


class ApprovalStore:
    def __init__(self, registry_path: str | Path, *, ttl_seconds: int = 300) -> None:
        if type(ttl_seconds) is not int or not 30 <= ttl_seconds <= 3600:
            raise ValueError("approval ttl outside allowed range")
        self.path = Path(registry_path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.ttl_seconds = ttl_seconds
        initialize(self.path, _SCHEMA)
        # Upgrade pre-session approvals conservatively: they cannot be safely resumed.
        with db_connection(self.path) as db, transaction(db):
            columns = {row[1] for row in db.execute("PRAGMA table_info(tool_approvals)")}
            if "session_id" not in columns:
                db.execute("ALTER TABLE tool_approvals ADD COLUMN session_id TEXT NOT NULL DEFAULT ''")
                db.execute("ALTER TABLE tool_approvals ADD COLUMN session_generation TEXT NOT NULL DEFAULT ''")
                db.execute("UPDATE tool_approvals SET state='invalidated' "
                           "WHERE state IN ('pending','approved','executing')")
            if "execution_deadline" not in columns:
                db.execute("ALTER TABLE tool_approvals ADD COLUMN execution_deadline INTEGER")
                # Legacy in-flight work has an unknown outcome; never re-execute it.
                db.execute("UPDATE tool_approvals SET execution_deadline=? WHERE state='executing'",
                           (int(time.time()),))
            db.execute("CREATE TABLE IF NOT EXISTS approval_maintenance_events ("
                       "event_id TEXT PRIMARY KEY,principal_key TEXT NOT NULL,payload TEXT NOT NULL)")
            db.execute("DROP INDEX IF EXISTS ux_approval_message_id")
            db.execute("CREATE UNIQUE INDEX ux_approval_message_id "
                       "ON tool_approvals(principal_key,approval_message_id) "
                       "WHERE approval_message_id IS NOT NULL")
            db.execute("CREATE TABLE IF NOT EXISTS approval_deliveries ("
                       "approval_id TEXT NOT NULL REFERENCES tool_approvals(approval_id),"
                       "destination TEXT NOT NULL,message_id TEXT NOT NULL,owner_key TEXT NOT NULL,"
                       "PRIMARY KEY(destination,message_id))")

    @staticmethod
    def _record(row) -> ApprovalRecord:
        return ApprovalRecord(
            approval_id=row["approval_id"], request_id=row["request_id"],
            session_id=row["session_id"], session_generation=row["session_generation"],
            principal_key=row["principal_key"], assistant_id=row["assistant_id"],
            requester=row["requester"], binding_revision=int(row["binding_revision"]),
            assistant_revision=int(row["assistant_revision"]),
            policy_revision=int(row["policy_revision"]), tool_name=row["tool_name"],
            tool_revision=int(row["tool_revision"]),
            arguments=json.loads(row["arguments_json"]), arguments_sha256=row["arguments_sha256"],
            created_at=int(row["created_at"]), expires_at=int(row["expires_at"]),
            state=row["state"], approved_by=row["approved_by"],
            approval_message_id=row["approval_message_id"], result_code=row["result_code"],
        )

    @staticmethod
    def _queue_transition(db, row, state: str, now: int, result_code: str) -> None:
        event_id = f"{row['approval_id']}:{state}"
        payload = {"action": "approval_expired" if state == "expired" else "approval_invalidated",
                   "status": "denied", "source": "approval_maintenance", "transition_at": now,
                   "actor": row["requester"], "assistant_id": row["assistant_id"],
                   "approval_id": row["approval_id"], "tool": row["tool_name"],
                   "result_code": result_code, "transition_id": event_id}
        db.execute("INSERT OR IGNORE INTO approval_maintenance_events VALUES(?,?,?)",
                   (event_id, row["principal_key"], json.dumps(payload, ensure_ascii=False)))

    def sweep(self) -> int:
        """Expire untouched cards and seal abandoned executions; outcomes are never retried."""
        now = int(time.time())
        with db_connection(self.path) as db, transaction(db):
            rows = db.execute(
                "SELECT * FROM tool_approvals WHERE "
                "(state IN ('pending','approved') AND expires_at<=?) OR "
                "(state='executing' AND (execution_deadline IS NULL OR execution_deadline<=?)) "
                "ORDER BY created_at LIMIT 1000", (now, now),
            ).fetchall()
            for row in rows:
                executing = row["state"] == "executing"
                state = "invalidated" if executing else "expired"
                code = "execution_outcome_unknown" if executing else "approval_timeout"
                db.execute("UPDATE tool_approvals SET state=?,result_code=?,decided_at=? "
                           "WHERE approval_id=?", (state, code, now, row["approval_id"]))
                self._queue_transition(db, row, state, now, code)
        return len(rows)

    async def maintain(self, audit: AuditTrail) -> int:
        """Drain the durable audit outbox (at least once across a process crash)."""
        from mimi.models.identity import PrincipalKey

        changed = await asyncio.to_thread(self.sweep)
        def pending():
            with db_connection(self.path) as db:
                return [dict(row) for row in db.execute(
                    "SELECT * FROM approval_maintenance_events ORDER BY event_id LIMIT 1000")]
        for item in await asyncio.to_thread(pending):
            await audit.append(PrincipalKey.from_storage_key(item["principal_key"]),
                               json.loads(item["payload"]))
            def acknowledge(event_id=item["event_id"]):
                with db_connection(self.path) as db:
                    db.execute("DELETE FROM approval_maintenance_events WHERE event_id=?", (event_id,))
            await asyncio.to_thread(acknowledge)
        return changed

    async def maintenance_loop(self, audit: AuditTrail, *, interval: float = 15) -> None:
        # A failed audit leaves the outbox intact and is retried, without losing expiry state.
        # CancelledError derives from BaseException, so a broad catch here still shuts down.
        while True:
            try:
                await self.maintain(audit)
            except Exception:
                pass
            await asyncio.sleep(interval)

    def create(self, context: RequestContext, tool_name: str, tool_revision: int,
               arguments: dict[str, Any]) -> ApprovalRecord:
        encoded = json.dumps(arguments, sort_keys=True, ensure_ascii=False,
                             separators=(",", ":"), allow_nan=False)
        if len(encoded.encode("utf-8")) > 64 * 1024:
            raise ValueError("approval arguments exceed size limit")
        digest = parameter_fingerprint(arguments)
        now = int(time.time())
        approval_id = secrets.token_urlsafe(18)
        key = context.principal.storage_key()
        with db_connection(self.path) as db, transaction(db):
            existing = db.execute(
                "SELECT * FROM tool_approvals WHERE principal_key=? AND assistant_id=? AND requester=? "
                "AND tool_name=? AND tool_revision=? AND arguments_sha256=? AND binding_revision=? "
                "AND assistant_revision=? AND policy_revision=? AND session_id=? AND session_generation=? "
                "AND state='pending' AND expires_at>? ORDER BY created_at LIMIT 1",
                (key, context.assistant_id, context.actor.storage_key(), tool_name, tool_revision, digest,
                 context.binding_revision, context.assistant_revision, context.policy_revision,
                 context.session_id, context.session_generation, now),
            ).fetchone()
            if existing is not None:
                return replace(self._record(existing), reused=True)
            pending = db.execute(
                "SELECT count(*) FROM tool_approvals WHERE principal_key=? "
                "AND state IN ('pending','approved') AND expires_at>?", (key, now),
            ).fetchone()[0]
            daily = db.execute(
                "SELECT count(*) FROM tool_approvals WHERE principal_key=? AND created_at>=?",
                (key, now - now % 86400),
            ).fetchone()[0]
            if pending >= 8 or daily >= 100:
                raise RuntimeError("approval request quota exceeded (8 pending / 100 per UTC day)")
            db.execute(
                "INSERT INTO tool_approvals "
                "(approval_id,request_id,session_id,session_generation,principal_key,assistant_id,"
                "requester,binding_revision,assistant_revision,policy_revision,tool_name,tool_revision,"
                "arguments_json,arguments_sha256,created_at,expires_at,state,approved_by,decided_at,"
                "approval_message_id,result_code) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,NULL,NULL)",
                (approval_id, context.request_id, context.session_id, context.session_generation,
                 key, context.assistant_id,
                 context.actor.storage_key(), context.binding_revision, context.assistant_revision,
                 context.policy_revision, tool_name, tool_revision, encoded, digest,
                 now, now + self.ttl_seconds, "pending", None),
            )
            row = db.execute("SELECT * FROM tool_approvals WHERE approval_id=?", (approval_id,)).fetchone()
        return self._record(row)

    def decide(self, approval_id: str, actor_key: str, principal_key: str, *,
               allow: bool) -> ApprovalRecord:
        if type(allow) is not bool or not approval_id or len(approval_id) > 128:
            raise ValueError("invalid approval decision")
        now = int(time.time())
        expired = False
        with db_connection(self.path) as db, transaction(db):
            row = db.execute(
                "SELECT * FROM tool_approvals WHERE approval_id=? AND principal_key=?",
                (approval_id, principal_key),
            ).fetchone()
            if row is None:
                raise KeyError("approval not found")
            if row["state"] != "pending":
                raise RuntimeError("approval is no longer pending")
            if int(row["expires_at"]) <= now:
                db.execute("UPDATE tool_approvals SET state='expired',decided_at=? WHERE approval_id=?",
                           (now, approval_id))
                self._queue_transition(db, row, "expired", now, "approval_timeout")
                expired = True
            else:
                # Reply/quoted binding is enforced by approval_deliveries before lookup.
                db.execute(
                    "UPDATE tool_approvals SET state=?,approved_by=?,decided_at=? WHERE approval_id=?",
                    ("approved" if allow else "rejected", actor_key, now, approval_id),
                )
                updated = db.execute("SELECT * FROM tool_approvals WHERE approval_id=?",
                                     (approval_id,)).fetchone()
        if expired:
            raise ApprovalExpired("approval expired")
        return self._record(updated)

    def attach_message(self, approval_id: str, principal_key: str, message_id: str) -> None:
        if not message_id or len(message_id) > 256:
            raise ValueError("invalid approval message id")
        with db_connection(self.path) as db, transaction(db):
            cursor = db.execute(
                "UPDATE tool_approvals SET approval_message_id=? WHERE approval_id=? "
                "AND principal_key=? AND state='pending' AND approval_message_id IS NULL",
                (message_id, approval_id, principal_key),
            )
            if cursor.rowcount != 1:
                raise RuntimeError("approval card cannot be attached")

    def get(self, approval_id: str, principal_key: str) -> ApprovalRecord:
        with db_connection(self.path) as db:
            row = db.execute(
                "SELECT * FROM tool_approvals WHERE approval_id=? AND principal_key=?",
                (approval_id, principal_key),
            ).fetchone()
        if row is None:
            raise KeyError("approval not found")
        return self._record(row)

    def list_by_state(self, state: str, *, limit: int = 100) -> list[dict[str, Any]]:
        """Console metadata omits arguments; only the private owner card includes them."""
        if state not in {"pending", "approved", "rejected", "expired", "executing", "consumed",
                         "invalidated"}:
            raise ValueError("unknown approval state")
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("invalid approval list limit")
        with db_connection(self.path) as db:
            rows = db.execute(
                "SELECT approval_id,principal_key,assistant_id,tool_name,arguments_sha256,"
                "created_at,expires_at,state,approved_by,result_code FROM tool_approvals "
                "WHERE state=? ORDER BY created_at LIMIT ?", (state, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_by_id(self, approval_id: str) -> ApprovalRecord:
        """Trusted application lookup; callers must authorize before exposing any metadata."""
        with db_connection(self.path) as db:
            row = db.execute("SELECT * FROM tool_approvals WHERE approval_id=?",
                             (approval_id,)).fetchone()
        if row is None:
            raise KeyError("approval not found")
        return self._record(row)

    def find_by_message(self, message_id: str, principal_key: str) -> ApprovalRecord | None:
        with db_connection(self.path) as db:
            row = db.execute(
                "SELECT * FROM tool_approvals WHERE approval_message_id=? AND principal_key=?",
                (message_id, principal_key),
            ).fetchone()
        return self._record(row) if row else None

    def attach_delivery(self, approval_id: str, destination: str, message_id: str,
                        owner_key: str) -> None:
        if not isinstance(message_id, str) or not 1 <= len(message_id) <= 128:
            raise ValueError("invalid approval message id")
        with db_connection(self.path) as db, transaction(db):
            row = db.execute("SELECT state FROM tool_approvals WHERE approval_id=?",
                             (approval_id,)).fetchone()
            if row is None or row[0] != "pending":
                raise RuntimeError("approval is not pending")
            db.execute("INSERT INTO approval_deliveries VALUES(?,?,?,?)",
                       (approval_id, destination, message_id, owner_key))

    def delivered_to(self, approval_id: str, owner_key: str) -> bool:
        with db_connection(self.path) as db:
            return db.execute("SELECT 1 FROM approval_deliveries WHERE approval_id=? AND owner_key=?",
                              (approval_id, owner_key)).fetchone() is not None

    def find_delivery(self, destination: str, message_id: str, owner_key: str) -> ApprovalRecord:
        with db_connection(self.path) as db:
            row = db.execute(
                "SELECT a.* FROM tool_approvals a JOIN approval_deliveries d USING(approval_id) "
                "WHERE d.destination=? AND d.message_id=? AND d.owner_key=?",
                (destination, message_id, owner_key),
            ).fetchone()
        if row is None:
            raise KeyError("approval card not found")
        return self._record(row)

    def claim_execution(
        self,
        approval_id: str,
        context: RequestContext,
        *,
        policy_allowed: bool,
        tool_allowed: Callable[[str], bool],
        execution_timeout: int = 3630,
    ) -> ApprovalRecord:
        if type(execution_timeout) is not int or not 1 <= execution_timeout <= 3630:
            raise ValueError("invalid approval execution timeout")
        now = int(time.time())
        key = context.principal.storage_key()
        expired = False
        invalidated = False
        with db_connection(self.path) as db, transaction(db):
            row = db.execute(
                "SELECT * FROM tool_approvals WHERE approval_id=? AND principal_key=?",
                (approval_id, key),
            ).fetchone()
            if row is None:
                raise KeyError("approval not found")
            if row["state"] != "approved":
                raise PermissionError("approval is not approved or has already been consumed")
            if int(row["expires_at"]) <= now:
                db.execute("UPDATE tool_approvals SET state='expired' WHERE approval_id=?",
                           (approval_id,))
                self._queue_transition(db, row, "expired", now, "approval_timeout")
                expired = True
            else:
                valid_revisions = (
                    row["requester"] == context.actor.storage_key()
                    and row["request_id"] == context.request_id
                    and row["session_id"] == context.session_id
                    and row["session_generation"] == context.session_generation
                    and row["assistant_id"] == context.assistant_id
                    and int(row["binding_revision"]) == context.binding_revision
                    and int(row["assistant_revision"]) == context.assistant_revision
                    and int(row["policy_revision"]) == context.policy_revision
                )
                if not valid_revisions or not policy_allowed or not tool_allowed(row["tool_name"]):
                    db.execute("UPDATE tool_approvals SET state='invalidated' WHERE approval_id=?",
                               (approval_id,))
                    self._queue_transition(db, row, "invalidated", now, "authority_changed")
                    invalidated = True
                else:
                    changed = db.execute(
                        "UPDATE tool_approvals SET state='executing',execution_deadline=? "
                        "WHERE approval_id=? AND state='approved'",
                        (now + execution_timeout, approval_id),
                    )
                    if changed.rowcount != 1:
                        raise RuntimeError("approval execution race")
                    row = db.execute("SELECT * FROM tool_approvals WHERE approval_id=?",
                                     (approval_id,)).fetchone()
        if expired:
            raise ApprovalExpired("approval expired")
        if invalidated:
            raise PermissionError("current authority no longer matches the approval")
        return self._record(row)

    def invalidate(self, approval_id: str, reason: str = "authority_changed") -> None:
        """Void an approved-but-not-claimed record so it is never shown as executable."""
        now = int(time.time())
        with db_connection(self.path) as db, transaction(db):
            row = db.execute(
                "SELECT * FROM tool_approvals WHERE approval_id=? AND state='approved'",
                (approval_id,),
            ).fetchone()
            if row is None:
                return
            db.execute("UPDATE tool_approvals SET state='invalidated',result_code=?,decided_at=? "
                       "WHERE approval_id=? AND state='approved'", (reason, now, approval_id))
            self._queue_transition(db, row, "invalidated", now, reason)

    def finish_execution(self, approval_id: str, result_code: str) -> None:
        if result_code not in {"success", "failed", "unknown"}:
            raise ValueError("invalid execution result code")
        with db_connection(self.path) as db, transaction(db):
            cursor = db.execute(
                "UPDATE tool_approvals SET state='consumed',result_code=? "
                "WHERE approval_id=? AND state='executing'",
                (result_code, approval_id),
            )
            if cursor.rowcount != 1:
                raise RuntimeError("approval execution is not in progress")
