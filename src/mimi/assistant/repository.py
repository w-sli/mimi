"""Transactional registry for assistants, chat principals, bindings and ACL policy."""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

from mimi.assistant.models import Assistant, AssistantConfig
from mimi.models.identity import Actor, PrincipalKey
from mimi.policy.models import GroupPolicy, PersonalPolicy, PolicySnapshot
from mimi.sandbox.capabilities import probe_capabilities
from mimi.storage.sqlite import db_connection, initialize, transaction

_REGISTRY_SCHEMA = """
CREATE TABLE assistants (
  assistant_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  config_json TEXT NOT NULL,
  revision INTEGER NOT NULL CHECK(revision > 0),
  active INTEGER NOT NULL CHECK(active IN (0,1)),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE principals (
  principal_key TEXT PRIMARY KEY,
  channel TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  scope TEXT NOT NULL CHECK(scope IN ('group','private')),
  peer_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE(channel, bot_id, scope, peer_id)
);
CREATE TABLE bindings (
  principal_key TEXT PRIMARY KEY REFERENCES principals(principal_key) ON DELETE CASCADE,
  assistant_id TEXT NOT NULL REFERENCES assistants(assistant_id) ON DELETE RESTRICT,
  revision INTEGER NOT NULL CHECK(revision > 0),
  updated_at INTEGER NOT NULL
);
CREATE INDEX ix_bindings_assistant ON bindings(assistant_id);
CREATE TABLE group_policies (
  principal_key TEXT PRIMARY KEY REFERENCES principals(principal_key) ON DELETE CASCADE,
  allowed_tools_json TEXT,
  chat_enabled INTEGER NOT NULL CHECK(chat_enabled IN (0,1)),
  muted INTEGER NOT NULL CHECK(muted IN (0,1)),
  revision INTEGER NOT NULL CHECK(revision > 0),
  updated_at INTEGER NOT NULL
);
CREATE TABLE personal_policies (
  actor_key TEXT PRIMARY KEY,
  denied_tools_json TEXT NOT NULL,
  chat_banned INTEGER NOT NULL CHECK(chat_banned IN (0,1)),
  tools_banned INTEGER NOT NULL DEFAULT 0 CHECK(tools_banned IN (0,1)),
  revision INTEGER NOT NULL CHECK(revision > 0),
  updated_at INTEGER NOT NULL
);
CREATE TABLE owners (
  actor_key TEXT PRIMARY KEY,
  added_at INTEGER NOT NULL
);
CREATE TABLE principal_owners (
  principal_key TEXT NOT NULL REFERENCES principals(principal_key) ON DELETE CASCADE,
  actor_key TEXT NOT NULL,
  added_at INTEGER NOT NULL,
  PRIMARY KEY(principal_key,actor_key)
);
CREATE TABLE admins (
  actor_key TEXT PRIMARY KEY,
  enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
  added_at INTEGER NOT NULL
);
CREATE TABLE runtime_settings (
  setting_key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  revision INTEGER NOT NULL CHECK(revision > 0),
  updated_at INTEGER NOT NULL
);
CREATE TABLE permission_change_challenges (
  challenge_id TEXT PRIMARY KEY,
  actor_key TEXT NOT NULL,
  before_hash TEXT NOT NULL,
  after_json TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER
);
"""


@dataclass(frozen=True, slots=True)
class Binding:
    principal: PrincipalKey
    assistant_id: str
    revision: int
    updated_at: int


@dataclass(frozen=True, slots=True)
class EffectiveAssistant:
    assistant: Assistant
    config: AssistantConfig


@dataclass(frozen=True, slots=True)
class AuthorityState:
    binding: Binding
    config: AssistantConfig
    effective_revision: int
    policy: PolicySnapshot
    owner: bool
    admin: bool
    network_mode: str


class AssistantRepository:
    """Synchronous, short-transaction registry; never stores conversation text."""

    def __init__(self, registry_path: str | Path) -> None:
        self.path = Path(registry_path)
        initialize(self.path, _REGISTRY_SCHEMA)
        self._ensure_revision_setting()

    def _ensure_revision_setting(self) -> None:
        with db_connection(self.path) as db:
            with transaction(db):
                columns = {row[1] for row in db.execute("PRAGMA table_info(personal_policies)")}
                if "tools_banned" not in columns:
                    db.execute("ALTER TABLE personal_policies ADD COLUMN tools_banned "
                               "INTEGER NOT NULL DEFAULT 0 CHECK(tools_banned IN (0,1))")
                db.execute(
                    "INSERT OR IGNORE INTO runtime_settings"
                    "(setting_key,value_json,revision,updated_at) VALUES('policy_revision','1',1,?)",
                    (int(time.time()),),
                )
                db.execute(
                    "INSERT OR IGNORE INTO runtime_settings"
                    "(setting_key,value_json,revision,updated_at) VALUES('network_mode','\"controlled\"',1,?)",
                    (int(time.time()),),
                )

    @staticmethod
    def _assistant(row) -> Assistant:
        if row is None:
            raise KeyError("Assistant not found")
        return Assistant(
            assistant_id=row["assistant_id"],
            name=row["name"],
            config=AssistantConfig.from_json(row["config_json"]),
            revision=int(row["revision"]),
            active=bool(row["active"]),
            created_at=int(row["created_at"]),
            updated_at=int(row["updated_at"]),
        )

    def create_assistant(self, name: str, config: AssistantConfig | None = None) -> Assistant:
        assistant = Assistant.create(name, config or AssistantConfig())
        with db_connection(self.path) as db:
            with transaction(db):
                # Validate the entire chain under the same writer lock as insertion.
                # A concurrent parent deactivation must not leave an active orphan.
                self._resolve_config(db, assistant.assistant_id,
                                     proposed=(assistant.assistant_id, assistant.config))
                db.execute(
                    "INSERT INTO assistants VALUES(?,?,?,?,?,?,?)",
                    (assistant.assistant_id, assistant.name, assistant.config.to_json(),
                     assistant.revision, 1, assistant.created_at, assistant.updated_at),
                )
        return assistant

    def get_active_assistant(self, assistant_id: str) -> Assistant:
        with db_connection(self.path) as db:
            row = db.execute(
                "SELECT * FROM assistants WHERE assistant_id=? AND active=1", (assistant_id,)
            ).fetchone()
        if row is None:
            raise KeyError("Assistant not found or inactive")
        return self._assistant(row)

    def list_assistants(self, *, active_only: bool = True) -> list[Assistant]:
        query = "SELECT * FROM assistants"
        if active_only:
            query += " WHERE active=1"
        query += " ORDER BY created_at, assistant_id"
        with db_connection(self.path) as db:
            rows = db.execute(query).fetchall()
        return [self._assistant(row) for row in rows]

    @staticmethod
    def _configuration_fingerprint(db) -> str:
        rows = db.execute("SELECT assistant_id,revision,active FROM assistants ORDER BY assistant_id").fetchall()
        return hashlib.sha256(json.dumps([tuple(row) for row in rows]).encode()).hexdigest()

    def configuration_fingerprint(self) -> str:
        with db_connection(self.path) as db:
            return self._configuration_fingerprint(db)

    def update_assistant(
        self,
        assistant_id: str,
        *,
        name: str,
        config: AssistantConfig,
        expected_revision: int,
        expected_configuration_fingerprint: str | None = None,
    ) -> Assistant:
        current = self.get_active_assistant(assistant_id)
        if type(expected_revision) is not int or current.revision != expected_revision:
            raise RuntimeError("Assistant revision conflict")
        name = name.strip() if isinstance(name, str) else ""
        if not name or len(name) > 160:
            raise ValueError("Assistant name is required (max 160 characters)")
        now = int(time.time())
        with db_connection(self.path) as db:
            with transaction(db):
                if (expected_configuration_fingerprint is not None
                        and self._configuration_fingerprint(db) != expected_configuration_fingerprint):
                    raise RuntimeError("inherited configuration changed during confirmation")
                # A parent edit can also push an existing descendant past the depth
                # limit; unrelated legacy configurations do not block this edit.
                for affected_id in {assistant_id, *self._active_descendants(db, assistant_id)}:
                    self._resolve_config(db, affected_id, proposed=(assistant_id, config))
                changed = db.execute(
                    "UPDATE assistants SET name=?,config_json=?,revision=revision+1,updated_at=? "
                    "WHERE assistant_id=? AND revision=? AND active=1",
                    (name, config.to_json(), now, assistant_id, expected_revision),
                ).rowcount
                if changed != 1:
                    raise RuntimeError("Assistant revision conflict")
        return self.get_active_assistant(assistant_id)

    @staticmethod
    def _active_descendants(db, assistant_id: str) -> set[str]:
        children: dict[str, list[str]] = {}
        for row in db.execute("SELECT assistant_id,config_json FROM assistants WHERE active=1"):
            parent = json.loads(row["config_json"]).get("parent_id")
            if isinstance(parent, str):
                children.setdefault(parent, []).append(row["assistant_id"])
        found: set[str] = set()
        pending = list(children.get(assistant_id, ()))
        while pending:
            current = pending.pop()
            if current in found:
                continue
            found.add(current)
            pending.extend(children.get(current, ()))
        return found

    def deactivate_assistant(self, assistant_id: str, *, expected_revision: int) -> None:
        with db_connection(self.path) as db:
            with transaction(db):
                row = db.execute(
                    "SELECT revision FROM assistants WHERE assistant_id=? AND active=1",
                    (assistant_id,),
                ).fetchone()
                if row is None or row["revision"] != expected_revision:
                    raise RuntimeError("Assistant revision conflict")
                if db.execute(
                    "SELECT 1 FROM bindings WHERE assistant_id=? LIMIT 1", (assistant_id,)
                ).fetchone():
                    raise ValueError("Assistant is still bound to a Principal")
                # Active descendants resolve their parent at request time; deactivating a
                # parent would make every descendant request fail closed.
                descendants = self._active_descendants(db, assistant_id)
                if descendants:
                    raise ValueError(
                        f"Assistant still has active descendant assistants: {sorted(descendants)}")
                db.execute(
                    "UPDATE assistants SET active=0,revision=revision+1,updated_at=? "
                    "WHERE assistant_id=?",
                    (int(time.time()), assistant_id),
                )

    def active_descendants(self, assistant_id: str) -> set[str]:
        with db_connection(self.path) as db:
            return self._active_descendants(db, assistant_id)

    def resolve_config(
        self,
        assistant_id: str,
        *,
        proposed: tuple[str, AssistantConfig] | None = None,
        max_depth: int = 16,
    ) -> AssistantConfig:
        """Resolve field inheritance from one consistent registry snapshot."""
        with db_connection(self.path) as db, transaction(db, immediate=False):
            return self._resolve_config(db, assistant_id, proposed=proposed, max_depth=max_depth)

    @classmethod
    def _resolve_config(cls, db, assistant_id: str, *,
                        proposed: tuple[str, AssistantConfig] | None = None,
                        max_depth: int = 16) -> AssistantConfig:
        visiting: set[str] = set()
        cache: dict[str, AssistantConfig] = {}

        def resolve(current_id: str, depth: int) -> AssistantConfig:
            if depth > max_depth:
                raise ValueError("Assistant inheritance depth exceeded")
            if current_id in visiting:
                raise ValueError("Assistant inheritance cycle")
            if current_id in cache:
                return cache[current_id]
            if proposed is not None and current_id == proposed[0]:
                item = Assistant(current_id, "proposed", proposed[1], 1, True, 0, 0)
            else:
                item = cls._assistant(db.execute(
                    "SELECT * FROM assistants WHERE assistant_id=? AND active=1", (current_id,),
                ).fetchone())
            visiting.add(current_id)
            if item.config.parent_id:
                parent = resolve(item.config.parent_id, depth + 1)
                effective = parent.overlay(item.config)
            else:
                effective = item.config
            visiting.remove(current_id)
            cache[current_id] = effective
            return effective

        return resolve(assistant_id, 1)

    def bind(self, principal: PrincipalKey, assistant_id: str, *,
             expected_revision: int | None = None,
             expected_configuration_fingerprint: str | None = None) -> Binding:
        self.get_active_assistant(assistant_id)
        key = principal.storage_key()
        now = int(time.time())
        with db_connection(self.path) as db:
            with transaction(db):
                db.execute(
                    "INSERT OR IGNORE INTO principals VALUES(?,?,?,?,?,?)",
                    (key, principal.channel, principal.bot_id, principal.scope,
                     principal.peer_id, now),
                )
                old_revision = self._binding_revision(db, key)
                if expected_revision is not None and old_revision != expected_revision:
                    raise RuntimeError("Binding revision conflict")
                if (expected_configuration_fingerprint is not None
                        and self._configuration_fingerprint(db) != expected_configuration_fingerprint):
                    raise RuntimeError("Assistant configuration changed during binding confirmation")
                if not db.execute("SELECT 1 FROM assistants WHERE assistant_id=? AND active=1",
                                  (assistant_id,)).fetchone():
                    raise KeyError("Assistant is inactive")
                revision_key = "binding:" + key
                revision = old_revision + 1
                db.execute("INSERT INTO runtime_settings VALUES(?,'0',?,?) ON CONFLICT(setting_key) "
                           "DO UPDATE SET revision=excluded.revision,updated_at=excluded.updated_at",
                           (revision_key, revision, now))
                db.execute(
                    "INSERT INTO bindings(principal_key,assistant_id,revision,updated_at) "
                    "VALUES(?,?,?,?) ON CONFLICT(principal_key) DO UPDATE SET "
                    "assistant_id=excluded.assistant_id,revision=excluded.revision,"
                    "updated_at=excluded.updated_at",
                    (key, assistant_id, revision, now),
                )
        return Binding(principal, assistant_id, revision, now)

    def unbind(self, principal: PrincipalKey, *, expected_revision: int) -> None:
        with db_connection(self.path) as db:
            with transaction(db):
                changed = db.execute(
                    "DELETE FROM bindings WHERE principal_key=? AND revision=?",
                    (principal.storage_key(), expected_revision),
                ).rowcount
                if changed != 1:
                    raise RuntimeError("Binding revision conflict")
                db.execute(
                    "INSERT INTO runtime_settings VALUES(?,'0',?,?) ON CONFLICT(setting_key) "
                    "DO UPDATE SET revision=MAX(revision,excluded.revision),updated_at=excluded.updated_at",
                    ("binding:" + principal.storage_key(), expected_revision + 1, int(time.time())),
                )
                db.execute(
                    "UPDATE runtime_settings SET value_json=CAST(CAST(value_json AS INTEGER)+1 AS TEXT),"
                    "revision=revision+1,updated_at=? WHERE setting_key='policy_revision'",
                    (int(time.time()),),
                )

    @staticmethod
    def _binding_revision(db, key: str) -> int:
        row = db.execute(
            "SELECT MAX(revision) FROM (SELECT revision FROM bindings WHERE principal_key=? "
            "UNION ALL SELECT revision FROM runtime_settings WHERE setting_key=?)",
            (key, "binding:" + key),
        ).fetchone()
        return int(row[0] or 0)

    def get_binding_state(self, principal: PrincipalKey) -> tuple[Binding | None, int]:
        """Include the monotonic tombstone revision when a route has been removed."""
        key = principal.storage_key()
        with db_connection(self.path) as db, transaction(db, immediate=False):
            row = db.execute(
                "SELECT assistant_id,revision,updated_at FROM bindings WHERE principal_key=?", (key,),
            ).fetchone()
            revision = self._binding_revision(db, key)
        binding = (Binding(principal, row["assistant_id"], int(row["revision"]), int(row["updated_at"]))
                   if row else None)
        return binding, revision

    def get_binding(self, principal: PrincipalKey) -> Binding | None:
        with db_connection(self.path) as db:
            row = db.execute(
                "SELECT assistant_id,revision,updated_at FROM bindings WHERE principal_key=?",
                (principal.storage_key(),),
            ).fetchone()
        if row is None:
            return None
        return Binding(principal, row["assistant_id"], int(row["revision"]), int(row["updated_at"]))

    def list_bindings(self, *, assistant_id: str | None = None) -> list[Binding]:
        query = "SELECT p.*,b.assistant_id,b.revision,b.updated_at FROM bindings b " \
                "JOIN principals p ON p.principal_key=b.principal_key"
        args: tuple[str, ...] = ()
        if assistant_id is not None:
            query += " WHERE b.assistant_id=?"
            args = (assistant_id,)
        query += " ORDER BY p.channel,p.bot_id,p.scope,p.peer_id"
        with db_connection(self.path) as db:
            rows = db.execute(query, args).fetchall()
        return [
            Binding(
                PrincipalKey(row["channel"], row["bot_id"], row["scope"], row["peer_id"]),
                row["assistant_id"], int(row["revision"]), int(row["updated_at"]),
            )
            for row in rows
        ]

    def set_group_policy(
        self,
        principal: PrincipalKey,
        *,
        allowed_tools: frozenset[str] | None,
        chat_enabled: bool = True,
        muted: bool = False,
        expected_revision: int | None = None,
    ) -> GroupPolicy:
        if principal.scope != "group":
            raise ValueError("group policy requires a group Principal")
        new = GroupPolicy(allowed_tools, chat_enabled, muted, 1)
        key = principal.storage_key()
        encoded = None if allowed_tools is None else json.dumps(sorted(allowed_tools))
        now = int(time.time())
        with db_connection(self.path) as db:
            with transaction(db):
                db.execute(
                    "INSERT OR IGNORE INTO principals VALUES(?,?,?,?,?,?)",
                    (key, principal.channel, principal.bot_id, principal.scope, principal.peer_id, now),
                )
                row = db.execute(
                    "SELECT revision FROM group_policies WHERE principal_key=?", (key,)
                ).fetchone()
                old_revision = int(row["revision"]) if row else 0
                if expected_revision is not None and old_revision != expected_revision:
                    raise RuntimeError("group policy revision conflict")
                revision = old_revision + 1
                db.execute(
                    "INSERT INTO group_policies(principal_key,allowed_tools_json,chat_enabled,muted,revision,updated_at) "
                    "VALUES(?,?,?,?,?,?) ON CONFLICT(principal_key) DO UPDATE SET "
                    "allowed_tools_json=excluded.allowed_tools_json,"
                    "chat_enabled=excluded.chat_enabled,muted=excluded.muted,"
                    "revision=excluded.revision,updated_at=excluded.updated_at",
                    (key, encoded, int(chat_enabled), int(muted), revision, now),
                )
                self._bump_policy_revision(db, now)
        return GroupPolicy(new.allowed_tools, new.chat_enabled, new.muted, revision)

    def set_personal_policy(
        self,
        actor: Actor,
        *,
        denied_tools: frozenset[str],
        chat_banned: bool = False,
        tools_banned: bool | None = None,
        expected_revision: int | None = None,
    ) -> PersonalPolicy:
        if tools_banned is not None and type(tools_banned) is not bool:
            raise ValueError("tools_banned must be a boolean or None")
        key = actor.storage_key()
        now = int(time.time())
        with db_connection(self.path) as db:
            with transaction(db):
                row = db.execute(
                    "SELECT revision,tools_banned FROM personal_policies WHERE actor_key=?", (key,)
                ).fetchone()
                old_revision = int(row["revision"]) if row else 0
                if expected_revision is not None and old_revision != expected_revision:
                    raise RuntimeError("personal policy revision conflict")
                if tools_banned is None:
                    # Omitting the flag must never silently lift an existing blanket ban.
                    tools_banned = bool(row["tools_banned"]) if row else False
                revision = old_revision + 1
                db.execute(
                    "INSERT INTO personal_policies"
                    "(actor_key,denied_tools_json,chat_banned,tools_banned,revision,updated_at) "
                    "VALUES(?,?,?,?,?,?) ON CONFLICT(actor_key) DO UPDATE SET "
                    "denied_tools_json=excluded.denied_tools_json,"
                    "chat_banned=excluded.chat_banned,tools_banned=excluded.tools_banned,"
                    "revision=excluded.revision,updated_at=excluded.updated_at",
                    (key, json.dumps(sorted(denied_tools)), int(chat_banned), int(tools_banned),
                     revision, now),
                )
                self._bump_policy_revision(db, now)
        return PersonalPolicy(denied_tools, chat_banned, revision,
                              tools_banned=bool(tools_banned))

    @staticmethod
    def _bump_policy_revision(db, now: int) -> None:
        db.execute(
            "UPDATE runtime_settings SET value_json=CAST(CAST(value_json AS INTEGER)+1 AS TEXT),"
            "revision=revision+1,updated_at=? WHERE setting_key='policy_revision'",
            (now,),
        )

    @staticmethod
    def _bump_subject_revision(db, key: str, now: int) -> None:
        db.execute(
            "INSERT INTO runtime_settings VALUES(?,'0',1,?) ON CONFLICT(setting_key) "
            "DO UPDATE SET revision=revision+1,updated_at=excluded.updated_at", (key, now),
        )

    def get_policy_snapshot(self, principal: PrincipalKey, actor: Actor) -> PolicySnapshot:
        group = GroupPolicy()
        if principal.scope == "group":
            with db_connection(self.path) as db:
                row = db.execute(
                    "SELECT * FROM group_policies WHERE principal_key=?",
                    (principal.storage_key(),),
                ).fetchone()
                personal = db.execute(
                    "SELECT * FROM personal_policies WHERE actor_key=?",
                    (actor.storage_key(),),
                ).fetchone()
                rev = db.execute(
                    "SELECT revision FROM runtime_settings WHERE setting_key='policy_revision'"
                ).fetchone()
        else:
            with db_connection(self.path) as db:
                personal = db.execute(
                    "SELECT * FROM personal_policies WHERE actor_key=?",
                    (actor.storage_key(),),
                ).fetchone()
                rev = db.execute(
                    "SELECT revision FROM runtime_settings WHERE setting_key='policy_revision'"
                ).fetchone()
            row = None
        if row is not None:
            group = GroupPolicy(
                None if row["allowed_tools_json"] is None else frozenset(json.loads(row["allowed_tools_json"])),
                bool(row["chat_enabled"]), bool(row["muted"]), int(row["revision"]),
            )
        personal_policy = PersonalPolicy()
        if personal is not None:
            personal_policy = PersonalPolicy(
                frozenset(json.loads(personal["denied_tools_json"])),
                bool(personal["chat_banned"]), int(personal["revision"]),
                tools_banned=bool(personal["tools_banned"]),
            )
        return PolicySnapshot(group, personal_policy, int(rev["revision"]) if rev else 1)

    def global_policy_revision(self) -> int:
        with db_connection(self.path) as db:
            row = db.execute(
                "SELECT revision FROM runtime_settings WHERE setting_key='policy_revision'"
            ).fetchone()
        return int(row["revision"]) if row else 1

    def global_owners(self) -> frozenset[Actor]:
        with db_connection(self.path) as db:
            rows = db.execute("SELECT actor_key FROM owners").fetchall()
        return frozenset(Actor(*json.loads(row["actor_key"])) for row in rows)

    def set_owner(self, actor: Actor, *, enabled: bool,
                  expected_policy_revision: int | None = None) -> None:
        now = int(time.time())
        with db_connection(self.path) as db:
            with transaction(db):
                if expected_policy_revision is not None:
                    revision = db.execute(
                        "SELECT revision FROM runtime_settings WHERE setting_key='policy_revision'"
                    ).fetchone()[0]
                    if revision != expected_policy_revision:
                        raise RuntimeError("global owner revision conflict")
                if enabled:
                    db.execute(
                        "INSERT OR IGNORE INTO owners(actor_key,added_at) VALUES(?,?)",
                        (actor.storage_key(), now),
                    )
                else:
                    db.execute("DELETE FROM owners WHERE actor_key=?", (actor.storage_key(),))
                self._bump_subject_revision(db, "owner:" + actor.storage_key(), now)
                self._bump_policy_revision(db, now)

    def is_owner(self, actor: Actor) -> bool:
        with db_connection(self.path) as db:
            return db.execute(
                "SELECT 1 FROM owners WHERE actor_key=?", (actor.storage_key(),)
            ).fetchone() is not None

    def set_principal_owner(
        self, principal: PrincipalKey, actor: Actor, *, enabled: bool,
        expected_policy_revision: int | None = None,
    ) -> None:
        if principal.channel != actor.channel:
            raise ValueError("Principal owner channel mismatch")
        now = int(time.time())
        principal_key = principal.storage_key()
        actor_key = actor.storage_key()
        with db_connection(self.path) as db:
            with transaction(db):
                revision = db.execute(
                    "SELECT revision FROM runtime_settings WHERE setting_key='policy_revision'"
                ).fetchone()[0]
                if expected_policy_revision is not None and revision != expected_policy_revision:
                    raise RuntimeError("owner policy revision conflict")
                db.execute(
                    "INSERT OR IGNORE INTO principals VALUES(?,?,?,?,?,?)",
                    (principal_key, principal.channel, principal.bot_id, principal.scope,
                     principal.peer_id, now),
                )
                if enabled:
                    db.execute(
                        "INSERT OR IGNORE INTO principal_owners VALUES(?,?,?)",
                        (principal_key, actor_key, now),
                    )
                else:
                    if db.execute("SELECT 1 FROM owners WHERE actor_key=?", (actor_key,)).fetchone():
                        raise ValueError("global owners cannot be removed from a single Principal")
                    db.execute(
                        "DELETE FROM principal_owners WHERE principal_key=? AND actor_key=?",
                        (principal_key, actor_key),
                    )
                self._bump_subject_revision(db, "principal_owners:" + principal_key, now)
                self._bump_subject_revision(
                    db, "principal_owner:" + principal_key + ":" + actor_key, now)
                self._bump_policy_revision(db, now)

    def principal_owners(self, principal: PrincipalKey) -> frozenset[Actor]:
        with db_connection(self.path) as db:
            rows = db.execute(
                "SELECT actor_key FROM principal_owners WHERE principal_key=?",
                (principal.storage_key(),),
            ).fetchall()
        result = set()
        for row in rows:
            channel, actor_id = json.loads(row["actor_key"])
            result.add(Actor(channel, actor_id))
        return frozenset(result)

    def set_admin(self, actor: Actor, *, enabled: bool) -> None:
        now = int(time.time())
        with db_connection(self.path) as db:
            with transaction(db):
                if enabled:
                    db.execute(
                        "INSERT INTO admins VALUES(?,?,?) ON CONFLICT(actor_key) "
                        "DO UPDATE SET enabled=1",
                        (actor.storage_key(), 1, now),
                    )
                else:
                    db.execute("UPDATE admins SET enabled=0 WHERE actor_key=?", (actor.storage_key(),))
                self._bump_subject_revision(db, "admin:" + actor.storage_key(), now)
                self._bump_policy_revision(db, now)

    def is_admin(self, actor: Actor) -> bool:
        with db_connection(self.path) as db:
            row = db.execute(
                "SELECT enabled FROM admins WHERE actor_key=?", (actor.storage_key(),)
            ).fetchone()
        return bool(row and row["enabled"])

    def get_network_mode(self) -> tuple[str, int]:
        with db_connection(self.path) as db:
            row = db.execute(
                "SELECT value_json,revision FROM runtime_settings WHERE setting_key='network_mode'"
            ).fetchone()
        if row is None:
            return "controlled", 1
        mode = json.loads(row["value_json"])
        if mode not in {"disabled", "controlled", "direct_isolated"}:
            raise RuntimeError("invalid stored network mode")
        return mode, int(row["revision"])

    def policy_revision_for_group(self, principal: PrincipalKey) -> int:
        if principal.scope != "group":
            raise ValueError("group policy requires a group Principal")
        with db_connection(self.path) as db:
            row = db.execute(
                "SELECT revision FROM group_policies WHERE principal_key=?",
                (principal.storage_key(),),
            ).fetchone()
        return int(row["revision"]) if row else 0

    def policy_revision_for_actor(self, actor: Actor) -> int:
        with db_connection(self.path) as db:
            row = db.execute(
                "SELECT revision FROM personal_policies WHERE actor_key=?",
                (actor.storage_key(),),
            ).fetchone()
        return int(row["revision"]) if row else 0

    def create_permission_challenge(
        self, actor: Actor, change: dict, *, before_hash: str, ttl_seconds: int = 300,
    ) -> str:
        if not self.is_admin(actor):
            raise PermissionError("administrator access required")
        if type(ttl_seconds) is not int or not 30 <= ttl_seconds <= 600:
            raise ValueError("challenge ttl outside allowed range")
        encoded = json.dumps(change, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":"), allow_nan=False)
        if len(encoded) > 16_384 or len(before_hash) != 64:
            raise ValueError("invalid permission change payload")
        challenge_id = secrets.token_urlsafe(18)
        now = int(time.time())
        with db_connection(self.path) as db, transaction(db):
            db.execute(
                "INSERT INTO permission_change_challenges "
                "(challenge_id,actor_key,before_hash,after_json,expires_at,consumed_at) "
                "VALUES(?,?,?,?,?,NULL)",
                (challenge_id, actor.storage_key(), before_hash, encoded, now + ttl_seconds),
            )
        return challenge_id

    def consume_permission_challenge(self, actor: Actor, challenge_id: str) -> dict:
        now = int(time.time())
        expired = False
        with db_connection(self.path) as db, transaction(db):
            admin = db.execute(
                "SELECT enabled FROM admins WHERE actor_key=?", (actor.storage_key(),),
            ).fetchone()
            if admin is None or not admin["enabled"]:
                raise PermissionError("administrator access required")
            row = db.execute(
                "SELECT * FROM permission_change_challenges WHERE challenge_id=? AND actor_key=?",
                (challenge_id, actor.storage_key()),
            ).fetchone()
            if row is None:
                raise KeyError("permission challenge not found")
            if row["consumed_at"] is not None:
                raise RuntimeError("permission challenge already used")
            if int(row["expires_at"]) <= now:
                db.execute(
                    "UPDATE permission_change_challenges SET consumed_at=? WHERE challenge_id=?",
                    (now, challenge_id),
                )
                expired = True
            else:
                db.execute(
                    "UPDATE permission_change_challenges SET consumed_at=? "
                    "WHERE challenge_id=? AND consumed_at IS NULL",
                    (now, challenge_id),
                )
                payload = json.loads(row["after_json"])
        if expired:
            raise TimeoutError("permission challenge expired")
        return payload

    def owners_for(self, principal: PrincipalKey) -> frozenset[Actor]:
        with db_connection(self.path) as db:
            rows = db.execute(
                "SELECT actor_key FROM owners UNION SELECT actor_key FROM principal_owners "
                "WHERE principal_key=?", (principal.storage_key(),),
            ).fetchall()
        return frozenset(Actor(*json.loads(row[0])) for row in rows
                         if json.loads(row[0])[0] == principal.channel)

    def resolve_authority(self, principal: PrincipalKey, actor: Actor) -> AuthorityState:
        """Read binding, inheritance and policy from a single consistent SQL snapshot."""
        if principal.channel != actor.channel:
            raise ValueError("actor channel mismatch")
        key, actor_key = principal.storage_key(), actor.storage_key()
        with db_connection(self.path) as db, transaction(db, immediate=False):
            bound = db.execute("SELECT * FROM bindings WHERE principal_key=?", (key,)).fetchone()
            if bound is None:
                raise KeyError("Principal has no Assistant binding")
            binding = Binding(principal, bound["assistant_id"], bound["revision"], bound["updated_at"])
            chain = []
            seen = set()
            current = binding.assistant_id
            while current is not None:
                if current in seen or len(chain) >= 16:
                    raise ValueError("Assistant inheritance cycle or depth exceeded")
                seen.add(current)
                row = db.execute("SELECT * FROM assistants WHERE assistant_id=? AND active=1",
                                 (current,)).fetchone()
                item = self._assistant(row)
                chain.append(item)
                current = item.config.parent_id
            config = chain[-1].config
            for item in reversed(chain[:-1]):
                config = config.overlay(item.config)
            # Parent changes invalidate captured requests/approvals even when child revision is stable.
            revision_json = json.dumps([(a.assistant_id, a.revision) for a in chain])
            effective_revision = int(hashlib.sha256(revision_json.encode()).hexdigest()[:15], 16) + 1
            group_row = db.execute("SELECT * FROM group_policies WHERE principal_key=?",
                                   (key,)).fetchone() if principal.scope == "group" else None
            group = GroupPolicy() if group_row is None else GroupPolicy(
                None if group_row["allowed_tools_json"] is None
                else frozenset(json.loads(group_row["allowed_tools_json"])),
                bool(group_row["chat_enabled"]), bool(group_row["muted"]), group_row["revision"],
            )
            person_row = db.execute("SELECT * FROM personal_policies WHERE actor_key=?",
                                    (actor_key,)).fetchone()
            personal = PersonalPolicy() if person_row is None else PersonalPolicy(
                frozenset(json.loads(person_row["denied_tools_json"])),
                bool(person_row["chat_banned"]), person_row["revision"],
                tools_banned=bool(person_row["tools_banned"]),
            )
            network_row = db.execute(
                "SELECT value_json,revision FROM runtime_settings WHERE setting_key='network_mode'",
            ).fetchone()
            network = network_row["value_json"]
            # Only policy subjects relevant to THIS request may invalidate it. In particular,
            # restricting member A must not interrupt member B's history, tools or approval.
            # Only THIS actor's ownership may invalidate the request; another member's
            # owner grant must not interrupt unrelated in-flight work.
            scoped_keys = ("owner:" + actor_key,
                           "principal_owner:" + key + ":" + actor_key,
                           "admin:" + actor_key)
            scoped_revisions = [
                db.execute("SELECT revision FROM runtime_settings WHERE setting_key=?", (item,)).fetchone()
                for item in scoped_keys
            ]
            version_parts = [
                int(group_row["revision"]) if group_row else 0,
                int(person_row["revision"]) if person_row else 0,
                int(network_row["revision"]),
                *[int(item[0]) if item else 0 for item in scoped_revisions],
            ]
            policy_revision = int(hashlib.sha256(json.dumps(version_parts).encode()).hexdigest()[:15], 16) + 1
            owner = db.execute(
                "SELECT 1 FROM owners WHERE actor_key=? UNION SELECT 1 FROM principal_owners "
                "WHERE principal_key=? AND actor_key=?", (actor_key, key, actor_key),
            ).fetchone() is not None
            admin = db.execute("SELECT 1 FROM admins WHERE actor_key=? AND enabled=1",
                               (actor_key,)).fetchone() is not None
        return AuthorityState(binding, config, effective_revision,
                              PolicySnapshot(group, personal, policy_revision), owner, admin,
                              json.loads(network))

    def set_network_mode(self, mode: str, *, can_direct_isolate: bool,
                         expected_revision: int | None = None) -> int:
        if mode not in {"disabled", "controlled", "direct_isolated"}:
            raise ValueError("unknown network mode")
        if mode == "direct_isolated":
            capabilities = probe_capabilities()
            if not can_direct_isolate or not capabilities.direct_isolated_network:
                raise RuntimeError("host cannot enforce direct network isolation")
        now = int(time.time())
        with db_connection(self.path) as db:
            with transaction(db):
                revision = db.execute(
                    "SELECT revision FROM runtime_settings WHERE setting_key='network_mode'"
                ).fetchone()[0]
                if expected_revision is not None and revision != expected_revision:
                    raise RuntimeError("network mode revision conflict")
                db.execute(
                    "UPDATE runtime_settings SET value_json=?,revision=revision+1,updated_at=? "
                    "WHERE setting_key='network_mode'",
                    (json.dumps(mode), now),
                )
                self._bump_policy_revision(db, now)
                row = db.execute(
                    "SELECT revision FROM runtime_settings WHERE setting_key='network_mode'"
                ).fetchone()
        return int(row["revision"])
