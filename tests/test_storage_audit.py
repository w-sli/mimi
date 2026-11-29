"""Persistence regression: concurrent initialization, atomic schema and audit writers."""

import asyncio
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from mimi.audit.trail import AuditTrail
from mimi.memory.store import AssistantMemoryStore
from mimi.models.identity import PrincipalKey
from mimi.storage.sqlite import db_connection, initialize


def test_concurrent_first_initialization_is_atomic(tmp_path):
    def initialize_store(_):
        return AssistantMemoryStore(tmp_path, "a" * 32).path
    with ThreadPoolExecutor(max_workers=8) as pool:
        assert len(set(pool.map(initialize_store, range(16)))) == 1
    store = AssistantMemoryStore(tmp_path, "a" * 32)
    with db_connection(store.path) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0


def test_schema_error_rolls_back_every_table_and_version(tmp_path):
    path = tmp_path / "broken.sqlite3"
    with pytest.raises(sqlite3.OperationalError):
        initialize(path, "CREATE TABLE good (id TEXT); CREATE TABLE invalid SQL;")
    with db_connection(path) as db:
        assert db.execute("SELECT name FROM sqlite_master WHERE name='good'").fetchone() is None
        assert db.execute("PRAGMA user_version").fetchone()[0] == 0
    initialize(path, "CREATE TABLE good (id TEXT);")


async def test_multiple_instances_cannot_fork_a_principal_audit_chain(tmp_path):
    principal = PrincipalKey("onebot", "bot1", "group", "g1")
    writers = [AuditTrail(tmp_path) for _ in range(8)]
    await asyncio.gather(*(writers[i % len(writers)].append(principal, {
        "action": "concurrent_test", "actor": str(i), "status": "success",
    }) for i in range(64)))
    assert AuditTrail(tmp_path).verify(principal)
    path = writers[0]._path(principal)[1]
    lines = path.read_text().splitlines()
    assert len(lines) == 64
    assert {json.loads(line)["event"]["actor"] for line in lines} == {str(i) for i in range(64)}


async def test_incomplete_audit_tail_is_refused_instead_of_extended(tmp_path):
    principal = PrincipalKey("onebot", "bot1", "private", "user")
    trail = AuditTrail(tmp_path)
    await trail.append(principal, {"action": "first"})
    path = trail._path(principal)[1]
    with path.open("ab") as stream:
        stream.write(b'{"incomplete":')
    with pytest.raises(ValueError, match="incomplete"):
        await trail.append(principal, {"action": "second"})
