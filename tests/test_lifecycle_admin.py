"""Session administration and approval lifecycle maintenance (temporary data only)."""

from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from mimi.admin import ConsoleAuth, create_admin_app
from mimi.assistant.repository import AssistantRepository
from mimi.audit.trail import AuditTrail
from mimi.models.identity import Actor, PrincipalKey, RequestContext
from mimi.storage.sqlite import db_connection
from mimi.tools.approvals import ApprovalStore

PASSWORD = "temporary session test password"


def _context() -> RequestContext:
    return RequestContext(
        bot_id="bot01", principal=PrincipalKey("onebot", "bot01", "private", "user01"),
        actor=Actor("onebot", "user01"), assistant_id="assistant01",
        binding_revision=1, assistant_revision=1, policy_revision=1,
        session_id="main", session_generation="generation01",
    )


@pytest.fixture
def admin(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    audit = AuditTrail(tmp_path)
    app = create_admin_app(repository=repo, audit=audit,
                           approvals=ApprovalStore(tmp_path / "approvals.sqlite3"),
                           auth=ConsoleAuth(tmp_path / "console.sqlite3"),
                           data_dir=str(tmp_path))
    with TestClient(app) as client:
        assert client.post("/api/setup", json={"password": PASSWORD}).status_code == 201
        token = client.post("/api/login", json={"password": PASSWORD}).json()["token"]
        client.headers["Authorization"] = f"Bearer {token}"
        yield client, repo


def test_private_session_create_switch_clear_delete_and_export(admin):
    client, repo = admin
    assistant = repo.create_assistant("A").assistant_id
    principal = {"channel": "onebot", "bot_id": "b", "scope": "private", "peer_id": "u1"}
    base = f"/api/sessions/{assistant}"
    # The default session is created on the first real request, not by the console.
    assert client.get(base, params=principal).json() == []
    created = client.post(base, json={**principal, "operation": "create",
                                      "expected_generation": None})
    assert created.status_code == 200 and created.json()["session_id"] != "main"
    session_id = created.json()["session_id"]
    generation = created.json()["generation"]
    # Stale generations must never overwrite the session a concurrent request is using.
    stale = client.post(base, json={**principal, "operation": "switch", "session_id": "main",
                                    "expected_generation": "0" * 32})
    assert stale.status_code == 409
    listed = client.get(base, params=principal).json()
    assert [item["session_id"] for item in listed] == [session_id]
    assert listed[0]["active"] is True and listed[0]["generation"] == generation
    exported = client.get(f"{base}/{session_id}/export", params=principal)
    assert exported.status_code == 200
    assert exported.json()["messages"] == []
    assert "attachment" in exported.headers["Content-Disposition"]
    cleared = client.post(base, json={**principal, "operation": "clear",
                                      "session_id": session_id,
                                      "expected_generation": generation})
    assert cleared.status_code == 200 and cleared.json()["generation"] != generation
    second = client.post(base, json={**principal, "operation": "create",
                                     "expected_generation": cleared.json()["generation"]})
    assert second.status_code == 200
    assert client.post(base, json={**principal, "operation": "delete",
                                   "session_id": session_id,
                                   "expected_generation": second.json()["generation"]}
                       ).status_code == 200
    assert client.get(f"{base}/{session_id}/export", params=principal).status_code == 404
    # The only remaining session cannot be deleted, so a Principal always keeps a target.
    assert client.post(base, json={**principal, "operation": "delete",
                                   "session_id": second.json()["session_id"],
                                   "expected_generation": second.json()["generation"]}
                       ).status_code == 422
    assert [item["session_id"] for item in client.get(base, params=principal).json()] == [
        second.json()["session_id"]]
    # Unknown operations, missing session ids and group creation are rejected.
    assert client.post(base, json={**principal, "operation": "explode",
                                   "expected_generation": None}).status_code == 422
    assert client.post(base, json={**principal, "operation": "switch",
                                   "expected_generation": None}).status_code == 422
    group = {**principal, "scope": "group", "peer_id": "g1"}
    assert client.post(base, json={**group, "operation": "create",
                                   "expected_generation": None}).status_code == 422


def test_session_endpoints_require_auth_and_known_assistant(admin):
    client, _ = admin
    token = client.headers["Authorization"]
    del client.headers["Authorization"]
    assert client.get("/api/sessions/" + "0" * 32,
                      params={"channel": "onebot", "bot_id": "b",
                              "scope": "private", "peer_id": "u"}).status_code == 401
    client.headers["Authorization"] = token
    assert client.get("/api/sessions/" + "0" * 32,
                      params={"channel": "onebot", "bot_id": "b",
                              "scope": "private", "peer_id": "u"}).status_code == 404


def test_sweep_expires_pending_and_seals_abandoned_executions(tmp_path):
    store = ApprovalStore(tmp_path / "approvals.sqlite3", ttl_seconds=30)
    context = _context()
    expired = store.create(context, "shell", 1, {"argv": ["ls"]})
    executing = store.create(context, "shell", 1, {"argv": ["pwd"]})
    now = int(time.time())
    with db_connection(store.path) as db:
        # Simulate a card whose owner never answered, and a process that died mid-execution.
        db.execute("UPDATE tool_approvals SET expires_at=? WHERE approval_id=?",
                   (now - 1, expired.approval_id))
        db.execute("UPDATE tool_approvals SET state='executing',execution_deadline=? "
                   "WHERE approval_id=?", (now - 1, executing.approval_id))
    assert store.sweep() == 2
    assert store.get_by_id(expired.approval_id).state == "expired"
    sealed = store.get_by_id(executing.approval_id)
    assert sealed.state == "invalidated"
    assert sealed.result_code == "execution_outcome_unknown"
    with db_connection(store.path) as db:
        events = {row["event_id"]: row["payload"] for row in
                  db.execute("SELECT event_id,payload FROM approval_maintenance_events")}
    assert set(events) == {f"{expired.approval_id}:expired",
                           f"{executing.approval_id}:invalidated"}
    assert "execution_outcome_unknown" in events[f"{executing.approval_id}:invalidated"]


async def test_maintain_drains_audit_outbox_and_retries_after_failure(tmp_path):
    store = ApprovalStore(tmp_path / "approvals.sqlite3", ttl_seconds=30)
    audit = AuditTrail(tmp_path)
    record = store.create(_context(), "shell", 1, {"argv": ["ls"]})
    with db_connection(store.path) as db:
        db.execute("UPDATE tool_approvals SET expires_at=? WHERE approval_id=?",
                   (int(time.time()) - 1, record.approval_id))
    await store.maintain(audit)
    principal = PrincipalKey.from_storage_key(record.principal_key)
    events = audit.read(principal, limit=50)
    assert [item["event"]["action"] for item in events] == ["approval_expired"]
    assert events[0]["event"]["approval_id"] == record.approval_id
    # Drained records are not replayed on the next maintenance pass.
    await store.maintain(audit)
    assert len(audit.read(principal, limit=50)) == 1

    second = store.create(_context(), "shell", 1, {"argv": ["pwd"]})
    with db_connection(store.path) as db:
        db.execute("UPDATE tool_approvals SET expires_at=? WHERE approval_id=?",
                   (int(time.time()) - 1, second.approval_id))

    async def broken_append(*args, **kwargs):
        raise OSError("synthetic audit outage")

    audit.append = broken_append
    with pytest.raises(OSError):
        await store.maintain(audit)
    with db_connection(store.path) as db:
        remaining = db.execute("SELECT count(*) FROM approval_maintenance_events").fetchone()[0]
    assert remaining == 1
    del audit.append
    await store.maintain(audit)
    with db_connection(store.path) as db:
        assert db.execute("SELECT count(*) FROM approval_maintenance_events").fetchone()[0] == 0


async def test_maintenance_loop_survives_audit_failure(tmp_path):
    store = ApprovalStore(tmp_path / "approvals.sqlite3", ttl_seconds=30)
    audit = AuditTrail(tmp_path)
    record = store.create(_context(), "shell", 1, {"argv": ["ls"]})
    with db_connection(store.path) as db:
        db.execute("UPDATE tool_approvals SET expires_at=? WHERE approval_id=?",
                   (int(time.time()) - 1, record.approval_id))

    calls = {"count": 0}

    async def flaky_append(*args, **kwargs):
        calls["count"] += 1
        if calls["count"] == 1:
            raise OSError("synthetic audit outage")
        return await AuditTrail.append(audit, *args, **kwargs)

    audit.append = flaky_append
    task = __import__("asyncio").create_task(store.maintenance_loop(audit, interval=0.01))
    for _ in range(100):
        await __import__("asyncio").sleep(0.01)
        if store.get_by_id(record.approval_id).state == "expired" and calls["count"] > 1:
            break
    task.cancel()
    assert store.get_by_id(record.approval_id).state == "expired"
    assert calls["count"] >= 2
