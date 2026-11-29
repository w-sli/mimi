"""Admin workflows and race regressions; no server or network is started."""

import hashlib
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from mimi.admin import ConsoleAuth, create_admin_app
from mimi.assistant.models import AssistantConfig
from mimi.assistant.repository import AssistantRepository
from mimi.audit.trail import AuditTrail
from mimi.memory.store import AssistantMemoryStore
from mimi.models.identity import Actor, PrincipalKey
from mimi.sandbox.quota import QuotaManager, config_limits
from mimi.storage.sqlite import db_connection
from mimi.tools.approvals import ApprovalStore


@pytest.fixture
def admin(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    audit = AuditTrail(tmp_path)
    auth = ConsoleAuth(tmp_path / "console.sqlite3")
    app = create_admin_app(repository=repo, audit=audit, auth=auth, data_dir=str(tmp_path),
                           approvals=ApprovalStore(tmp_path / "approvals.sqlite3"))
    with TestClient(app) as client:
        assert client.post("/api/setup", json={"password": "temporary test password"}).status_code == 201
        token = client.post("/api/login", json={"password": "temporary test password"}).json()["token"]
        client.headers["Authorization"] = f"Bearer {token}"
        yield client, repo, audit, tmp_path


def test_browser_policy_queries_and_owner_confirmation(admin):
    client, repo, _, _ = admin
    principal = {"channel": "onebot", "bot_id": "bot", "scope": "group", "peer_id": "g1"}
    assert client.get("/api/policies/group", params=principal).json()["revision"] == 0
    assert client.get("/api/policies/personal", params={"channel": "onebot", "actor_id": "u1"}).json()["revision"] == 0
    body = {"principal": principal, "actor": {"channel": "onebot", "actor_id": "u1"}, "enabled": True}
    pending = client.put("/api/owners", json=body)
    assert pending.status_code == 409
    assert repo.owners_for(PrincipalKey(**principal)) == frozenset()
    approved = client.put("/api/owners", json={**body, "challenge_id": pending.json()["challenge_id"]})
    assert approved.status_code == 200
    assert client.get("/api/owners", params=principal).json()["actors"] == [{"channel": "onebot", "actor_id": "u1"}]
    assert client.put("/api/owners", json={**body, "enabled": False}).status_code == 200
    assert not repo.owners_for(PrincipalKey(**principal))


def test_group_policy_race_cannot_turn_a_tightening_into_unconfirmed_expansion(admin, monkeypatch):
    client, repo, _, _ = admin
    principal = {"channel": "onebot", "bot_id": "bot", "scope": "group", "peer_id": "g1"}
    original = repo.set_group_policy

    def racing_set(principal, **kwargs):
        original(principal, allowed_tools=frozenset())
        return original(principal, **kwargs)
    monkeypatch.setattr(repo, "set_group_policy", racing_set)
    result = client.put("/api/policies/group", json={**principal, "allowed_tools": ["file_read"],
                                                     "expected_revision": 0})
    assert result.status_code == 409
    assert repo.get_policy_snapshot(PrincipalKey(**principal), Actor("onebot", "u")).group.allowed_tools == frozenset()
    assert client.put("/api/policies/group", json={**principal, "allowed_tools": ["file_read"], "expected_revision": None}).status_code == 409


def test_clearing_child_overrides_checks_effective_inheritance_and_parent_changes(admin):
    client, repo, _, tmp_path = admin
    parent = repo.create_assistant("parent", AssistantConfig(tools=("shell",), daily_calls=1000,
                                                             readable_roots=(str(tmp_path / "kb"),)))
    child = repo.create_assistant("child", AssistantConfig(parent_id=parent.assistant_id,
                                                          tools=(), daily_calls=1, readable_roots=()))
    endpoint = f"/api/assistants/{child.assistant_id}"
    body = {"name": "child", "expected_revision": 1, "config": {"parent_id": parent.assistant_id}}
    challenge = client.put(endpoint, json=body)
    assert challenge.status_code == 409
    affected = challenge.json()["diff"]["affected"]
    assert affected[0]["assistant_id"] == child.assistant_id
    assert affected[0]["before"]["tools"] == [] and affected[0]["after"]["tools"] == ["shell"]
    repo.update_assistant(parent.assistant_id, name="changed", config=parent.config, expected_revision=1)
    stale = client.put(endpoint, json={**body, "challenge_id": challenge.json()["challenge_id"]})
    assert stale.status_code == 409
    second = client.put(endpoint, json=body).json()["challenge_id"]
    assert client.put(endpoint, json={**body, "challenge_id": second}).status_code == 200


def test_memory_candidate_confirmation_full_export_and_deletion(admin):
    client, repo, _, tmp_path = admin
    assistant = repo.create_assistant("A")
    other = repo.create_assistant("B")
    store = AssistantMemoryStore(tmp_path, assistant.assistant_id)
    principal = PrincipalKey("onebot", "bot", "group", "g1")
    candidate = store.propose_memory(principal=principal, actor_id=Actor("onebot", "u").storage_key(),
                                     request_id="req", content="candidate fact")
    base = f"/api/memory/{assistant.assistant_id}"
    assert client.get(base).json() == []
    assert client.get(base + "/proposals").json()[0]["proposal_id"] == candidate
    result = client.post(base + f"/proposals/{candidate}/decision", json={"accept": True})
    assert result.status_code == 200 and result.json()["accepted"]
    memory_id = result.json()["memory_id"]
    assert client.post(base + f"/proposals/{candidate}/decision", json={"accept": True}).status_code == 409
    with db_connection(store.path) as db:
        db.executemany("INSERT INTO memory_records VALUES(?,?,?,?,?,?,?,NULL,NULL)", [
            (f"export-{i}", f"fact {i}", principal.storage_key(), "actor", "req",
             hashlib.sha256(f"fact {i}".encode()).hexdigest(), int(time.time())) for i in range(1001)
        ])
    exported = client.get(base + "/export")
    assert exported.status_code == 200 and "attachment" in exported.headers["Content-Disposition"]
    assert len(exported.json()["records"]) == 1002
    assert client.get(f"/api/memory/{other.assistant_id}/export").json()["records"] == []
    assert client.delete(base + f"/{memory_id}").status_code == 204
    assert memory_id not in {item["memory_id"] for item in client.get(base + "/export").json()["records"]}
    assert client.get("/api/memory/" + "f" * 32).status_code == 404
    assert not (tmp_path / "assistants" / ("f" * 32)).exists()


async def test_quota_status_reports_execution_counts_and_limits(admin):
    client, repo, _, tmp_path = admin
    assistant = repo.create_assistant("A", AssistantConfig(daily_calls=7, max_concurrent=1))
    principal = {"channel": "onebot", "bot_id": "bot", "scope": "group", "peer_id": "g1"}
    manager = QuotaManager(tmp_path / "quotas.sqlite3")
    lease = await manager.reserve(assistant.assistant_id, PrincipalKey(**principal).storage_key(), config_limits(assistant.config))
    try:
        result = client.get(f"/api/quota/{assistant.assistant_id}", params=principal).json()
        assert result["daily_calls_used"] == 1 and result["concurrent_active"] == 1
        assert result["limits"]["daily_calls"] == 7
    finally:
        await lease.release()
    assert client.get(f"/api/quota/{assistant.assistant_id}", params=principal).json()["concurrent_active"] == 0


def test_audit_server_filters_retention_and_password_rotation(admin):
    client, _, audit, _ = admin
    principal = PrincipalKey("onebot", "bot", "group", "g1")
    audit.append_sync(principal, {"action": "tool_executed", "tool": "file_read"})
    audit.append_sync(principal, {"action": "tool_executed", "tool": "shell"})
    path = "/api/audit/onebot/bot/group/g1"
    records = client.get(path, params={"tool": "shell", "since": time.time() - 5}).json()
    assert records["verified"] and len(records["events"]) == 1
    assert records["events"][0]["event"]["tool"] == "shell"
    assert client.get(path, params={"limit": 0}).status_code == 422
    assert client.get("/api/audit/retention").json() == {"days": 30}
    assert client.put("/api/audit/retention", json={"days": 1}).status_code == 200
    assert client.put("/api/audit/retention", json={"days": True}).status_code == 422
    assert client.post("/api/audit/prune", json={"confirm": False}).status_code == 422
    assert client.post("/api/audit/prune", json={"confirm": True}).status_code == 200
    assert client.post("/api/password", json={"current": "wrong", "new": "replacement password"}).status_code == 401
    assert client.post("/api/password", json={"current": "temporary test password", "new": "replacement password"}).status_code == 204
    assert client.get("/api/assistants").status_code == 401


def test_retention_checkpoint_preserves_surviving_hashes_and_all_removed_tail(tmp_path):
    audit = AuditTrail(tmp_path)
    principal = PrincipalKey("onebot", "bot", "private", "u")
    audit.set_retention_days(1)
    with patch("mimi.audit.trail.time.time", return_value=100):
        audit.append_sync(principal, {"action": "old"})
    with patch("mimi.audit.trail.time.time", return_value=200000):
        surviving = audit.append_sync(principal, {"action": "keep"})
    assert audit.prune(now=200000) == {"removed_records": 1, "pruned_streams": 1}
    assert audit.verify(principal)
    assert audit.read(principal)[0]["hash"] == surviving
    assert audit.prune(now=500000)["removed_records"] == 1
    assert audit.read(principal) == [] and audit.verify(principal)
    audit.append_sync(principal, {"action": "new_tail"})
    assert audit.verify(principal)
    assert audit.read(principal)[0]["prev_hash"] == surviving
    path = audit._path(principal)[1]
    path.write_text(path.read_text().replace('"removed_count":2', '"removed_count":3'))
    assert audit.verify(principal) is False
    with pytest.raises(ValueError, match="invalid audit chain"):
        audit.prune(now=500000)


def test_pruning_and_multiple_audit_writers_share_a_stable_lock(tmp_path):
    principal = PrincipalKey("onebot", "bot", "group", "g")
    audit = AuditTrail(tmp_path)
    with patch("mimi.audit.trail.time.time", return_value=1):
        audit.append_sync(principal, {"action": "old"})
    def write(i):
        AuditTrail(tmp_path).append_sync(principal, {"action": "new", "actor": str(i)})
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = [pool.submit(write, i) for i in range(24)]
        futures.append(pool.submit(audit.prune))
        for future in futures:
            future.result()
    assert audit.verify(principal)
    assert len(audit.read(principal)) == 24


def test_network_switch_rejects_stale_or_missing_revision(admin):
    client, _, _, _ = admin
    first = client.get("/api/network").json()
    assert first["mode"] == "controlled" and first["revision"] == 1
    assert client.put("/api/network", json={"mode": "disabled", "expected_revision": 1}).status_code == 200
    assert client.get("/api/network").json()["revision"] == 2
    # A stale revision cannot silently overwrite a newer global switch.
    assert client.put("/api/network", json={"mode": "controlled", "expected_revision": 1}).status_code == 409
    assert client.put("/api/network", json={"mode": "controlled", "expected_revision": None}).status_code == 409
    assert client.get("/api/network").json()["mode"] == "disabled"
    challenge = client.put("/api/network", json={"mode": "controlled", "expected_revision": 2})
    assert challenge.status_code == 409
    assert client.put("/api/network", json={
        "mode": "controlled", "expected_revision": 2, "challenge_id": challenge.json()["challenge_id"],
    }).json()["mode"] == "controlled"
