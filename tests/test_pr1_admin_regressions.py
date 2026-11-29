"""PR #1 admin regressions, with temporary databases and no listening service."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Event, local

import pytest
from fastapi.testclient import TestClient

from mimi.admin import ConsoleAuth, create_admin_app
from mimi.assistant import repository as repository_module
from mimi.assistant.models import AssistantConfig
from mimi.assistant.repository import AssistantRepository
from mimi.audit.trail import AuditTrail
from mimi.models.identity import PrincipalKey
from mimi.storage.sqlite import db_connection
from mimi.tools.approvals import ApprovalStore


@pytest.fixture
def console(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    app = create_admin_app(repository=repo, audit=AuditTrail(tmp_path),
                           approvals=ApprovalStore(tmp_path / "approvals.sqlite3"),
                           auth=ConsoleAuth(tmp_path / "console.sqlite3"), data_dir=str(tmp_path))
    with TestClient(app) as client:
        password = "temporary regression password"
        assert client.post("/api/setup", json={"password": password}).status_code == 201
        token = client.post("/api/login", json={"password": password}).json()["token"]
        client.headers["Authorization"] = "Bearer " + token
        yield client, repo


PRINCIPAL = {"channel": "onebot", "bot_id": "bot1", "scope": "group", "peer_id": "group1"}


def challenge(client, body):
    response = client.put("/api/bindings", json=body)
    assert response.status_code == 409
    return response.json()["challenge_id"]


def test_unbound_binding_revision_rejects_aba_confirmation_and_allows_fresh_binding(console):
    client, repo = console
    first, second = repo.create_assistant("A"), repo.create_assistant("B")
    old = {**PRINCIPAL, "assistant_id": first.assistant_id, "expected_revision": 0}
    assert client.get("/api/bindings/state", params=PRINCIPAL).json() == {
        "assistant_id": None, "revision": 0,
    }
    old_challenge = challenge(client, old)
    newer = {**PRINCIPAL, "assistant_id": second.assistant_id, "expected_revision": 0}
    applied = client.put("/api/bindings", json={**newer, "challenge_id": challenge(client, newer)})
    assert applied.status_code == 200 and applied.json()["revision"] == 1
    assert client.request("DELETE", "/api/bindings", json={
        **PRINCIPAL, "expected_revision": 1,
    }).status_code == 204
    assert client.get("/api/bindings").json() == []
    assert client.get("/api/bindings/state", params=PRINCIPAL).json() == {
        "assistant_id": None, "revision": 2,
    }
    assert client.put("/api/bindings", json={
        **old, "challenge_id": old_challenge,
    }).status_code == 409
    principal = PrincipalKey(**PRINCIPAL)
    with pytest.raises(RuntimeError, match="revision conflict"):
        repo.bind(principal, first.assistant_id, expected_revision=0)
    assert repo.get_binding(principal) is None
    fresh = {**old, "expected_revision": 2}
    applied = client.put("/api/bindings", json={**fresh, "challenge_id": challenge(client, fresh)})
    assert applied.status_code == 200 and applied.json()["revision"] == 3


def test_binding_write_rechecks_tombstone_after_challenge_consumption(console, monkeypatch):
    client, repo = console
    first, second = repo.create_assistant("A"), repo.create_assistant("B")
    body = {**PRINCIPAL, "assistant_id": first.assistant_id, "expected_revision": 0}
    challenge_id = challenge(client, body)
    original_bind = repo.bind

    def concurrent_bind_unbind(principal, target, **kwargs):
        binding = original_bind(principal, second.assistant_id)
        repo.unbind(principal, expected_revision=binding.revision)
        return original_bind(principal, target, **kwargs)

    monkeypatch.setattr(repo, "bind", concurrent_bind_unbind)
    assert client.put("/api/bindings", json={
        **body, "challenge_id": challenge_id,
    }).status_code == 409
    assert repo.get_binding(PrincipalKey(**PRINCIPAL)) is None


def test_create_rejects_seventeenth_inheritance_level_without_blocking_other_edits(console):
    client, repo = console
    parent = None
    for depth in range(1, 17):
        response = client.post("/api/assistants", json={
            "name": f"depth{depth}", "config": {} if parent is None else {"parent_id": parent},
        })
        assert response.status_code == 201
        parent = response.json()["assistant_id"]
    assert repo.resolve_config(parent) == AssistantConfig(parent_id=response.json()["config"]["parent_id"])
    rejected = client.post("/api/assistants", json={
        "name": "depth17", "config": {"parent_id": parent},
    })
    assert rejected.status_code == 422
    assert len(repo.list_assistants()) == 16
    other = repo.create_assistant("unrelated")
    assert client.put(f"/api/assistants/{other.assistant_id}", json={
        "name": "renamed", "config": {}, "expected_revision": 1,
    }).status_code == 200


def test_unrelated_legacy_invalid_chain_does_not_block_valid_assistant_update(console):
    client, repo = console
    bad, good = repo.create_assistant("legacy orphan"), repo.create_assistant("good")
    with db_connection(repo.path) as db:
        db.execute("UPDATE assistants SET config_json=? WHERE assistant_id=?", (
            AssistantConfig(parent_id="missing-parent").to_json(), bad.assistant_id,
        ))
    response = client.put(f"/api/assistants/{good.assistant_id}", json={
        "name": "renamed", "config": {}, "expected_revision": 1,
    })
    assert response.status_code == 200
    assert repo.get_active_assistant(good.assistant_id).name == "renamed"


def test_reparenting_checks_descendant_depth_inside_repository_transaction(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    root = repo.create_assistant("root")
    parent = root
    for depth in range(2, 17):
        parent = repo.create_assistant(f"depth{depth}", AssistantConfig(parent_id=parent.assistant_id))
    other = repo.create_assistant("other")
    with pytest.raises(ValueError, match="depth exceeded"):
        repo.update_assistant(root.assistant_id, name="root", expected_revision=1,
                              config=AssistantConfig(parent_id=other.assistant_id))
    assert repo.get_active_assistant(root.assistant_id).revision == 1
    repo.resolve_config(parent.assistant_id)


def test_parent_deactivation_before_child_write_cannot_create_active_orphan(tmp_path, monkeypatch):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    parent = repo.create_assistant("parent")
    before_write, release = Event(), Event()
    thread = local()
    original_transaction = repository_module.transaction

    @contextmanager
    def paused_transaction(db, **kwargs):
        if getattr(thread, "pause", False) and kwargs.get("immediate", True):
            thread.pause = False
            before_write.set()
            assert release.wait(5)
        with original_transaction(db, **kwargs):
            yield

    monkeypatch.setattr(repository_module, "transaction", paused_transaction)

    def create_child():
        thread.pause = True
        return repo.create_assistant("child", AssistantConfig(parent_id=parent.assistant_id))

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(create_child)
        try:
            assert before_write.wait(3)
            repo.deactivate_assistant(parent.assistant_id, expected_revision=1)
        finally:
            release.set()
        with pytest.raises(KeyError):
            future.result(timeout=3)
    assert repo.list_assistants() == []


@pytest.mark.parametrize("prompt", ["x" * 20_000, "规" * 100_000, "\x01" * 100_000],
                         ids=["long-ascii", "max-unicode", "max-json-escapes"])
def test_long_accepted_configuration_can_create_and_consume_expansion_challenge(console, prompt):
    client, _ = console
    created = client.post("/api/assistants", json={
        "name": "long", "config": {"system_prompt": prompt, "tools": []},
    })
    assert created.status_code == 201
    url = "/api/assistants/" + created.json()["assistant_id"]
    change = {"name": "long", "expected_revision": 1,
              "config": {"system_prompt": prompt, "tools": ["file_read"]}}
    pending = client.put(url, json=change)
    assert pending.status_code == 409
    assert pending.json()["diff"]["affected"][0]["after"]["system_prompt"] == prompt
    applied = client.put(url, json={**change, "challenge_id": pending.json()["challenge_id"]})
    assert applied.status_code == 200
    assert applied.json()["config"]["system_prompt"] == prompt
    assert applied.json()["config"]["tools"] == ["file_read"]


def test_challenge_hash_still_binds_every_character_of_long_configuration(console):
    client, repo = console
    prompt = "x" * 20_000
    assistant = repo.create_assistant("long", AssistantConfig(system_prompt=prompt, tools=()))
    url = f"/api/assistants/{assistant.assistant_id}"
    change = {"name": "long", "expected_revision": 1,
              "config": {"system_prompt": prompt, "tools": ["file_read"]}}
    pending = client.put(url, json=change)
    assert pending.status_code == 409
    altered = {**change, "config": {**change["config"], "system_prompt": prompt[:-1] + "y"},
               "challenge_id": pending.json()["challenge_id"]}
    assert client.put(url, json=altered).status_code == 409
    assert repo.get_active_assistant(assistant.assistant_id).revision == 1
