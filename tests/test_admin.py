"""Console API tests use temporary storage and an in-process test client."""

import pytest
from fastapi.testclient import TestClient

from mimi.admin import ConsoleAuth, create_admin_app
from mimi.assistant.repository import AssistantRepository
from mimi.audit.trail import AuditTrail
from mimi.tools.approvals import ApprovalStore


@pytest.fixture
def client(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    auth = ConsoleAuth(tmp_path / "console.sqlite3")
    app = create_admin_app(repository=repo, audit=AuditTrail(tmp_path),
                           approvals=ApprovalStore(tmp_path / "approvals.sqlite3"),
                           auth=auth, data_dir=str(tmp_path))
    console = TestClient(app)
    yield console, repo
    console.close()


def auth_headers(console, password="correct horse battery"):
    if console.get("/api/status").json()["configured"] is False:
        assert console.post("/api/setup", json={"password": password}).status_code == 201
    token = console.post("/api/login", json={"password": password}).json()["token"]
    return {"Authorization": f"Bearer {token}"}


def bind(console, headers, principal, assistant_id, revision=0):
    """Every new route to an Assistant is an authority change and needs the initiator's
    confirmation, exactly like the other permission-expansion endpoints."""
    body = {**principal, "assistant_id": assistant_id, "expected_revision": revision}
    pending = console.put("/api/bindings", headers=headers, json=body)
    assert pending.status_code == 409
    assert pending.json()["detail"] == "permission_expansion_requires_confirmation"
    approved = console.put("/api/bindings", headers=headers,
                           json={**body, "challenge_id": pending.json()["challenge_id"]})
    assert approved.status_code == 200
    return approved.json()["revision"]


def test_no_default_password_and_authentication_is_required(client):
    console, _ = client
    assert console.get("/api/status").json() == {"configured": False}
    assert console.get("/api/assistants").status_code == 401
    assert console.post("/api/login", json={"password": "guess"}).status_code == 401
    assert console.post("/api/setup", json={"password": "short"}).status_code == 422
    headers = auth_headers(console)
    assert console.get("/api/assistants", headers=headers).json() == []
    assert console.post("/api/setup", json={"password": "another password 1"}).status_code == 409


def test_group_policy_expansion_needs_same_admin_confirmation_tightening_is_immediate(client):
    console, _ = client
    headers = auth_headers(console)
    assistant = console.post("/api/assistants", headers=headers,
                             json={"name": "A", "config": {"tools": ["echo"]}}).json()
    principal = {"channel": "onebot", "bot_id": "bot1", "scope": "group", "peer_id": "g1"}
    assert bind(console, headers, principal, assistant["assistant_id"]) == 1
    restricted = {**principal, "allowed_tools": ["echo"], "chat_enabled": True,
                  "muted": False, "expected_revision": 0}
    # Tightening from unrestricted defaults applies immediately, with no challenge.
    first = console.put("/api/policies/group", headers=headers, json=restricted)
    assert first.status_code == 200 and first.json()["allowed_tools"] == ["echo"]
    body = {**principal, "allowed_tools": None, "chat_enabled": True, "muted": False,
            "expected_revision": 1}
    denied = console.put("/api/policies/group", headers=headers, json=body)
    assert denied.status_code == 409
    assert denied.json()["detail"] == "permission_expansion_requires_confirmation"
    challenge = denied.json()["challenge_id"]
    # A fresh request without the challenge issues a new challenge; it never applies silently.
    assert console.put("/api/policies/group", headers=headers, json=body).status_code == 409
    approved = console.put("/api/policies/group", headers=headers, json={**body, "challenge_id": challenge})
    assert approved.status_code == 200 and approved.json()["allowed_tools"] is None
    # Challenges are one-shot and bound to a specific change.
    replay = console.put("/api/policies/group", headers=headers, json={**body, "challenge_id": challenge})
    assert replay.status_code == 409


def test_assistant_tool_expansion_and_network_switch_require_confirmation(client):
    console, _ = client
    headers = auth_headers(console)
    assistant = console.post("/api/assistants", headers=headers,
                             json={"name": "A", "config": {"tools": ["echo"]}}).json()
    expanded = {**assistant["config"], "tools": ["echo", "shell"]}
    response = console.put(f"/api/assistants/{assistant['assistant_id']}", headers=headers,
                           json={"name": "A", "config": expanded, "expected_revision": 1})
    assert response.status_code == 409
    challenge = response.json()["challenge_id"]
    applied = console.put(f"/api/assistants/{assistant['assistant_id']}", headers=headers,
                          json={"name": "A", "config": expanded, "expected_revision": 1,
                                "challenge_id": challenge})
    assert applied.status_code == 200 and applied.json()["config"]["tools"] == ["echo", "shell"]

    network_revision = console.get("/api/network", headers=headers).json()["revision"]
    assert console.put("/api/network", headers=headers,
                       json={"mode": "disabled",
                             "expected_revision": network_revision}).status_code == 200
    response = console.put("/api/network", headers=headers,
                           json={"mode": "controlled", "expected_revision": network_revision + 1})
    assert response.status_code == 409
    assert console.put("/api/network", headers=headers,
                       json={"mode": "controlled", "expected_revision": network_revision + 1,
                             "challenge_id": response.json()["challenge_id"]}
                       ).json()["mode"] == "controlled"
    latest = console.get("/api/network", headers=headers).json()["revision"]
    assert console.put("/api/network", headers=headers,
                       json={"mode": "direct_isolated",
                             "expected_revision": latest}).status_code == 409


def test_origin_header_is_rejected_and_migration_preview_never_writes(client):
    console, repo = client
    headers = auth_headers(console)
    assert console.get("/api/assistants", headers={**headers, "Origin": "https://evil.example"}).status_code == 403
    preview = console.post("/api/migrations/botconfig/preview", headers=headers, json={"bots": [{
        "bot_id": "1906370543", "channel": "onebot", "preset_id": "tech",
        "preset": {"name": "Tech", "persona": "p", "tools": ["echo"]},
        "groups": [{"peer_id": "8001", "members": [{"id": "m1", "tools_denied": ["echo"]}]}],
    }]})
    assert preview.status_code == 200
    data = preview.json()
    assert data["writes_performed"] is False
    assert data["bindings"][0]["assistant_legacy_id"] == "tech"
    assert data["principals"][-1]["policy_subject_only"] == {"channel": "onebot", "actor_id": "m1"}
    assert repo.list_bindings() == []


def test_console_logout_revokes_only_that_token(client):
    console, _ = client
    headers = auth_headers(console)
    token = headers["Authorization"].split()[1]
    other = console.post("/api/login", json={"password": "correct horse battery"}).json()["token"]
    assert console.post("/api/logout", headers=headers).status_code == 204
    assert console.get("/api/assistants", headers=headers).status_code == 401
    assert console.get("/api/assistants", headers={"Authorization": f"Bearer {other}"}).status_code == 200
    assert token
