"""FR-5.2: disabling every tool is independent of chat and future tool names."""

from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from mimi.admin import ConsoleAuth, create_admin_app
from mimi.assistant.models import AssistantConfig
from mimi.assistant.repository import _REGISTRY_SCHEMA, AssistantRepository
from mimi.audit.trail import AuditTrail
from mimi.memory.store import AssistantMemoryStore
from mimi.models.identity import Actor, PrincipalKey
from mimi.pipeline import RequestAuthorizer
from mimi.policy.models import GroupPolicy, PersonalPolicy, PolicySnapshot, decide
from mimi.storage.sqlite import db_connection, initialize
from mimi.tools.approvals import ApprovalStore


@pytest.mark.parametrize("owner", [False, True])
@pytest.mark.parametrize("chat_banned", [False, True])
def test_personal_tool_ban_is_independent_of_chat_and_respects_owner_boundary(owner, chat_banned):
    policy = PolicySnapshot(GroupPolicy(), PersonalPolicy(
        tools_banned=True, chat_banned=chat_banned), 1)
    result = decide(assistant_tools=frozenset({"echo", "future_tool"}),
                    runtime_tools=frozenset({"echo", "runtime_only", "future_tool"}),
                    policy=policy, owner=owner)
    assert result.allowed_tools == (frozenset({"echo", "future_tool"}) if owner else frozenset())
    assert result.chat_allowed == (owner or not chat_banned)
    assert result.silent == (chat_banned and not owner)


@pytest.mark.parametrize("value", [None, 0, 1, "true", [], {}])
def test_personal_tool_ban_requires_a_boolean(value):
    with pytest.raises(ValueError, match="boolean"):
        PersonalPolicy(tools_banned=value)


async def test_tool_ban_covers_all_bindings_and_future_tools_without_affecting_other_members(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    assistant = repo.create_assistant("A", AssistantConfig(tools=("echo",)))
    other = repo.create_assistant("B", AssistantConfig(tools=("new_tool",)))
    principals = [PrincipalKey("onebot", "bot", "group", "g1"),
                  PrincipalKey("onebot", "bot", "group", "g2"),
                  PrincipalKey("onebot", "bot", "private", "limited")]
    for principal, assistant_id in zip(principals, [assistant.assistant_id, other.assistant_id,
                                                   assistant.assistant_id], strict=True):
        repo.bind(principal, assistant_id)
    authorizer = RequestAuthorizer(repo, lambda aid: AssistantMemoryStore(tmp_path, aid),
                                   lambda state: frozenset(state.config.tools or ()))
    member = Actor("onebot", "other")
    limited = Actor("onebot", "limited")
    unaffected = await authorizer.capture(principals[0], member)
    revoked = await authorizer.capture(principals[0], limited)
    repo.set_personal_policy(limited, denied_tools=frozenset(), tools_banned=True)
    for principal in principals:
        captured = await authorizer.capture(principal, limited)
        assert captured.decision.chat_allowed
        assert captured.decision.allowed_tools == frozenset()
    assert (await authorizer.ensure_current(unaffected.context)).allowed_tools == frozenset({"echo"})
    with pytest.raises(PermissionError):
        await authorizer.ensure_current(revoked.context)
    repo.update_assistant(assistant.assistant_id, name="A", expected_revision=assistant.revision,
                          config=AssistantConfig(tools=("echo", "future_tool")))
    assert not (await authorizer.capture(principals[0], limited)).decision.allowed_tools
    assert (await authorizer.capture(principals[0], member)).decision.allowed_tools == frozenset(
        {"echo", "future_tool"})
    repo.set_owner(limited, enabled=True)
    assert (await authorizer.capture(principals[1], limited)).decision.allowed_tools == frozenset(
        {"new_tool"})


def test_legacy_personal_policy_schema_upgrades_once_without_changing_old_restrictions(tmp_path):
    path = tmp_path / "registry.sqlite3"
    column = "  tools_banned INTEGER NOT NULL DEFAULT 0 CHECK(tools_banned IN (0,1)),\n"
    assert column in _REGISTRY_SCHEMA
    initialize(path, _REGISTRY_SCHEMA.replace(column, ""))
    actor = Actor("onebot", "limited")
    with db_connection(path) as db:
        db.execute("INSERT INTO personal_policies VALUES(?,?,?,?,?)",
                   (actor.storage_key(), '["shell"]', 1, 7, 1))
    with ThreadPoolExecutor(max_workers=4) as pool:
        repos = list(pool.map(lambda _: AssistantRepository(path), range(4)))
    principal = PrincipalKey("onebot", "bot", "group", "g")
    policy = repos[0].get_policy_snapshot(principal, actor).personal
    assert policy == PersonalPolicy(frozenset({"shell"}), True, 7, tools_banned=False)
    repos[0].set_personal_policy(actor, denied_tools=policy.denied_tools, chat_banned=True,
                                 tools_banned=True, expected_revision=7)
    assert AssistantRepository(path).get_policy_snapshot(principal, actor).personal.tools_banned


def test_console_tool_ban_tightens_immediately_and_only_confirmation_can_restore_tools(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    app = create_admin_app(repository=repo, audit=AuditTrail(tmp_path),
                           approvals=ApprovalStore(tmp_path / "approvals.sqlite3"),
                           auth=ConsoleAuth(tmp_path / "console.sqlite3"), data_dir=str(tmp_path))
    actor = {"channel": "onebot", "actor_id": "limited"}
    with TestClient(app) as client:
        password = "isolated policy test password"
        assert client.post("/api/setup", json={"password": password}).status_code == 201
        token = client.post("/api/login", json={"password": password}).json()["token"]
        client.headers["Authorization"] = f"Bearer {token}"
        url = "/api/policies/personal"
        current = client.get(url, params=actor).json()
        assert current["tools_banned"] is False
        tightened = client.put(url, json={**actor, "tools_banned": True,
                                           "expected_revision": current["revision"]})
        assert tightened.status_code == 200
        assert tightened.json()["tools_banned"] is True
        # Older clients cannot silently clear a ban by omitting the new flag.
        compatible = client.put(url, json={**actor, "denied_tools": ["shell"],
                                            "expected_revision": tightened.json()["revision"]})
        assert compatible.status_code == 200
        assert compatible.json()["tools_banned"] is True
        revision = compatible.json()["revision"]
        for invalid in [None, 0, 1, "true", []]:
            assert client.put(url, json={**actor, "tools_banned": invalid,
                                          "expected_revision": revision}).status_code == 422
        change = {**actor, "denied_tools": ["shell"], "tools_banned": False,
                  "expected_revision": revision}
        pending = client.put(url, json=change)
        assert pending.status_code == 409
        assert client.get(url, params=actor).json()["tools_banned"] is True
        challenge_id = pending.json()["challenge_id"]
        approved = client.put(url, json={**change, "challenge_id": challenge_id})
        assert approved.status_code == 200
        assert approved.json()["tools_banned"] is False
        assert approved.json()["denied_tools"] == ["shell"]
        # A challenge issued for one expansion cannot authorize a different change.
        banned = client.put(url, json={**actor, "denied_tools": ["shell"], "chat_banned": True,
                                        "expected_revision": approved.json()["revision"]})
        assert banned.status_code == 200
        new_expansion = client.put(url, json={
            **actor, "denied_tools": ["shell"], "chat_banned": False,
            "expected_revision": banned.json()["revision"]})
        assert new_expansion.status_code == 409
        mismatched = client.put(url, json={
            **actor, "denied_tools": [], "tools_banned": True,
            "expected_revision": banned.json()["revision"],
            "challenge_id": new_expansion.json()["challenge_id"]})
        assert mismatched.status_code == 409


def test_tightening_to_a_blanket_ban_never_requires_confirmation(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    app = create_admin_app(repository=repo, audit=AuditTrail(tmp_path),
                           approvals=ApprovalStore(tmp_path / "approvals.sqlite3"),
                           auth=ConsoleAuth(tmp_path / "console.sqlite3"), data_dir=str(tmp_path))
    actor = {"channel": "onebot", "actor_id": "partial"}
    with TestClient(app) as client:
        password = "isolated tightening test password"
        assert client.post("/api/setup", json={"password": password}).status_code == 201
        token = client.post("/api/login", json={"password": password}).json()["token"]
        client.headers["Authorization"] = f"Bearer {token}"
        url = "/api/policies/personal"
        current = client.get(url, params=actor).json()
        denied = client.put(url, json={**actor, "denied_tools": ["shell"],
                                        "expected_revision": current["revision"]})
        assert denied.status_code == 200
        # Blanket ban while dropping the now-redundant list is a strict tightening.
        tightened = client.put(url, json={
            **actor, "denied_tools": [], "tools_banned": True,
            "expected_revision": denied.json()["revision"]})
        assert tightened.status_code == 200
        assert tightened.json()["tools_banned"] is True
        assert tightened.json()["denied_tools"] == []


def test_permission_challenge_is_single_use(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    console = Actor("admin", "console")
    repo.set_admin(console, enabled=True)
    challenge = repo.create_permission_challenge(
        console, {"kind": "personal_policy", "before_hash": "h", "change": {}},
        before_hash="h" * 64)
    payload = repo.consume_permission_challenge(console, challenge)
    assert payload["kind"] == "personal_policy"
    # A second consumption of the same challenge must be refused, not silently replayed.
    with pytest.raises((RuntimeError, ValueError, KeyError)):
        repo.consume_permission_challenge(console, challenge)


def test_blanket_ban_survives_calls_that_omit_the_new_flag(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    actor = Actor("onebot", "legacy-caller")
    repo.set_personal_policy(actor, denied_tools=frozenset({"shell"}), tools_banned=True)
    # Any internal caller that predates the flag keeps the existing blanket ban.
    updated = repo.set_personal_policy(actor, denied_tools=frozenset({"shell", "echo"}),
                                       chat_banned=True)
    assert updated.tools_banned is True
    policy = repo.get_policy_snapshot(
        PrincipalKey("onebot", "bot", "group", "g"), actor).personal
    assert policy.tools_banned is True and policy.denied_tools == frozenset({"shell", "echo"})
    with pytest.raises(ValueError, match="boolean"):
        repo.set_personal_policy(actor, denied_tools=frozenset(), tools_banned="true")
