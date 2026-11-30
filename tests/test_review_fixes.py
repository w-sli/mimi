"""Regressions for findings from the independent whole-repository review."""

from __future__ import annotations

import asyncio
import time

import pytest
from fastapi.testclient import TestClient

from mimi.admin import ConsoleAuth, create_admin_app
from mimi.assistant.repository import AssistantRepository
from mimi.audit.trail import AuditTrail
from mimi.models.identity import Actor, PrincipalKey, RequestContext
from mimi.policy.models import GroupPolicy, PersonalPolicy, PolicySnapshot, decide
from mimi.sandbox.capabilities import probe_capabilities
from mimi.storage.sqlite import db_connection
from mimi.tools.approvals import ApprovalExpired, ApprovalStore
from mimi.tools.registry import (
    ToolDefinition,
    ToolDenied,
    ToolRegistry,
    ToolService,
    validate_arguments,
)

PASSWORD = "temporary review test password"


def _context() -> RequestContext:
    return RequestContext(
        bot_id="bot01", principal=PrincipalKey("onebot", "bot01", "group", "group01"),
        actor=Actor("onebot", "member01"), assistant_id="assistant01",
        binding_revision=1, assistant_revision=1, policy_revision=1,
        session_id="main", session_generation="generation01",
    )


def _decision():
    from mimi.policy.models import PolicyDecision

    return PolicyDecision(True, False, frozenset({"echo", "file_read", "shell"}),
                          None, False, 1)


async def _fresh(context: RequestContext):
    return context, _decision()


def _service(tmp_path, definitions, *, audit=None):
    registry = ToolRegistry()
    for definition in definitions:
        registry.register(definition)
    return ToolService(registry, ApprovalStore(tmp_path / "approvals.sqlite3"),
                       audit or AuditTrail(tmp_path / "audit"), _fresh), registry


def _schema():
    return {"type": "object", "properties": {"text": {"type": "string"}},
            "required": ["text"], "additionalProperties": False}


async def test_unknown_tool_and_permission_failures_are_audited_as_denials(tmp_path):
    async def deny(_ctx, _args):
        raise PermissionError("synthetic escape")

    service, _ = _service(tmp_path, [ToolDefinition("file_read", "read", _schema(), deny)])
    context = _context()
    with pytest.raises(KeyError):
        await service.invoke(context, _decision(), "not_a_tool", {})
    with pytest.raises(PermissionError):
        await service.invoke(context, _decision(), "file_read", {"text": "x"})
    events = [item["event"] for item in service.audit.read(context.principal, limit=50)]
    codes = {event.get("result_code") for event in events if event["action"] == "tool_denied"}
    assert {"unknown_tool", "permission_denied"} <= codes


async def test_quota_exhaustion_is_audited_as_quota_denial(tmp_path):
    from mimi.sandbox.quota import QuotaConfig, QuotaManager

    async def handler(_ctx, _args):
        return "never"

    service, _ = _service(tmp_path, [ToolDefinition("echo", "echo", _schema(), handler)])
    quotas = QuotaManager(tmp_path / "quotas.sqlite3")
    service.quota_manager = quotas
    service.quota_config = lambda _ctx: QuotaConfig(
        daily_calls=1, max_concurrent=1, max_runtime_seconds=5)
    context = _context()
    decision = _decision()
    assert (await service.invoke(context, decision, "echo", {"text": "a"})).status == "executed"
    with pytest.raises(ToolDenied, match="quota"):
        await service.invoke(context, decision, "echo", {"text": "b"})
    codes = [event["event"].get("result_code")
             for event in service.audit.read(context.principal, limit=50)
             if event["event"]["action"] == "tool_denied"]
    assert "quota_exceeded" in codes


async def test_command_exit_status_is_audited_as_denial_or_failure(tmp_path):
    async def denied(_ctx, _args):
        return {"exit_code": 1, "stdout": "", "stderr": "cat: /etc/passwd: Permission denied"}

    service, _ = _service(tmp_path, [ToolDefinition("shell", "shell", _schema(), denied)])
    context = _context()
    await service.invoke(context, _decision(), "shell", {"text": "x"})
    events = [item["event"] for item in service.audit.read(context.principal, limit=50)]
    executed = [event for event in events if event["action"] == "tool_executed"]
    assert len(executed) == 1
    assert executed[0]["status"] == "failed"
    assert executed[0]["result_code"] == "sandbox_denied"


@pytest.mark.parametrize("approved", [False, True])
@pytest.mark.parametrize("exit_code,stderr,result_code", [
    (0, "", None),
    (1, "No such file or directory", "command_failed"),
    (1, "Permission denied", "sandbox_denied"),
    (-9, "", "command_failed"),
])
async def test_process_result_has_one_consistent_terminal_outcome(
        tmp_path, approved, exit_code, stderr, result_code):
    async def command(_ctx, _args):
        return {"exit_code": exit_code, "stdout": "", "stderr": stderr}

    service, _ = _service(tmp_path, [ToolDefinition(
        "shell", "shell", _schema(), command, high_risk=approved)])
    context = _context()
    result = await service.invoke(context, _decision(), "shell", {"text": "x"})
    if approved:
        record = result.approval
        await service.approve(record.approval_id, Actor("onebot", "owner"),
                              record.principal_key, lambda *_args: True, allow=True)
        result = await service.execute_approved(record.approval_id, context)
        stored = service.approvals.get_by_id(record.approval_id)
        assert stored.state == "consumed"
        assert stored.result_code == ("failed" if result_code else "success")
        with pytest.raises(PermissionError):
            await service.execute_approved(record.approval_id, context)
    assert result.status == "executed"
    assert result.result_code == result_code
    terminal = [item["event"] for item in service.audit.read(context.principal, limit=50)
                if item["event"]["action"] in {"tool_executed", "approved_tool_execution"}]
    assert len(terminal) == 1
    assert terminal[0]["status"] == ("failed" if result_code else "success")
    assert terminal[0].get("result_code") == result_code
    assert service.audit.verify(context.principal)


async def test_tool_arguments_still_cap_write_content_at_64_kib():
    from mimi.tools.builtins import BuiltinTools  # noqa: F401  (schema shape is stable)

    schema = {"type": "object", "properties": {"path": {"type": "string"},
                                               "content": {"type": "string"}},
              "required": ["path", "content"], "additionalProperties": False}
    assert validate_arguments(schema, {"path": "a", "content": "x" * 60_000})
    with pytest.raises(ValueError, match="size limit"):
        validate_arguments(schema, {"path": "a", "content": "x" * 70_000})


def test_policy_denial_reasons_name_the_actual_cause():
    base = PolicySnapshot(GroupPolicy(), PersonalPolicy(), 1)
    muted = decide(assistant_tools=frozenset(), runtime_tools=frozenset(),
                   policy=PolicySnapshot(GroupPolicy(muted=True), PersonalPolicy(), 1),
                   owner=False)
    banned = decide(assistant_tools=frozenset(), runtime_tools=frozenset(),
                    policy=PolicySnapshot(GroupPolicy(), PersonalPolicy(chat_banned=True), 1),
                    owner=False)
    disabled = decide(assistant_tools=frozenset(), runtime_tools=frozenset(),
                      policy=PolicySnapshot(GroupPolicy(chat_enabled=False), PersonalPolicy(), 1),
                      owner=False)
    assert muted.denied_reason == "group_muted" and muted.silent
    assert banned.denied_reason == "personal_chat_banned" and banned.silent
    assert disabled.denied_reason == "group_chat_disabled" and disabled.silent
    owner = decide(assistant_tools=frozenset({"echo"}), runtime_tools=frozenset({"echo"}),
                   policy=base, owner=True)
    assert owner.chat_allowed and not owner.silent and owner.denied_reason is None


def test_session_cleanup_never_strands_a_private_principal(tmp_path):
    from mimi.memory.store import AssistantMemoryStore

    principal = PrincipalKey("onebot", "bot", "private", "user")
    store = AssistantMemoryStore(tmp_path, "a" * 32)
    assert store.capture_session(principal).session_id == "main"
    second = store.create_session(principal)
    with db_connection(store.path) as db:
        db.execute("UPDATE sessions SET expires_at=? WHERE session_id=?",
                   (int(time.time()) - 1, second.session_id))
    store.list_sessions(principal)
    # The expired active session was removed; routing must fall back to a usable session.
    snapshot = store.capture_session(principal)
    assert snapshot.session_id == "main"
    assert store.is_current(snapshot)
    with db_connection(store.path) as db:
        db.execute("UPDATE sessions SET active=0 WHERE session_id='main'")
    assert store.capture_session(principal).session_id == "main"


def test_parent_deactivation_is_refused_while_descendants_are_active(tmp_path):
    from mimi.assistant.models import AssistantConfig

    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    parent = repo.create_assistant("parent", AssistantConfig(tools=("echo",)))
    child = repo.create_assistant("child", AssistantConfig(parent_id=parent.assistant_id))
    repo.bind(PrincipalKey("onebot", "bot", "group", "g"), child.assistant_id)
    with pytest.raises(ValueError, match="descendant"):
        repo.deactivate_assistant(parent.assistant_id, expected_revision=1)
    assert repo.get_active_assistant(parent.assistant_id).active


def test_outbound_negative_message_ids_are_accepted():
    from mimi.onebot.transport import OneBotChatTransport

    class Response:
        status, retcode, data = "ok", 0, {"message_id": -42}

    class Server:
        async def call_api(self, *_args, **_kwargs):
            return Response()

    transport = OneBotChatTransport(Server())
    assert asyncio.run(transport.send_text(
        PrincipalKey("onebot", "bot", "private", "user"), "hello")) == "-42"


def test_capability_probe_reports_seccomp():
    caps = probe_capabilities()
    assert isinstance(caps.seccomp, bool)
    assert caps.seccomp is True


def test_approval_expiry_is_a_distinct_typed_error(tmp_path):
    store = ApprovalStore(tmp_path / "approvals.sqlite3", ttl_seconds=30)
    record = store.create(_context(), "shell", 1, {"argv": ["ls"]})
    with db_connection(store.path) as db:
        db.execute("UPDATE tool_approvals SET expires_at=? WHERE approval_id=?",
                   (int(time.time()) - 1, record.approval_id))
    with pytest.raises(ApprovalExpired):
        store.decide(record.approval_id, "onebot:owner", record.principal_key, allow=True)


@pytest.fixture
def client(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    app = create_admin_app(repository=repo, audit=AuditTrail(tmp_path),
                           approvals=ApprovalStore(tmp_path / "approvals.sqlite3"),
                           auth=ConsoleAuth(tmp_path / "console.sqlite3"),
                           data_dir=str(tmp_path))
    with TestClient(app) as console:
        assert console.post("/api/setup", json={"password": PASSWORD}).status_code == 201
        token = console.post("/api/login", json={"password": PASSWORD}).json()["token"]
        console.headers["Authorization"] = f"Bearer {token}"
        yield console, repo


def test_global_owners_require_confirmation_but_removal_is_immediate(client):
    console, repo = client
    actor = {"channel": "onebot", "actor_id": "platform-owner"}
    assert console.get("/api/global-owners").json()["actors"] == []
    pending = console.put("/api/global-owners", json={"actor": actor, "enabled": True})
    assert pending.status_code == 409
    assert repo.global_owners() == frozenset()
    approved = console.put("/api/global-owners", json={
        "actor": actor, "enabled": True, "challenge_id": pending.json()["challenge_id"]})
    assert approved.status_code == 200
    assert repo.global_owners() == frozenset({Actor("onebot", "platform-owner")})
    assert console.put("/api/global-owners", json={"actor": actor, "enabled": False}
                       ).status_code == 200
    assert repo.global_owners() == frozenset()


def test_negative_identity_strings_are_rejected():
    from mimi.onebot.events import OneBotProtocolError, parse_onebot_event

    with pytest.raises(OneBotProtocolError):
        parse_onebot_event({"post_type": "message", "message_type": "private",
                            "user_id": "-1", "message": "x"}, bot_id="bot")


def test_owner_grant_does_not_invalidate_other_members(tmp_path):
    from mimi.assistant.models import AssistantConfig

    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    assistant = repo.create_assistant("A", AssistantConfig(tools=("echo",)))
    group = PrincipalKey("onebot", "bot", "group", "g1")
    repo.bind(group, assistant.assistant_id)
    owner = Actor("onebot", "owner")
    member_b = Actor("onebot", "b")
    before = repo.resolve_authority(group, member_b).policy.revision
    repo.set_principal_owner(group, owner, enabled=True)
    after = repo.resolve_authority(group, member_b).policy.revision
    assert before == after
    # The new owner's own authority change is visible in that actor's revision.
    assert repo.resolve_authority(group, owner).owner is True


def test_network_mode_rank_requires_confirmation_for_broader_modes(client):
    console, _ = client
    first = console.get("/api/network").json()["revision"]
    assert console.put("/api/network", json={
        "mode": "disabled", "expected_revision": first}).status_code == 200
    revision = console.get("/api/network").json()["revision"]
    # disabled -> controlled is broader and needs the initiator's confirmation.
    pending = console.put("/api/network", json={"mode": "controlled",
                                                "expected_revision": revision})
    assert pending.status_code == 409
    assert pending.json()["detail"] == "permission_expansion_requires_confirmation"
    assert console.put("/api/network", json={
        "mode": "controlled", "expected_revision": revision,
        "challenge_id": pending.json()["challenge_id"]}).status_code == 200
    revision = console.get("/api/network").json()["revision"]
    # controlled -> direct_isolated is broader too: it must challenge before the
    # host capability check rejects it.
    assert console.put("/api/network", json={
        "mode": "direct_isolated", "expected_revision": revision}).status_code == 409


def test_malformed_admin_bodies_never_return_500(client):
    console, _ = client
    assert console.post("/api/password",
                        json={"current": {"x": 1}, "new": []}).status_code == 422
    assert console.put("/api/owners", json={"principal": [],
                                            "actor": {"channel": "onebot",
                                                      "actor_id": "u"},
                                            "enabled": True}).status_code == 422
    assistant = console.post("/api/assistants", json={"name": "A", "config": {}}).json()
    assert console.post(f"/api/rules/{assistant['assistant_id']}/document/activate",
                        json={"rule_id": "missing", "template_id": [],
                              "expected_revision": 0,
                              "confirmed_hashes": {}}).status_code == 422
