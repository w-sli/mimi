"""Conversation integration uses temporary data, fake models and a fake transport only."""

from __future__ import annotations

import asyncio

import pytest

from mimi.assistant.models import AssistantConfig
from mimi.assistant.repository import AssistantRepository
from mimi.audit.trail import AuditTrail
from mimi.models.identity import Actor, PrincipalKey
from mimi.onebot.events import OneBotMessageEvent, parse_onebot_event
from mimi.pipeline import ConversationTurn, MessagePipeline, ModelReply, ToolCall
from mimi.tools.approvals import ApprovalStore
from mimi.tools.registry import ToolDefinition, ToolRegistry


class FakeTransport:
    def __init__(self):
        self.sent = []

    async def send_text(self, principal, text):
        message_id = f"message-{len(self.sent) + 1}"
        self.sent.append((principal, text, message_id))
        return message_id


class FakeResponder:
    def __init__(self):
        self.turns: list[ConversationTurn] = []
        self.hook = None
        self.call_tool = None

    async def respond(self, turn):
        self.turns.append(turn)
        if self.hook:
            await self.hook(turn)
        if self.call_tool and not turn.tool_results:
            return ModelReply(tool_calls=(ToolCall(self.call_tool, {"text": turn.user_text}),))
        return ModelReply(f"{turn.system_prompt}: {turn.user_text}")


def message(peer="g1", actor="user", *, scope="group", text="hello", bot="bot1"):
    payload = {"post_type": "message", "message_type": scope, "user_id": actor, "message": text}
    if scope == "group":
        payload["group_id"] = peer
    event = parse_onebot_event(payload, bot_id=bot)
    assert isinstance(event, OneBotMessageEvent)
    return event


@pytest.fixture
def setup(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    audit = AuditTrail(tmp_path)
    approvals = ApprovalStore(tmp_path / "approvals.sqlite3")
    registry, model, transport = ToolRegistry(), FakeResponder(), FakeTransport()
    calls = []

    async def handler(context, arguments):
        calls.append((context, arguments))
        return "executed safely"

    schema = {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}
    registry.register(ToolDefinition("echo", "echo", schema, handler))
    registry.register(ToolDefinition("shell", "approved command", schema, handler, high_risk=True))
    pipeline = MessagePipeline(repository=repo, data_dir=tmp_path, registry=registry,
                               approvals=approvals, audit=audit, responder=model, transport=transport,
                               runtime_tools=lambda state: frozenset({"echo", "shell"}))
    assistant = repo.create_assistant("A", AssistantConfig(system_prompt="Persona A", tools=("echo", "shell")))
    repo.bind(message().principal, assistant.assistant_id)
    return pipeline, repo, assistant, model, transport, calls


async def test_routing_shared_long_memory_separate_short_memory_and_persona(setup):
    pipeline, repo, assistant, model, transport, _ = setup
    p1, p2, p3 = message().principal, message("g2").principal, message("g3").principal
    repo.bind(p2, assistant.assistant_id)
    other = repo.create_assistant("B", AssistantConfig(system_prompt="Persona B"))
    repo.bind(p3, other.assistant_id)
    store = pipeline.memory_store(assistant.assistant_id)
    proposal = store.propose_memory(principal=p1, actor_id="user", request_id="source",
                                    content="hello shared fact")
    store.decide_memory_proposal(proposal, approver_actor="owner", allowed_approvers=frozenset({"owner"}),
                                 accept=True)
    assert await pipeline.handle_message(message(text="first message")) == "replied"
    assert await pipeline.handle_message(message("g2")) == "replied"
    assert model.turns[-1].history == ()
    assert model.turns[-1].memories[0]["content"] == "hello shared fact"
    assert model.turns[-1].system_prompt == "Persona A"
    assert await pipeline.handle_message(message("g3")) == "replied"
    assert model.turns[-1].system_prompt == "Persona B"
    assert model.turns[-1].memories == ()
    assert await pipeline.handle_message(message(text="again")) == "replied"
    assert model.turns[-1].history[0]["content"] == "first message"
    assert all(entry[0] in {p1, p2, p3} for entry in transport.sent)
    assert pipeline.audit.verify(p1)


async def test_unbound_muted_and_personally_banned_have_no_model_or_session_side_effects(setup):
    pipeline, repo, assistant, model, transport, _ = setup
    assert await pipeline.handle_message(message("missing")) == "unavailable"
    assert transport.sent[-1][1] == "助手配置不可用"
    repo.set_group_policy(message().principal, allowed_tools=None, muted=True)
    before = len(transport.sent)
    assert await pipeline.handle_message(message()) == "silent"
    assert len(transport.sent) == before
    assert pipeline.memory_store(assistant.assistant_id).list_sessions(message().principal) == []
    assert model.turns == []
    repo.set_owner(Actor("onebot", "owner"), enabled=True)
    assert await pipeline.handle_message(message(actor="owner")) == "replied"
    repo.set_group_policy(message().principal, allowed_tools=None)
    repo.set_personal_policy(Actor("onebot", "blocked"), denied_tools=frozenset(), chat_banned=True)
    assert await pipeline.handle_message(message(actor="blocked")) == "silent"
    assert len(model.turns) == 1


@pytest.mark.parametrize("deny_all", [False, True])
async def test_tool_schema_and_executor_follow_actual_sender_without_shared_mutation(setup, deny_all):
    pipeline, repo, _, model, transport, calls = setup
    repo.set_personal_policy(Actor("onebot", "limited"), denied_tools=frozenset({"echo"}),
                             tools_banned=deny_all)
    model.call_tool = "echo"
    assert await pipeline.handle_message(message(actor="limited")) == "tool_denied"
    assert transport.sent[-1][1] == "暂无权限"
    assert {spec["name"] for spec in model.turns[-1].tools} == (set() if deny_all else {"shell"})
    assert calls == []
    assert await pipeline.handle_message(message(actor="allowed")) == "replied"
    assert len(calls) == 1 and calls[0][0].actor == Actor("onebot", "allowed")
    assert {spec["name"] for spec in model.turns[-1].tools} == {"echo", "shell"}
    assert await pipeline.handle_message(message(actor="third")) == "replied"
    assert len(calls) == 2
    model.call_tool = None
    assert await pipeline.handle_message(message(actor="limited", text="pure chat")) == "replied"
    assert len(calls) == 2


@pytest.mark.parametrize("change", ["binding", "parent", "session", "policy"])
async def test_inflight_changes_prevent_tool_execution_reply_and_writeback(setup, change):
    pipeline, repo, assistant, model, transport, calls = setup
    parent = repo.create_assistant("Parent", AssistantConfig(system_prompt="Parent persona"))
    assistant = repo.update_assistant(assistant.assistant_id, name="A",
                                      config=AssistantConfig(parent_id=parent.assistant_id,
                                                             tools=("echo",)), expected_revision=1)
    model.call_tool = "echo"

    async def change_authority(turn):
        model.hook = None
        if change == "binding":
            repo.bind(turn.context.principal, parent.assistant_id)
        elif change == "parent":
            repo.update_assistant(parent.assistant_id, name="Parent", config=AssistantConfig(
                system_prompt="New parent persona"), expected_revision=1)
        elif change == "session":
            store = pipeline.memory_store(assistant.assistant_id)
            store.clear(store.capture_session(turn.context.principal))
        else:
            repo.set_personal_policy(turn.context.actor, denied_tools=frozenset({"echo"}))
    model.hook = change_authority
    assert await pipeline.handle_message(message()) == "stale"
    assert transport.sent == [] and calls == []
    store = pipeline.memory_store(assistant.assistant_id)
    assert store.load(store.capture_session(message().principal)) == []


async def test_tool_wait_is_cancelled_at_remaining_request_deadline(setup, monkeypatch):
    pipeline, _, assistant, model, transport, _ = setup
    # Keep production constructor bounds; shorten only this isolated test's budget.
    pipeline.request_deadline_seconds = 0.5
    model.call_tool = "echo"
    entered, cancelled = asyncio.Event(), asyncio.Event()

    async def hanging_handler(*_args):
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()

    monkeypatch.setattr(pipeline.tools, "_run_handler", hanging_handler)
    assert await asyncio.wait_for(pipeline.handle_message(message()), 3) == "timeout"
    assert entered.is_set() and cancelled.is_set()
    assert transport.sent[-1][1] == "本次处理超时，已中止"
    store = pipeline.memory_store(assistant.assistant_id)
    assert store.load(store.capture_session(message().principal)) == []
    events = [item["event"] for item in pipeline.audit.read(message().principal)]
    assert any(event["action"] == "request_timeout" for event in events)
    assert not any(event["action"] == "request_cancelled" for event in events)
    executed = [event for event in events if event["action"] == "tool_executed"]
    assert len(executed) == 1 and executed[0]["status"] == "failed"


async def test_private_session_switch_and_back_never_revives_old_generation(setup):
    pipeline, repo, assistant, _, _, _ = setup
    principal = message(scope="private").principal
    repo.bind(principal, assistant.assistant_id)
    store = pipeline.memory_store(assistant.assistant_id)
    original = store.capture_session(principal)
    second = store.create_session(principal)
    assert not store.is_current(original)
    switched = store.switch_session(principal, original.session_id)
    assert switched.generation != original.generation
    assert not store.is_current(second)
    assert not store.append(original, [{"role": "user", "content": "late"}])
    assert store.is_current(switched)
    with pytest.raises(RuntimeError, match="inactive"):
        store.capture_session(principal, second.session_id)


async def test_approval_is_private_owner_only_and_executes_as_requester_once(setup):
    pipeline, repo, _, model, transport, calls = setup
    repo.set_principal_owner(message().principal, Actor("onebot", "owner"), enabled=True)
    model.call_tool = "shell"
    assert await pipeline.handle_message(message(actor="requester", text="run approved command")) == "approval_required"
    assert calls == []
    card = next(item for item in transport.sent if "高风险操作待审批" in item[1])
    assert card[0] == PrincipalKey("onebot", "bot1", "private", "owner")
    # The card only reaches the owner's private chat, so it must show the real operation.
    assert "run approved command" in card[1]
    assert message().principal.storage_key() in card[1]
    assert all("run approved command" not in text for principal, text, _ in transport.sent
               if principal == message().principal)
    record = pipeline.approvals.find_delivery(card[0].storage_key(), card[2], Actor("onebot", "owner").storage_key())
    attacker = message(actor="attacker", scope="private", text=f"/审批 {record.approval_id} 允许")
    assert await pipeline.handle_message(attacker) == "denied"
    assert calls == []
    approval = message(actor="owner", scope="private", text=f"[CQ:reply,id={card[2]}] /同意")
    assert await pipeline.handle_message(approval) == "executed"
    assert calls[0][0].actor.actor_id == "requester"
    assert pipeline.approvals.get_by_id(record.approval_id).state == "consumed"
    assert await pipeline.handle_message(approval) == "denied"
    assert len(calls) == 1
    assert pipeline.audit.verify(message().principal)


async def test_failed_approved_command_reports_failure_in_audit_history_and_owner_notice(
        setup, monkeypatch):
    pipeline, repo, assistant, model, transport, _ = setup
    repo.set_principal_owner(message().principal, Actor("onebot", "owner"), enabled=True)
    model.call_tool = "shell"
    assert await pipeline.handle_message(message()) == "approval_required"
    card = next(item for item in transport.sent if "高风险操作待审批" in item[1])
    record = pipeline.approvals.find_delivery(
        card[0].storage_key(), card[2], Actor("onebot", "owner").storage_key())

    async def denied_command(*_args):
        return {"exit_code": 1, "stdout": "", "stderr": "Permission denied"}

    monkeypatch.setattr(pipeline.tools, "_run_handler", denied_command)
    approval = message(actor="owner", scope="private", text=f"/审批 {record.approval_id} 允许")
    assert await pipeline.handle_message(approval) == "executed"
    assert pipeline.approvals.get_by_id(record.approval_id).result_code == "failed"
    store = pipeline.memory_store(assistant.assistant_id)
    history = store.load(store.capture_session(message().principal))
    assert "执行失败" in history[-1]["content"]
    assert "勿自动重试" in history[-1]["content"]
    assert transport.sent[-1][1] == "已同意，但操作执行失败，已记录"
    terminal = [item["event"] for item in pipeline.audit.read(message().principal)
                if item["event"]["action"] == "approved_tool_execution"]
    assert len(terminal) == 1
    assert terminal[0]["status"] == "failed"
    assert terminal[0]["result_code"] == "sandbox_denied"


async def test_approval_execution_timeout_is_unknown_not_failed_and_blocks_retry(setup, monkeypatch):
    pipeline, repo, assistant, model, transport, _ = setup
    repo.set_principal_owner(message().principal, Actor("onebot", "owner"), enabled=True)
    model.call_tool = "shell"
    assert await pipeline.handle_message(message()) == "approval_required"
    card = next(item for item in transport.sent if "高风险操作待审批" in item[1])
    record = pipeline.approvals.find_delivery(
        card[0].storage_key(), card[2], Actor("onebot", "owner").storage_key())

    async def slow_command(*_args):
        raise TimeoutError("approval tool exceeded its runtime limit")

    monkeypatch.setattr(pipeline.tools, "_run_handler", slow_command)
    approval = message(actor="owner", scope="private", text=f"/审批 {record.approval_id} 允许")
    assert await pipeline.handle_message(approval) == "unknown"
    stored = pipeline.approvals.get_by_id(record.approval_id)
    assert stored.state == "consumed"
    # Never a definite failure: the child may have partially run.
    assert stored.result_code == "unknown"
    store = pipeline.memory_store(assistant.assistant_id)
    history = store.load(store.capture_session(message().principal))
    assert "结果未知" in history[-1]["content"]
    assert "勿自动重试" in history[-1]["content"]
    events = [item["event"] for item in pipeline.audit.read(message().principal)]
    assert [event["action"] for event in events].count("approval_execution_unknown") == 1
    assert not any(event["action"] == "approval_execution_failed" for event in events)
    assert transport.sent[-1][1].startswith("操作结果未知")
    # The consumed approval can never be re-executed by replaying the same command.
    assert await pipeline.handle_message(approval) != "executed"
    assert pipeline.approvals.get_by_id(record.approval_id).result_code == "unknown"


class DeliveryFailingTransport(FakeTransport):
    """Simulates OneBot dropping result replies to the requesting group after approval."""

    def __init__(self, failing_principal):
        super().__init__()
        self.failing_principal = failing_principal
        self.armed = False

    async def send_text(self, principal, text):
        if self.armed and principal == self.failing_principal:
            raise ConnectionError("onebot disconnected")
        return await super().send_text(principal, text)


async def test_result_delivery_failure_never_rewrites_a_successful_execution(setup):
    pipeline, repo, _, model, _, calls = setup
    owner = Actor("onebot", "owner")
    repo.set_principal_owner(message().principal, owner, enabled=True)
    pipeline.transport = DeliveryFailingTransport(message().principal)
    model.call_tool = "shell"
    assert await pipeline.handle_message(message()) == "approval_required"
    pipeline.transport.armed = True
    card = next(item for item in pipeline.transport.sent if "高风险操作待审批" in item[1])
    record = pipeline.approvals.find_delivery(
        card[0].storage_key(), card[2], owner.storage_key())
    approval = message(actor="owner", scope="private", text=f"/审批 {record.approval_id} 允许")
    assert await pipeline.handle_message(approval) == "executed"
    assert len(calls) == 1
    # Execution really happened and stays recorded as a success.
    stored = pipeline.approvals.get_by_id(record.approval_id)
    assert (stored.state, stored.result_code) == ("consumed", "success")
    events = [item["event"] for item in pipeline.audit.read(message().principal)]
    actions = [event["action"] for event in events]
    assert "approved_tool_execution" in actions and "approval_result_delivery_failed" in actions
    assert "approval_execution_failed" not in actions
    assert next(event for event in events
                if event["action"] == "approved_tool_execution")["status"] == "success"
    # The owner is told the operation ran; it is only the result reply that failed.
    assert pipeline.transport.sent[-1][1] == "已同意并执行该操作"


@pytest.mark.parametrize("outcome", ["success", "failed", "unknown"])
@pytest.mark.parametrize("revoked", [False, True])
async def test_owner_notice_delivery_failure_is_audited_without_rewriting_the_execution(
        setup, monkeypatch, outcome, revoked):
    pipeline, repo, assistant, model, _, calls = setup
    origin = message().principal
    owner = Actor("onebot", "owner")
    repo.set_principal_owner(origin, owner, enabled=True)
    owner_chat = PrincipalKey("onebot", "bot1", "private", "owner")
    pipeline.transport = DeliveryFailingTransport(owner_chat)
    model.call_tool = "shell"
    assert await pipeline.handle_message(message()) == "approval_required"
    pipeline.transport.armed = True
    before = len(pipeline.transport.sent)
    store = pipeline.memory_store(assistant.assistant_id)
    snapshot = store.capture_session(origin)
    history = store.load(snapshot)
    record = pipeline.approvals.get_by_id(pipeline.approvals.list_by_state("pending")[0]["approval_id"])

    async def command(_definition, context, _arguments):
        calls.append(context)
        if revoked:
            repo.set_personal_policy(context.actor, denied_tools=frozenset(), chat_banned=True)
        if outcome == "unknown":
            raise TimeoutError("synthetic timeout after execution")
        return {"exit_code": 1 if outcome == "failed" else 0,
                "stdout": "SYNTHETIC_PRIVATE_TOOL_RESULT", "stderr": ""}

    monkeypatch.setattr(pipeline.tools, "_run_handler", command)
    approval = message(actor="owner", scope="private", text=f"/审批 {record.approval_id} 允许")
    expected = "unknown" if outcome == "unknown" else (
        "executed_after_authority_change" if revoked else "executed")
    assert await pipeline.handle_message(approval) == expected
    assert len(calls) == 1
    if revoked:
        assert pipeline.transport.sent[before:] == []
        assert store.load(snapshot) == history
    elif outcome != "unknown":
        assert any(principal == origin and "SYNTHETIC_PRIVATE_TOOL_RESULT" in text
                   for principal, text, _ in pipeline.transport.sent[before:])
    stored = pipeline.approvals.get_by_id(record.approval_id)
    assert (stored.state, stored.result_code) == ("consumed", outcome)
    events = [item["event"] for item in pipeline.audit.read(origin)]
    actions = [event["action"] for event in events]
    terminal = "approval_execution_unknown" if outcome == "unknown" else "approved_tool_execution"
    assert actions.count(terminal) == 1
    failures = [event for event in events if event["action"] == "approval_result_delivery_failed"]
    assert len(failures) == 1
    assert failures[0]["approval_id"] == record.approval_id
    assert failures[0]["result_code"] == "transport_unavailable"
    assert "approval_execution_failed" not in actions
    assert await pipeline.handle_message(approval) == "denied"
    assert len(calls) == 1
    assert pipeline.approvals.get_by_id(record.approval_id).result_code == outcome


@pytest.mark.parametrize("change", [
    "binding", "unbind", "mute", "chat_ban", "tool_ban", "group_tools", "session", "assistant",
])
@pytest.mark.parametrize("outcome", ["success", "failed", "unknown"])
async def test_revocation_during_approved_execution_withholds_result_and_history(
        setup, monkeypatch, change, outcome):
    pipeline, repo, assistant, model, transport, _ = setup
    origin = message().principal
    owner = Actor("onebot", "owner")
    repo.set_principal_owner(origin, owner, enabled=True)
    other = repo.create_assistant("B", AssistantConfig(tools=()))
    model.call_tool = "shell"
    assert await pipeline.handle_message(message()) == "approval_required"
    record = pipeline.approvals.list_by_state("pending")[0]
    approval_id = record["approval_id"]
    store = pipeline.memory_store(assistant.assistant_id)
    snapshot = store.capture_session(origin)
    history = store.load(snapshot)
    before = len(transport.sent)
    entered, release = asyncio.Event(), asyncio.Event()
    executions = []

    async def slow_command(*_args):
        executions.append(True)
        entered.set()
        await release.wait()
        if outcome == "unknown":
            raise TimeoutError("synthetic timeout after execution")
        return {"exit_code": 1 if outcome == "failed" else 0,
                "stdout": "SYNTHETIC_PRIVATE_TOOL_RESULT", "stderr": ""}

    monkeypatch.setattr(pipeline.tools, "_run_handler", slow_command)
    approval = message(actor="owner", scope="private", text=f"/审批 {approval_id} 允许")
    task = asyncio.create_task(pipeline.handle_message(approval))
    try:
        await asyncio.wait_for(entered.wait(), 2)
        if change == "binding":
            repo.bind(origin, other.assistant_id)
        elif change == "unbind":
            repo.unbind(origin, expected_revision=repo.get_binding(origin).revision)
        elif change == "mute":
            repo.set_group_policy(origin, allowed_tools=None, muted=True)
        elif change == "chat_ban":
            repo.set_personal_policy(Actor("onebot", "user"), denied_tools=frozenset(),
                                     chat_banned=True)
        elif change == "tool_ban":
            repo.set_personal_policy(Actor("onebot", "user"), denied_tools=frozenset(),
                                     tools_banned=True)
        elif change == "group_tools":
            repo.set_group_policy(origin, allowed_tools=frozenset())
        elif change == "session":
            store.clear(snapshot)
        else:
            repo.update_assistant(assistant.assistant_id, name="A", config=AssistantConfig(tools=()),
                                  expected_revision=assistant.revision)
        release.set()
        status = await asyncio.wait_for(task, 3)
    finally:
        release.set()
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    assert status == ("unknown" if outcome == "unknown" else "executed_after_authority_change")
    assert not any(principal == origin for principal, _, _ in transport.sent[before:])
    assert all("SYNTHETIC_PRIVATE_TOOL_RESULT" not in text
               for _, text, _ in transport.sent[before:])
    assert store.load(store.capture_session(origin)) == ([] if change == "session" else history)
    stored = pipeline.approvals.get_by_id(approval_id)
    assert (stored.state, stored.result_code) == ("consumed", outcome)
    events = [item["event"] for item in pipeline.audit.read(origin)]
    action = "approval_execution_unknown" if outcome == "unknown" else "approved_tool_execution"
    assert sum(event["action"] == action for event in events) == 1
    assert await pipeline.handle_message(approval) == "denied"
    assert len(executions) == 1
    assert pipeline.approvals.get_by_id(approval_id).result_code == outcome


async def test_policy_revocation_after_approval_request_cannot_gain_owner_authority(setup):
    pipeline, repo, _, model, transport, calls = setup
    repo.set_owner(Actor("onebot", "owner"), enabled=True)
    model.call_tool = "shell"
    assert await pipeline.handle_message(message()) == "approval_required"
    card = transport.sent[0]
    record = pipeline.approvals.find_delivery(card[0].storage_key(), card[2], Actor("onebot", "owner").storage_key())
    repo.set_personal_policy(Actor("onebot", "user"), denied_tools=frozenset({"shell"}))
    assert await pipeline.handle_message(message(actor="owner", scope="private",
        text=f"/审批 {record.approval_id} 允许")) == "denied"
    assert calls == []


async def test_expired_approval_reports_expiry_without_executing(setup):
    import time

    from mimi.storage.sqlite import db_connection

    pipeline, repo, _, model, transport, calls = setup
    repo.set_owner(Actor("onebot", "owner"), enabled=True)
    model.call_tool = "shell"
    assert await pipeline.handle_message(message()) == "approval_required"
    card = transport.sent[0]
    record = pipeline.approvals.find_delivery(
        card[0].storage_key(), card[2], Actor("onebot", "owner").storage_key())
    with db_connection(pipeline.approvals.path) as db:
        db.execute("UPDATE tool_approvals SET expires_at=? WHERE approval_id=?",
                   (int(time.time()) - 1, record.approval_id))
    transport.sent.clear()
    assert await pipeline.handle_message(message(
        actor="owner", scope="private",
        text=f"/审批 {record.approval_id} 允许")) == "expired"
    assert calls == []
    assert pipeline.approvals.get_by_id(record.approval_id).state == "expired"
    assert any("过期" in text for _, text, _ in transport.sent)
    events = [event["event"]["action"] for event in pipeline.audit.read(
        message(actor="owner", scope="private").principal, limit=50)]
    assert "approval_expired" in events


async def test_oversized_user_text_is_truncated_before_send_and_history(setup):
    pipeline, _, _, model, transport, _ = setup

    class ShortResponder:
        turns: list[ConversationTurn] = []

        async def respond(self, turn):
            self.turns.append(turn)
            return ModelReply("ok")

    responder = ShortResponder()
    pipeline.responder = responder
    text = "a" * 120_000
    assert await pipeline.handle_message(message(text=text)) == "replied"
    assert len(responder.turns[0].user_text) == 100_000
    assert transport.sent[0][1] == "ok"


async def test_audit_records_principal_and_session_metadata(setup):
    pipeline, _, _, _, _, _ = setup
    assert await pipeline.handle_message(message()) == "replied"
    events = pipeline.audit.read(message().principal, limit=20)
    reply = [item["event"] for item in events if item["event"]["action"] == "reply_completed"][0]
    assert reply["principal"] == message().principal.storage_key()
    assert reply["session_id"] == "main"
    assert reply["bot_id"] == "bot1"


async def test_document_invalid_is_audited_with_versions(setup):
    pipeline, repo, assistant, _, _, _ = setup
    repo.set_admin(Actor("onebot", "admin"), enabled=True)
    store = pipeline.artifact_store(assistant.assistant_id)
    rule = store.stage_rule(Actor("onebot", "admin"), "report", "Fixed report rules",
                            source="admin", required_headings=("结论",))
    store.activate(Actor("onebot", "admin"), "report", rule_id=rule.version_id, template_id=None,
                   expected_revision=0, confirmed_hashes={rule.version_id: rule.sha256})
    assert await pipeline.handle_message(message(text="/文档 report 正文")) == "document_invalid"
    events = [item["event"] for item in pipeline.audit.read(message().principal, limit=50)]
    invalid = [event for event in events if event["action"] == "document_invalid"]
    assert invalid and invalid[0]["rule_version"] == rule.version_id


async def test_document_task_requires_deterministic_fixed_rule_lookup(setup):
    pipeline, repo, assistant, model, _, _ = setup
    repo.set_admin(Actor("onebot", "admin"), enabled=True)
    store = pipeline.artifact_store(assistant.assistant_id)
    rule = store.stage_rule(Actor("onebot", "admin"), "report", "Fixed report rules", source="admin")
    store.activate(Actor("onebot", "admin"), "report", rule_id=rule.version_id, template_id=None,
                   expected_revision=0, confirmed_hashes={rule.version_id: rule.sha256})
    assert await pipeline.handle_message(message(text="/文档 missing body")) == "missing_fixed_task"
    assert model.turns == []
    assert await pipeline.handle_message(message(text="/文档 report body")) == "replied"
    assert model.turns[0].fixed_task.rule == rule
    assert model.turns[0].user_text == "body"


async def test_same_principal_requests_are_serialized_without_mixed_history(setup):
    pipeline, _, _, model, _, _ = setup
    entered, release = asyncio.Event(), asyncio.Event()
    async def hold_first(turn):
        if turn.user_text == "first":
            entered.set()
            await release.wait()
    model.hook = hold_first
    first = asyncio.create_task(pipeline.handle_message(message(text="first")))
    await asyncio.wait_for(entered.wait(), 1)
    second = asyncio.create_task(pipeline.handle_message(message(text="second")))
    release.set()
    assert await asyncio.gather(first, second) == ["replied", "replied"]
    assert model.turns[-1].history[0]["content"] == "first"


@pytest.mark.parametrize(
    "base_scope, claim",
    [("private", "group"), ("group", "private")],
    ids=["private-principal-claimed-group", "group-principal-claimed-private"],
)
async def test_inbound_event_scope_must_match_its_principal(setup, base_scope, claim):
    pipeline, _, _, model, transport, _ = setup
    from dataclasses import replace

    base = message("g1", "user", scope=base_scope) if base_scope == "group" else message(
        "u1", "u1", scope="private")
    mismatched = replace(base, message_type=claim)
    with pytest.raises(ValueError, match="inconsistent inbound event identity"):
        await pipeline.handle_message(mismatched)
    assert model.turns == [] and transport.sent == []


async def test_inbound_event_cannot_spoof_bot_or_private_peer(setup):
    pipeline, _, _, model, transport, _ = setup
    from dataclasses import replace

    from mimi.models.identity import PrincipalKey

    base = message("u1", "u1", scope="private")
    for broken in (
        replace(base, bot_id="another-bot"),
        replace(base, principal=PrincipalKey("onebot", "bot1", "private", "someone-else")),
    ):
        with pytest.raises(ValueError, match="inconsistent inbound event identity"):
            await pipeline.handle_message(broken)
    assert model.turns == [] and transport.sent == []
