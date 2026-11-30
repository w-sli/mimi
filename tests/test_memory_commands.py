"""Privacy commands use temporary stores, fake transport and no network/model API."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

import pytest

from mimi.assistant.models import AssistantConfig
from mimi.assistant.repository import AssistantRepository
from mimi.audit.trail import AuditTrail
from mimi.memory.store import AssistantMemoryStore
from mimi.models.identity import Actor, PrincipalKey
from mimi.onebot.events import parse_onebot_event
from mimi.pipeline import MessagePipeline, ModelReply, ToolCall
from mimi.sandbox.quota import QuotaManager
from mimi.storage.sqlite import db_connection
from mimi.tools.approvals import ApprovalStore
from mimi.tools.builtins import BuiltinTools

OWNER = Actor("onebot", "owner")
USER = Actor("onebot", "user")
GROUP = PrincipalKey("onebot", "bot", "group", "group")
OTHER_GROUP = PrincipalKey("onebot", "bot", "group", "other-group")
PRIVATE = PrincipalKey("onebot", "bot", "private", USER.actor_id)


def event(text, *, principal=GROUP, actor=USER):
    payload = {"post_type": "message", "message_type": principal.scope,
               "user_id": actor.actor_id, "message": text}
    if principal.scope == "group":
        payload["group_id"] = principal.peer_id
    return parse_onebot_event(payload, bot_id=principal.bot_id)


class Transport:
    def __init__(self):
        self.sent = []
        self.hook = None
        self.counter = 0

    async def send_text(self, principal, text):
        assert len(text) <= 100_000
        if self.hook:
            self.hook(principal, text)
        self.counter += 1
        mid = f"msg-{self.counter}"
        self.sent.append((principal, text, mid))
        return mid


class Model:
    def __init__(self):
        self.turns = []
        self.call = None

    async def respond(self, turn):
        self.turns.append(turn)
        return ModelReply(tool_calls=(self.call,)) if self.call else ModelReply("hello")


@dataclass
class Runtime:
    repo: AssistantRepository
    store: AssistantMemoryStore
    pipeline: MessagePipeline
    transport: Transport
    model: Model
    other_store: AssistantMemoryStore

    async def request(self, text, *, principal=GROUP, actor=USER):
        before = len(self.transport.sent)
        assert await self.pipeline.handle_message(event(text, principal=principal, actor=actor)) == "approval_required"
        cards = [item for item in self.transport.sent[before:] if "高风险操作待审批" in item[1]]
        assert len(cards) == 1
        card = cards[0]
        return self.pipeline.approvals.find_delivery(card[0].storage_key(), card[2], OWNER.storage_key())

    async def approve(self, record):
        return await self.pipeline.handle_message(event(
            f"/审批 {record.approval_id} 允许",
            principal=PrincipalKey("onebot", "bot", "private", OWNER.actor_id), actor=OWNER,
        ))

    def exported(self):
        chunks = [text.split("\n", 1)[1] for principal, text, _ in self.transport.sent
                  if principal == PRIVATE and text.startswith("记忆导出 ")]
        return json.loads("".join(chunks))


def seed(store, content="own memory", *, principal=GROUP, actor=USER, accept=True, request="req"):
    proposal = store.propose_memory(principal=principal, actor_id=actor.storage_key(),
                                    request_id=request, content=content)
    memory_id = None
    if accept:
        memory_id = store.decide_memory_proposal(
            proposal, approver_actor=OWNER.storage_key(),
            allowed_approvers=frozenset({OWNER.storage_key()}), accept=True,
        )
    return memory_id, proposal


@pytest.fixture
def runtime(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    capabilities = ("memory_export", "memory_forget", "memory_propose")
    assistant = repo.create_assistant("A", AssistantConfig(tools=capabilities))
    other = repo.create_assistant("B", AssistantConfig(tools=capabilities))
    for principal in (GROUP, OTHER_GROUP, PRIVATE):
        repo.bind(principal, assistant.assistant_id)
        repo.set_principal_owner(principal, OWNER, enabled=True)
    builtins = BuiltinTools(tmp_path, repo, QuotaManager(tmp_path / "quotas.sqlite3"))
    registry, transport, model = builtins.registry(), Transport(), Model()
    pipeline = MessagePipeline(
        repository=repo, data_dir=tmp_path, registry=registry,
        approvals=ApprovalStore(tmp_path / "approvals.sqlite3"), audit=AuditTrail(tmp_path),
        responder=model, transport=transport,
        runtime_tools=lambda state: registry.runtime_names(network_mode=state.network_mode),
    )
    return Runtime(repo, pipeline.memory_store(assistant.assistant_id), pipeline, transport, model,
                   pipeline.memory_store(other.assistant_id))


def test_export_pages_only_live_own_source_records_and_candidates(runtime):
    own, _ = seed(runtime.store)
    _, pending = seed(runtime.store, "own pending", accept=False)
    seed(runtime.store, "other member", actor=Actor("onebot", "other"))
    seed(runtime.store, "other group", principal=OTHER_GROUP)
    seed(runtime.other_store, "other assistant")
    expired, _ = seed(runtime.store, "expired")
    deleted, _ = seed(runtime.store, "deleted")
    runtime.store.delete_memory(deleted)
    with db_connection(runtime.store.path) as db:
        db.execute("UPDATE memory_records SET expires_at=0 WHERE memory_id=?", (expired,))
    cursor, records = "", []
    while True:
        page = runtime.store.export_own_memory(GROUP, USER.storage_key(), cursor=cursor)
        assert len(page["records"]) <= 1
        records.extend(page["records"])
        if not page["next_cursor"]:
            break
        cursor = page["next_cursor"]
        assert page["next_command"] == f"/导出记忆 {cursor}"
    assert {row["item_id"] for row in records} == {own, pending}
    assert {row["content"] for row in records} == {"own memory", "own pending"}
    assert runtime.store.export_own_memory(GROUP, OWNER.storage_key())["records"] == []
    # An arbitrary position cannot grant access to the cursor's source record.
    page = runtime.store.export_own_memory(OTHER_GROUP, USER.storage_key(),
                                         cursor=f"accepted:{own}")
    assert all(row["content"] == "other group" for row in page["records"])


@pytest.mark.parametrize("cursor", [None, 1, [], "../escape", "accepted:bad", "pending:" + "f" * 33])
def test_export_cursor_validation(runtime, cursor):
    with pytest.raises(ValueError, match="cursor"):
        runtime.store.export_own_memory(GROUP, USER.storage_key(), cursor=cursor)


@pytest.mark.parametrize("target", ["record", "pending", "promoted_candidate"])
def test_forget_erases_text_and_seals_candidates_atomically(runtime, target):
    mid, pid = seed(runtime.store, accept=target != "pending")
    foreign, _ = seed(runtime.store, "someone else's memory", actor=OWNER)
    identifier = mid if target == "record" else pid
    if mid:
        with db_connection(runtime.store.path) as db:
            db.execute("UPDATE memory_proposals SET decided_at=123456789 WHERE proposal_id=?", (pid,))
    assert runtime.store.forget_own_memory(GROUP, USER.storage_key(), identifier)
    assert not runtime.store.forget_own_memory(GROUP, USER.storage_key(), identifier)
    assert runtime.store.export_own_memory(GROUP, USER.storage_key())["records"] == []
    assert runtime.store.search_memory("own memory") == []
    assert runtime.store.search_memory("someone else's")[0]["memory_id"] == foreign
    with db_connection(runtime.store.path) as db:
        row = db.execute("SELECT content,state,decided_by,decided_at FROM memory_proposals "
                         "WHERE proposal_id=?", (pid,)).fetchone()
        assert row["content"] == ""
        if target == "pending":
            assert row["state"] == "rejected" and row["decided_by"] == USER.storage_key()
        else:
            assert row["state"] == "accepted" and row["decided_by"] == OWNER.storage_key()
            assert row["decided_at"] == 123456789
        if mid:
            row = db.execute("SELECT content,deleted_at FROM memory_records WHERE memory_id=?", (mid,)).fetchone()
            assert row["content"] == "" and row["deleted_at"] is not None
    with pytest.raises(RuntimeError, match="no longer pending"):
        runtime.store.decide_memory_proposal(
            pid, approver_actor=OWNER.storage_key(), allowed_approvers=frozenset({OWNER.storage_key()}),
            accept=True,
        )


@pytest.mark.parametrize("kind", ["other_member", "other_group", "other_assistant", "missing"])
def test_forget_rejects_foreign_items_without_revealing_existence(runtime, kind):
    store = runtime.other_store if kind == "other_assistant" else runtime.store
    principal = OTHER_GROUP if kind == "other_group" else GROUP
    actor = OWNER if kind == "other_member" else USER
    mid, _ = seed(store, principal=principal, actor=actor)
    identifier = "0" * 32 if kind == "missing" else mid
    assert not runtime.store.forget_own_memory(GROUP, USER.storage_key(), identifier)
    assert store.search_memory("own memory")[0]["memory_id"] == mid


async def test_export_requires_owner_approval_and_delivers_full_text_privately(runtime):
    content = "private export body " + "甲\n\x01" * 6500
    mid, _ = seed(runtime.store, content)
    seed(runtime.store, "foreign source must never leak", actor=OWNER)
    record = await runtime.request("/导出记忆")
    assert runtime.model.turns == []
    assert not any(content in text for _, text, _ in runtime.transport.sent)
    assert await runtime.approve(record) == "executed"
    exported = runtime.exported()
    assert exported["records"][0]["item_id"] == mid
    assert exported["records"][0]["content"] == content
    assert len([text for _, text, _ in runtime.transport.sent if text.startswith("记忆导出 ")]) > 1
    assert all("private export body" not in text for principal, text, _ in runtime.transport.sent
               if principal != PRIVATE)
    assert all("foreign source" not in text for _, text, _ in runtime.transport.sent)
    assert runtime.store.load(runtime.store.capture_session(GROUP)) == []
    assert await runtime.approve(record) == "denied"
    events = runtime.pipeline.audit.read(GROUP)
    assert "private export body" not in json.dumps(events)
    assert any(item["event"]["action"] == "memory_export_delivered" for item in events)
    assert runtime.pipeline.audit.verify(GROUP)


async def test_pending_candidate_can_be_forgotten_even_if_accepted_during_approval(runtime):
    _, pid = seed(runtime.store, accept=False)
    record = await runtime.request(f"/忘记 {pid}")
    assert runtime.store.proposal_state(pid) == "pending"
    runtime.store.decide_memory_proposal(
        pid, approver_actor=OWNER.storage_key(), allowed_approvers=frozenset({OWNER.storage_key()}),
        accept=True,
    )
    assert await runtime.approve(record) == "executed"
    assert runtime.store.search_memory("own memory") == []
    assert runtime.store.load(runtime.store.capture_session(GROUP)) == []
    assert any("已遗忘" in text for principal, text, _ in runtime.transport.sent if principal == GROUP)


@pytest.mark.parametrize("restriction", ["personal", "group", "assistant"])
@pytest.mark.parametrize("command", ["/导出记忆", "/忘记 " + "a" * 32])
async def test_memory_commands_obey_all_permission_layers(runtime, restriction, command):
    if restriction == "personal":
        runtime.repo.set_personal_policy(USER, denied_tools=frozenset(), tools_banned=True)
    elif restriction == "group":
        runtime.repo.set_group_policy(GROUP, allowed_tools=frozenset())
    else:
        assistant = runtime.repo.get_active_assistant(runtime.store.assistant_id)
        runtime.repo.update_assistant(assistant.assistant_id, name=assistant.name,
                                      config=AssistantConfig(tools=()), expected_revision=assistant.revision)
    assert await runtime.pipeline.handle_message(event(command)) == "tool_denied"
    assert runtime.transport.sent[-1][1] == "暂无权限"
    assert runtime.pipeline.approvals.list_by_state("pending") == []
    assert runtime.model.turns == []


@pytest.mark.parametrize("restriction", ["muted", "chat_banned"])
async def test_silence_precedes_privacy_commands(runtime, restriction):
    if restriction == "muted":
        runtime.repo.set_group_policy(GROUP, allowed_tools=None, muted=True)
    else:
        runtime.repo.set_personal_policy(USER, denied_tools=frozenset(), chat_banned=True)
    assert await runtime.pipeline.handle_message(event("/导出记忆")) == "silent"
    assert runtime.transport.sent == [] and runtime.model.turns == []
    assert runtime.store.list_sessions(GROUP) == []


@pytest.mark.parametrize("name,args", [("memory_export", {}), ("memory_forget", {"item_id": "f" * 32})])
async def test_model_cannot_see_or_invoke_command_only_capabilities(runtime, name, args):
    runtime.model.call = ToolCall(name, args)
    assert await runtime.pipeline.handle_message(event("hello")) == "tool_denied"
    assert {tool["name"] for tool in runtime.model.turns[-1].tools} == {"memory_propose"}
    assert runtime.pipeline.approvals.list_by_state("pending") == []
    assert runtime.transport.sent[-1][1] == "暂无权限"


@pytest.mark.parametrize("change", ["policy", "binding", "session"])
async def test_stale_approvals_never_export_or_delete(runtime, change):
    mid, _ = seed(runtime.store)
    record = await runtime.request(f"/忘记 {mid}")
    if change == "policy":
        runtime.repo.set_personal_policy(USER, denied_tools=frozenset(), tools_banned=True)
    elif change == "binding":
        runtime.repo.bind(GROUP, runtime.other_store.assistant_id)
    else:
        runtime.store.clear(runtime.store.capture_session(GROUP))
    assert await runtime.approve(record) == "denied"
    assert runtime.store.search_memory("own memory")[0]["memory_id"] == mid


async def test_private_delivery_stops_immediately_when_origin_policy_changes(runtime):
    seed(runtime.store, "sensitive export " + "x" * 19900)
    record = await runtime.request("/导出记忆")
    deliveries = []

    def revoke_after_first(principal, text):
        if text.startswith("记忆导出 "):
            deliveries.append(principal)
            runtime.repo.set_personal_policy(USER, denied_tools=frozenset(), tools_banned=True)

    runtime.transport.hook = revoke_after_first
    assert await runtime.approve(record) == "export_withheld"
    assert deliveries == [PRIVATE]
    assert runtime.pipeline.approvals.get_by_id(record.approval_id).result_code == "success"
    assert not any(text.startswith("记忆导出 ") for principal, text, _ in runtime.transport.sent
                   if principal != PRIVATE)


async def test_export_delivery_failure_keeps_execution_terminal_and_never_falls_back_to_group(runtime):
    seed(runtime.store, "export secret")
    record = await runtime.request("/导出记忆")

    def fail_private(principal, text):
        if principal == PRIVATE:
            raise ConnectionError("private messages unavailable")

    runtime.transport.hook = fail_private
    assert await runtime.approve(record) == "export_delivery_failed"
    assert runtime.pipeline.approvals.get_by_id(record.approval_id).result_code == "success"
    assert not any("export secret" in text for _, text, _ in runtime.transport.sent)
    assert await runtime.approve(record) == "denied"


async def test_private_source_and_empty_export_work_without_group_history(runtime):
    seed(runtime.store, "private-source secret", principal=PRIVATE)
    record = await runtime.request("/导出记忆", principal=PRIVATE)
    assert await runtime.approve(record) == "executed"
    assert runtime.exported()["records"][0]["content"] == "private-source secret"
    assert runtime.store.load(runtime.store.capture_session(PRIVATE)) == []


async def test_paginated_exports_preserve_each_complete_entry(runtime):
    first, _ = seed(runtime.store, "first entry")
    second, _ = seed(runtime.store, "second entry")
    first_record = await runtime.request("/导出记忆")
    assert await runtime.approve(first_record) == "executed"
    first_page = runtime.exported()
    runtime.transport.sent.clear()
    second_record = await runtime.request(first_page["next_command"])
    assert await runtime.approve(second_record) == "executed"
    second_page = runtime.exported()
    assert {first_page["records"][0]["item_id"], second_page["records"][0]["item_id"]} == {first, second}
    assert second_page["next_cursor"] is None


async def test_owner_still_requires_approval_and_cannot_export_other_senders(runtime):
    seed(runtime.store, "user secret")
    _, pid = seed(runtime.store, "owner pending", actor=OWNER, accept=False)
    record = await runtime.request("/导出记忆", actor=OWNER)
    assert runtime.pipeline.approvals.get_by_id(record.approval_id).state == "pending"
    assert await runtime.approve(record) == "executed"
    private_owner = PrincipalKey("onebot", "bot", "private", OWNER.actor_id)
    text = "".join(text.split("\n", 1)[1] for principal, text, _ in runtime.transport.sent
                   if principal == private_owner and text.startswith("记忆导出 "))
    assert json.loads(text)["records"][0]["item_id"] == pid
    assert "user secret" not in text


async def test_unbound_sources_and_missing_owners_never_execute_privacy_commands(runtime):
    unbound = PrincipalKey("onebot", "bot", "group", "unbound")
    assert await runtime.pipeline.handle_message(event("/导出记忆", principal=unbound)) == "unavailable"
    runtime.repo.set_principal_owner(GROUP, OWNER, enabled=False)
    mid, _ = seed(runtime.store)
    assert await runtime.pipeline.handle_message(event(f"/忘记 {mid}")) == "approval_required"
    assert runtime.transport.sent[-1][1] == "审批暂不可用，操作未执行"
    assert runtime.store.search_memory("own memory")[0]["memory_id"] == mid


async def test_rejected_privacy_request_never_runs(runtime):
    mid, _ = seed(runtime.store)
    record = await runtime.request(f"/忘记 {mid}")
    assert await runtime.pipeline.handle_message(event(
        f"/审批 {record.approval_id} 拒绝", actor=OWNER,
        principal=PrincipalKey("onebot", "bot", "private", OWNER.actor_id),
    )) == "rejected"
    assert runtime.store.search_memory("own memory")[0]["memory_id"] == mid
    assert await runtime.approve(record) == "denied"


async def test_privacy_execution_still_consumes_quota_and_releases_lease(runtime):
    record = await runtime.request("/导出记忆")
    assert await runtime.approve(record) == "executed"
    with db_connection(runtime.pipeline.quotas.path) as db:
        assert db.execute("SELECT COALESCE(SUM(calls),0) FROM quota_daily").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM quota_leases").fetchone()[0] == 0


def test_racing_candidate_confirmation_and_forgetting_cannot_resurrect_content(runtime):
    _, pid = seed(runtime.store, accept=False)

    def accept():
        try:
            runtime.store.decide_memory_proposal(
                pid, approver_actor=OWNER.storage_key(),
                allowed_approvers=frozenset({OWNER.storage_key()}), accept=True,
            )
        except RuntimeError:
            pass  # A concurrent forget rejected the candidate first.

    with ThreadPoolExecutor(max_workers=2) as pool:
        accepted = pool.submit(accept)
        forgotten = pool.submit(runtime.store.forget_own_memory, GROUP, USER.storage_key(), pid)
        accepted.result()
        assert forgotten.result()
    assert runtime.store.search_memory("own memory") == []
    assert runtime.store.export_own_memory(GROUP, USER.storage_key())["records"] == []


@pytest.mark.parametrize("command", ["/导出记忆 invalid", "/忘记", "/忘记 another-user all"])
async def test_malformed_commands_never_reach_model_or_approval(runtime, command):
    assert await runtime.pipeline.handle_message(event(command)) == "invalid_memory_command"
    assert "记忆命令格式" in runtime.transport.sent[-1][1]
    assert runtime.model.turns == []
    assert runtime.pipeline.approvals.list_by_state("pending") == []
