"""Review regressions use temporary databases, in-process HTTP and fake model/tool I/O."""

from __future__ import annotations

import io
import json
import time
from dataclasses import asdict
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from docx import Document
from fastapi.testclient import TestClient

from mimi.admin import ConsoleAuth, create_admin_app
from mimi.assistant.models import AssistantConfig
from mimi.assistant.repository import AssistantRepository
from mimi.audit.trail import AuditTrail
from mimi.memory.store import AssistantMemoryStore
from mimi.models.identity import Actor, PrincipalKey
from mimi.onebot.events import OneBotApprovalSignal, OneBotMessageEvent, parse_onebot_event
from mimi.pipeline import MessagePipeline, ModelReply, ToolCall
from mimi.tools.approvals import ApprovalStore
from mimi.tools.registry import ToolDefinition, ToolRegistry


@pytest.fixture
def review_admin(tmp_path):
    repository = AssistantRepository(tmp_path / "registry.sqlite3")
    audit = AuditTrail(tmp_path)
    app = create_admin_app(
        repository=repository,
        audit=audit,
        approvals=ApprovalStore(tmp_path / "approvals.sqlite3"),
        auth=ConsoleAuth(tmp_path / "console.sqlite3"),
        data_dir=str(tmp_path),
    )
    with TestClient(app) as client:
        password = "temporary review test password"
        assert client.post("/api/setup", json={"password": password}).status_code == 201
        login = client.post("/api/login", json={"password": password})
        assert login.status_code == 200
        client.headers["Authorization"] = f"Bearer {login.json()['token']}"
        yield SimpleNamespace(client=client, repo=repository, audit=audit, root=tmp_path)


def review_message(*, peer="review-group", actor="requester", scope="group", text="hello"):
    payload = {
        "post_type": "message",
        "message_type": scope,
        "user_id": actor,
        "message": text,
    }
    if scope == "group":
        payload["group_id"] = peer
    event = parse_onebot_event(payload, bot_id="review-bot")
    assert isinstance(event, OneBotMessageEvent)
    return event


class ReviewTransport:
    def __init__(self):
        self.sent = []

    async def send_text(self, principal, text):
        message_id = f"review-message-{len(self.sent) + 1}"
        self.sent.append((principal, text, message_id))
        return message_id


class ReviewResponder:
    def __init__(self):
        self.turns = []
        self.hook = None
        self.tool_name = None
        self.text = "review response"

    async def respond(self, turn):
        self.turns.append(turn)
        if self.hook is not None:
            await self.hook(turn)
        if self.tool_name is not None and not turn.tool_results:
            return ModelReply(tool_calls=(ToolCall(self.tool_name, {"text": turn.user_text}),))
        return ModelReply(self.text)


@pytest.fixture
def review_pipeline(tmp_path):
    repository = AssistantRepository(tmp_path / "registry.sqlite3")
    registry = ToolRegistry()
    responder, transport = ReviewResponder(), ReviewTransport()
    calls, outputs = [], {}
    schema = {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}

    def register(name, *, high_risk=False):
        async def handler(context, arguments):
            calls.append((name, context, arguments))
            return outputs.get(name, "executed safely")

        registry.register(ToolDefinition(name, "local test double", schema, handler,
                                         high_risk=high_risk))

    register("echo")
    register("shell", high_risk=True)
    register("render_docx")
    pipeline = MessagePipeline(
        repository=repository,
        data_dir=tmp_path,
        registry=registry,
        approvals=ApprovalStore(tmp_path / "approvals.sqlite3"),
        audit=AuditTrail(tmp_path),
        responder=responder,
        transport=transport,
        runtime_tools=lambda state: frozenset({"echo", "shell", "render_docx"}),
    )
    assistant = repository.create_assistant(
        "Review assistant", AssistantConfig(tools=("echo", "shell", "render_docx")),
    )
    repository.bind(review_message().principal, assistant.assistant_id)
    return SimpleNamespace(
        pipeline=pipeline, repo=repository, assistant=assistant, model=responder,
        transport=transport, calls=calls, outputs=outputs, root=tmp_path,
    )


def review_template_bytes():
    document = Document()
    document.add_heading("Report", level=1)
    document.add_paragraph("{{body}}")
    stream = io.BytesIO()
    document.save(stream)
    return stream.getvalue()


def publish_review_task(env, *, template, required_headings=("Report",)):
    admin = Actor("onebot", "review-admin")
    env.repo.set_admin(admin, enabled=True)
    store = env.pipeline.artifact_store(env.assistant.assistant_id)
    rule = store.stage_rule(
        admin, "report", "Use the required sections.", source="regression test",
        required_headings=required_headings,
    )
    template_version = None
    hashes = {rule.version_id: rule.sha256}
    if template:
        template_version = store.stage_template(
            admin, "report", review_template_bytes(), source="regression test",
        )
        hashes[template_version.version_id] = template_version.sha256
    return store.activate(
        admin, "report", rule_id=rule.version_id,
        template_id=template_version.version_id if template_version else None,
        expected_revision=0, confirmed_hashes=hashes,
    )


@pytest.mark.parametrize("entrypoint", ["message", "signal"])
@pytest.mark.parametrize("command", [
    "/审批 missing-review-approval 允许",
    "/审批 missing-review-approval 拒绝",
    "[CQ:reply,id=missing-review-card] /同意",
    "[CQ:reply,id=missing-review-card] /拒绝",
], ids=["explicit-allow", "explicit-deny", "quoted-allow", "quoted-deny"])
async def test_muted_group_approval_commands_are_silent_before_lookup(
    review_pipeline, monkeypatch, entrypoint, command,
):
    env = review_pipeline
    event = review_message(text=command)
    assert event.approval_command is not None
    env.repo.set_group_policy(event.principal, allowed_tools=None, muted=True)
    lookup = Mock(side_effect=AssertionError("muted approval must not be looked up"))
    monkeypatch.setattr(env.pipeline.approvals, "get_by_id", lookup)
    monkeypatch.setattr(env.pipeline.approvals, "find_delivery", lookup)
    if entrypoint == "message":
        result = await env.pipeline.handle_message(event)
    else:
        result = await env.pipeline.handle_approval(OneBotApprovalSignal(
            event.principal, event.actor, event.approval_command, event.message_id,
        ))
    assert result == "silent"
    lookup.assert_not_called()
    assert env.transport.sent == []
    assert env.model.turns == []
    assert env.calls == []
    assert not (env.root / "assistants").exists()


async def test_personally_banned_approval_command_has_no_reply_or_lookup(
    review_pipeline, monkeypatch,
):
    env = review_pipeline
    event = review_message(scope="private", text="/审批 missing-review-approval 允许")
    env.repo.set_personal_policy(event.actor, denied_tools=frozenset(), chat_banned=True)
    lookup = Mock(side_effect=AssertionError("banned actor must not reach approval lookup"))
    monkeypatch.setattr(env.pipeline.approvals, "get_by_id", lookup)
    assert await env.pipeline.handle_message(event) == "silent"
    lookup.assert_not_called()
    assert env.transport.sent == [] and env.model.turns == [] and env.calls == []
    assert not (env.root / "assistants").exists()


@pytest.mark.parametrize("body", [
    {},
    {"name": "Unexpected rename"},
    {"name": "Unexpected rename", "expected_revision": 1},
], ids=["empty-body", "name-only", "name-and-revision"])
def test_assistant_put_requires_config_and_preserves_existing_state(review_admin, body):
    env = review_admin
    assistant = env.repo.create_assistant(
        "Existing", AssistantConfig(system_prompt="Keep this persona", tools=("echo",), daily_calls=7),
    )
    child = env.repo.create_assistant("Child", AssistantConfig(parent_id=assistant.assistant_id))
    endpoint = f"/api/assistants/{assistant.assistant_id}"
    before = env.client.get(endpoint).json()
    fingerprint = env.repo.configuration_fingerprint()
    child_config = env.repo.resolve_config(child.assistant_id)
    response = env.client.put(endpoint, json=body)
    assert response.status_code == 422
    assert env.client.get(endpoint).json() == before
    assert env.repo.configuration_fingerprint() == fingerprint
    assert env.repo.resolve_config(child.assistant_id) == child_config


@pytest.mark.parametrize("config", [None, [], "invalid"], ids=["null", "array", "text"])
def test_assistant_put_rejects_non_object_config_without_resetting_it(review_admin, config):
    env = review_admin
    assistant = env.repo.create_assistant("Existing", AssistantConfig(tools=("echo",)))
    response = env.client.put(f"/api/assistants/{assistant.assistant_id}", json={
        "name": "Replacement", "config": config, "expected_revision": assistant.revision,
    })
    assert response.status_code == 422
    assert env.repo.get_active_assistant(assistant.assistant_id) == assistant


@pytest.mark.parametrize("assistant_state", ["unknown", "inactive"])
@pytest.mark.parametrize("operation", [
    "active", "list", "stage-rule", "stage-template", "activate",
])
def test_rules_endpoints_reject_unavailable_assistants_without_artifact_directories(
    review_admin, assistant_state, operation,
):
    env = review_admin
    assistant_id = "f" * 32
    if assistant_state == "inactive":
        assistant = env.repo.create_assistant("Inactive")
        assistant_id = assistant.assistant_id
        env.repo.deactivate_assistant(assistant_id, expected_revision=assistant.revision)
    base = f"/api/rules/{assistant_id}/report"
    assert not (env.root / "assistants").exists()
    if operation == "active":
        response = env.client.get(base + "/active")
    elif operation == "list":
        response = env.client.get(base)
    elif operation == "stage-rule":
        response = env.client.post(base + "/rule", json={
            "text": "Report rules", "source": "test", "required_headings": ["Report"],
        })
    elif operation == "stage-template":
        response = env.client.post(base + "/template", content=review_template_bytes(), headers={
            "Content-Type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        })
    else:
        response = env.client.post(base + "/activate", json={
            "rule_id": "absent-rule", "template_id": None, "expected_revision": 0,
            "confirmed_hashes": {"absent-rule": "0" * 64},
        })
    assert response.status_code == 404
    assert not (env.root / "assistants").exists()


def review_binding_change(env, already_bound):
    principal = PrincipalKey("onebot", "review-bot", "group", "binding-group")
    original = env.repo.create_assistant("Original", AssistantConfig(tools=("echo",)))
    parent = env.repo.create_assistant("Target parent", AssistantConfig(tools=("echo",)))
    target = env.repo.create_assistant("Target", AssistantConfig(parent_id=parent.assistant_id))
    before = env.repo.bind(principal, original.assistant_id) if already_bound else None
    body = {**asdict(principal), "assistant_id": target.assistant_id,
            "expected_revision": before.revision if before else 0}
    return principal, original, target, parent, before, body


@pytest.mark.parametrize("already_bound", [False, True], ids=["first-bind", "binding-change"])
@pytest.mark.parametrize("revision", ["omitted", None, True, "0", -1, 99],
                         ids=["missing", "null", "boolean", "text", "negative", "stale"])
def test_binding_authority_changes_require_an_exact_revision(
    review_admin, already_bound, revision,
):
    env = review_admin
    principal, _, _, _, before, body = review_binding_change(env, already_bound)
    if revision == "omitted":
        del body["expected_revision"]
    else:
        body["expected_revision"] = revision
    response = env.client.put("/api/bindings", json=body)
    assert response.status_code == 409
    assert env.repo.get_binding(principal) == before


@pytest.mark.parametrize("already_bound", [False, True], ids=["first-bind", "binding-change"])
def test_binding_authority_changes_require_confirmation_and_reject_replay(
    review_admin, already_bound,
):
    env = review_admin
    principal, original, target, _, before, body = review_binding_change(env, already_bound)
    pending = env.client.put("/api/bindings", json=body)
    assert pending.status_code == 409
    assert pending.json()["detail"] == "permission_expansion_requires_confirmation"
    assert env.repo.get_binding(principal) == before
    challenge = pending.json()["challenge_id"]
    confirmed = {**body, "challenge_id": challenge}
    applied = env.client.put("/api/bindings", json=confirmed)
    assert applied.status_code == 200
    binding = env.repo.get_binding(principal)
    assert binding.assistant_id == target.assistant_id
    assert binding.revision == body["expected_revision"] + 1 == applied.json()["revision"]
    assert env.client.put("/api/bindings", json=confirmed).status_code == 409
    assert env.repo.get_binding(principal) == binding
    # A used challenge must also fail when the caller supplies the current revision.
    restored = env.repo.bind(principal, original.assistant_id, expected_revision=binding.revision)
    replay = env.client.put("/api/bindings", json={
        **confirmed, "expected_revision": restored.revision,
    })
    assert replay.status_code == 409
    assert env.repo.get_binding(principal) == restored


@pytest.mark.parametrize("already_bound", [False, True], ids=["first-bind", "binding-change"])
@pytest.mark.parametrize("changed_config", ["target", "inherited-parent"])
def test_configuration_changes_invalidate_pending_binding_confirmation(
    review_admin, already_bound, changed_config,
):
    env = review_admin
    principal, _, target, parent, before, body = review_binding_change(env, already_bound)
    pending = env.client.put("/api/bindings", json=body)
    assert pending.status_code == 409
    changed = target if changed_config == "target" else parent
    env.repo.update_assistant(
        changed.assistant_id, name=changed.name,
        config=AssistantConfig(system_prompt="New persona", tools=("echo",)),
        expected_revision=changed.revision,
    )
    stale = env.client.put("/api/bindings", json={
        **body, "challenge_id": pending.json()["challenge_id"],
    })
    assert stale.status_code == 409
    assert env.repo.get_binding(principal) == before
    fresh = env.client.put("/api/bindings", json=body)
    assert fresh.status_code == 409
    applied = env.client.put("/api/bindings", json={
        **body, "challenge_id": fresh.json()["challenge_id"],
    })
    assert applied.status_code == 200
    assert env.repo.get_binding(principal).assistant_id == target.assistant_id


@pytest.mark.parametrize("tamper", ["target", "principal"])
def test_binding_challenge_cannot_be_retargeted(review_admin, tamper):
    env = review_admin
    principal, original, _, _, before, body = review_binding_change(env, False)
    pending = env.client.put("/api/bindings", json=body)
    assert pending.status_code == 409
    modified = {**body, "challenge_id": pending.json()["challenge_id"]}
    if tamper == "target":
        modified["assistant_id"] = original.assistant_id
    else:
        modified["peer_id"] = "another-binding-group"
    response = env.client.put("/api/bindings", json=modified)
    assert response.status_code == 409
    assert env.repo.get_binding(principal) == before
    assert env.repo.list_bindings() == []


def test_expired_binding_challenge_cannot_create_a_route(review_admin, monkeypatch):
    env = review_admin
    principal, _, _, _, _, body = review_binding_change(env, False)
    now = int(time.time())
    pending = env.client.put("/api/bindings", json=body)
    assert pending.status_code == 409
    monkeypatch.setattr("mimi.assistant.repository.time.time", lambda: now + 601)
    expired = env.client.put("/api/bindings", json={
        **body, "challenge_id": pending.json()["challenge_id"],
    })
    assert expired.status_code == 409
    assert env.repo.get_binding(principal) is None


@pytest.mark.parametrize("also_principal_owner", [False, True], ids=["global-only", "global-and-local"])
def test_global_owner_cannot_be_reported_removed_from_one_principal(
    review_admin, also_principal_owner,
):
    env = review_admin
    principal = PrincipalKey("onebot", "review-bot", "group", "owner-group")
    actor = Actor("onebot", "global-owner")
    env.repo.set_owner(actor, enabled=True)
    if also_principal_owner:
        env.repo.set_principal_owner(principal, actor, enabled=True)
    before = env.client.get("/api/owners", params=asdict(principal)).json()
    response = env.client.put("/api/owners", json={
        "principal": asdict(principal), "actor": asdict(actor), "enabled": False,
    })
    after = env.client.get("/api/owners", params=asdict(principal)).json()
    assert after == before
    assert actor in env.repo.owners_for(principal)
    assert response.status_code == 409, response.text


@pytest.mark.parametrize("changed_actor", ["unrelated", "requester"])
@pytest.mark.parametrize("uses_tool", [False, True], ids=["reply", "tool-and-reply"])
async def test_personal_policy_invalidation_is_scoped_to_the_request_actor(
    review_pipeline, changed_actor, uses_tool,
):
    env = review_pipeline
    if uses_tool:
        env.model.tool_name = "echo"

    async def change_policy(turn):
        env.model.hook = None
        env.repo.set_personal_policy(Actor("onebot", changed_actor), denied_tools=frozenset({"echo"}))

    env.model.hook = change_policy
    status = await env.pipeline.handle_message(review_message())
    store = env.pipeline.memory_store(env.assistant.assistant_id)
    history = store.load(store.capture_session(review_message().principal))
    if changed_actor == "requester":
        assert status == "stale"
        assert env.transport.sent == [] and env.calls == [] and history == []
    else:
        assert status == "replied"
        assert [entry["content"] for entry in history] == ["hello", env.model.text]
        assert [text for _, text, _ in env.transport.sent] == [env.model.text]
        assert len(env.calls) == int(uses_tool)
        assert env.repo.get_policy_snapshot(
            review_message().principal, Actor("onebot", "requester"),
        ).personal.denied_tools == frozenset()


@pytest.mark.parametrize("changed_actor", ["unrelated", "requester"])
@pytest.mark.parametrize("restriction", ["tool", "chat"])
async def test_pending_approval_tracks_requester_policy_without_unrelated_actor_interference(
    review_pipeline, changed_actor, restriction,
):
    env = review_pipeline
    owner = Actor("onebot", "approval-owner")
    env.repo.set_principal_owner(review_message().principal, owner, enabled=True)
    env.model.tool_name = "shell"
    assert await env.pipeline.handle_message(review_message()) == "approval_required"
    card = next(item for item in env.transport.sent if item[0].scope == "private")
    record = env.pipeline.approvals.find_delivery(
        card[0].storage_key(), card[2], owner.storage_key(),
    )
    env.repo.set_personal_policy(
        Actor("onebot", changed_actor),
        denied_tools=frozenset({"shell"}) if restriction == "tool" else frozenset(),
        chat_banned=restriction == "chat",
    )
    decision = review_message(actor=owner.actor_id, scope="private",
                              text=f"/审批 {record.approval_id} 允许")
    result = await env.pipeline.handle_message(decision)
    if changed_actor == "requester":
        assert result == "denied"
        assert env.calls == []
        assert env.pipeline.approvals.get_by_id(record.approval_id).state != "consumed"
    else:
        assert result == "executed"
        assert len(env.calls) == 1
        assert env.calls[0][1].actor == Actor("onebot", "requester")
        assert env.pipeline.approvals.get_by_id(record.approval_id).state == "consumed"
        assert await env.pipeline.handle_message(decision) == "denied"
        assert len(env.calls) == 1


@pytest.mark.parametrize("named_session", [False, True], ids=["default-session", "named-session"])
@pytest.mark.parametrize("expiry_offset", [-1, 0, 1], ids=["before-expiry", "at-expiry", "after-expiry"])
def test_switching_an_inactive_session_obeys_ttl_and_never_revives_its_generation(
    tmp_path, monkeypatch, named_session, expiry_offset,
):
    now = [10_000]
    monkeypatch.setattr("mimi.memory.store.time.time", lambda: now[0])
    store = AssistantMemoryStore(tmp_path, "a" * 32, session_ttl_seconds=60)
    principal = PrincipalKey("onebot", "review-bot", "private", "session-user")
    old = store.create_session(principal) if named_session else store.capture_session(principal)
    assert store.append(old, [{"role": "user", "content": "expired session secret"}])
    now[0] += 30
    current = store.create_session(principal)
    assert store.append(current, [{"role": "user", "content": "current session text"}])
    assert not store.is_current(old)
    now[0] = 10_060 + expiry_offset
    switched = store.switch_session(principal, old.session_id)
    assert switched.generation != old.generation
    assert store.is_current(switched) and not store.is_current(current)
    contents = [item["content"] for item in store.load(switched)]
    assert contents == (["expired session secret"] if expiry_offset < 0 else [])
    assert not store.append(old, [{"role": "assistant", "content": "late old write"}])
    assert not store.append(current, [{"role": "assistant", "content": "late current write"}])
    restored = store.switch_session(principal, current.session_id)
    assert [item["content"] for item in store.load(restored)] == ["current session text"]
    assert store.append(restored, [{"role": "assistant", "content": "fresh write"}])


@pytest.mark.parametrize("decision", ["accepted", "rejected", "expired"])
def test_memory_proposals_api_exposes_pending_and_decision_state(
    review_admin, monkeypatch, decision,
):
    env = review_admin
    assistant = env.repo.create_assistant("Memory assistant")
    store = AssistantMemoryStore(env.root, assistant.assistant_id)
    principal = PrincipalKey("onebot", "review-bot", "group", "memory-group")
    now = int(time.time())
    proposal = store.propose_memory(
        principal=principal, actor_id=Actor("onebot", "source-user").storage_key(),
        request_id="source-review-request", content="review memory fact", ttl_seconds=60,
    )
    base = f"/api/memory/{assistant.assistant_id}"
    listing = env.client.get(base + "/proposals")
    assert listing.status_code == 200
    assert len(listing.json()) == 1
    assert listing.json()[0]["proposal_id"] == proposal
    assert listing.json()[0]["state"] == "pending"
    assert env.client.get(base).json() == []
    if decision == "expired":
        monkeypatch.setattr("mimi.memory.store.time.time", lambda: now + 61)
    response = env.client.post(base + f"/proposals/{proposal}/decision", json={
        "accept": decision != "rejected",
    })
    assert response.status_code == 200
    result = response.json()
    assert result["state"] == decision
    assert result["accepted"] is (decision == "accepted")
    assert bool(result["memory_id"]) is (decision == "accepted")
    assert env.client.get(base + "/proposals").json() == []
    records = env.client.get(base).json()
    assert len(records) == int(decision == "accepted")
    if records:
        assert records[0]["content"] == "review memory fact"
    replay = env.client.post(base + f"/proposals/{proposal}/decision", json={"accept": True})
    assert replay.status_code == 409


@pytest.mark.parametrize("model_text", [
    "文档已生成：fabricated-review.docx", "Report\nThe document has been generated.", "",
], ids=["fabricated-path", "required-heading-present", "empty-reply"])
async def test_template_document_cannot_claim_generation_from_model_text_alone(
    review_pipeline, model_text,
):
    env = review_pipeline
    task = publish_review_task(env, template=True)
    env.model.text = model_text
    status = await env.pipeline.handle_message(review_message(text="/文档 report draft body"))
    assert status == "document_not_rendered"
    assert env.calls == []
    assert env.model.turns[0].fixed_task == task
    replies = [text for _, text, _ in env.transport.sent]
    assert len(replies) == 1 and "文档未生成" in replies[0]
    assert "fabricated-review.docx" not in replies[0]
    assert list(env.root.rglob("*.docx")) == []
    store = env.pipeline.memory_store(env.assistant.assistant_id)
    history = store.load(store.capture_session(review_message().principal))
    assert history[-1]["content"] == replies[0]


@pytest.mark.parametrize("result_kind", [
    "other-tool", "not-an-object", "unvalidated", "missing-validation", "wrong-rule",
    "wrong-template", "missing-path", "nontext-path", "valid",
])
async def test_template_document_success_requires_matching_validated_render_tool_result(
    review_pipeline, result_kind,
):
    """Exercise the pipeline's trusted-tool boundary, without a renderer or filesystem tool."""
    env = review_pipeline
    task = publish_review_task(env, template=True)
    output = {
        "format_validated": True, "rule_version": task.rule.version_id,
        "template_version": task.template.version_id, "path": "trusted-render-result.docx",
    }
    env.model.tool_name = "echo" if result_kind == "other-tool" else "render_docx"
    if result_kind == "not-an-object":
        output = "The document was generated successfully"
    elif result_kind == "unvalidated":
        output["format_validated"] = False
    elif result_kind == "missing-validation":
        del output["format_validated"]
    elif result_kind == "wrong-rule":
        output["rule_version"] = "unrelated-rule-version"
    elif result_kind == "wrong-template":
        output["template_version"] = "unrelated-template-version"
    elif result_kind == "missing-path":
        del output["path"]
    elif result_kind == "nontext-path":
        output["path"] = 42
    env.outputs[env.model.tool_name] = output
    env.model.text = "Model claims success without checking its own result"
    status = await env.pipeline.handle_message(review_message(text="/文档 report draft body"))
    assert len(env.calls) == 1
    assert len(env.model.turns) == 2
    assert env.model.turns[-1].tool_results[0]["result"] == output
    assert env.model.text not in env.transport.sent[-1][1]
    if result_kind == "valid":
        assert status == "document_rendered"
        assert "trusted-render-result.docx" in env.transport.sent[-1][1]
        assert task.rule.version_id in env.transport.sent[-1][1]
        assert task.template.version_id in env.transport.sent[-1][1]
    else:
        assert status == "document_not_rendered"
        assert "文档未生成" in env.transport.sent[-1][1]
        assert "trusted-render-result.docx" not in env.transport.sent[-1][1]


@pytest.mark.parametrize("text, valid", [
    ("正文没有必需章节", False),
    ("Report\n正文缺少结论", False),
    ("Findings\n正文缺少报告标题", False),
    ("Report\nFindings\n正文包含全部必需章节", True),
], ids=["all-missing", "second-missing", "first-missing", "all-present"])
async def test_rule_only_document_requires_every_configured_heading(review_pipeline, text, valid):
    env = review_pipeline
    task = publish_review_task(env, template=False, required_headings=("Report", "Findings"))
    env.model.text = text
    status = await env.pipeline.handle_message(review_message(text="/文档 report draft body"))
    assert env.model.turns[0].fixed_task == task
    assert task.template is None
    assert env.calls == []
    if valid:
        assert status == "replied"
        assert env.transport.sent[-1][1] == text
    else:
        assert status == "document_invalid"
        assert env.transport.sent[-1][1] != text
        assert "必需章节" in env.transport.sent[-1][1]


@pytest.mark.parametrize("source_scope", ["group", "private"])
@pytest.mark.parametrize("uses_tool", [False, True], ids=["initial-turn", "including-tool-followup"])
async def test_shared_memories_reach_model_without_source_identity_metadata(
    review_pipeline, source_scope, uses_tool,
):
    env = review_pipeline
    source = PrincipalKey("onebot", "source-only-bot", source_scope, "source-only-peer")
    source_actor = Actor("onebot", "source-only-actor").storage_key()
    source_request = "source-only-review-request"
    store = env.pipeline.memory_store(env.assistant.assistant_id)
    proposal = store.propose_memory(
        principal=source, actor_id=source_actor, request_id=source_request,
        content="approved shared review fact",
    )
    memory_id = store.decide_memory_proposal(
        proposal, approver_actor="review-owner", allowed_approvers=frozenset({"review-owner"}),
        accept=True,
    )
    original_record = store.list_memory()[0]
    assert original_record["source_principal"] == source.storage_key()
    assert original_record["source_actor"] == source_actor
    assert original_record["source_request"] == source_request
    if uses_tool:
        env.model.tool_name = "echo"
    assert await env.pipeline.handle_message(review_message(text="shared review fact")) == "replied"
    assert len(env.model.turns) == (2 if uses_tool else 1)
    for turn in env.model.turns:
        assert len(turn.memories) == 1
        memory = turn.memories[0]
        assert memory["memory_id"] == memory_id
        assert memory["content"] == "approved shared review fact"
        assert memory["created_at"] == original_record["created_at"]
        assert {"source_principal", "source_actor", "source_request"}.isdisjoint(memory)
        encoded = json.dumps(memory, ensure_ascii=False)
        for source_secret in ("source-only-bot", "source-only-peer", "source-only-actor", source_request):
            assert source_secret not in encoded
    # Privacy filtering belongs at model delivery; administrators keep provenance for audit/deletion.
    assert store.list_memory()[0] == original_record
