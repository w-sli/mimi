"""Full OneBot receive/model/reply/API-echo loop over an in-memory WebSocket."""

import asyncio
import json

from test_onebot import FakeWebSocket

from mimi.app import AssistantRuntime
from mimi.assistant.models import AssistantConfig
from mimi.models.identity import Actor, PrincipalKey
from mimi.pipeline import ModelReply, ToolCall
from mimi.tools.registry import ToolDefinition, ToolRegistry


class FakeModel:
    def __init__(self, tool=None):
        self.turns = []
        self.tool = tool

    async def respond(self, turn):
        self.turns.append(turn)
        if self.tool:
            return ModelReply(tool_calls=(ToolCall(self.tool, {}),))
        return ModelReply(f"{turn.system_prompt}: {turn.user_text}")


async def outbound(websocket, *, message_id):
    request = json.loads(await asyncio.wait_for(websocket.outgoing.get(), 2))
    await websocket.feed({"echo": request["echo"], "status": "ok", "retcode": 0,
                          "data": {"message_id": message_id}})
    return request


async def test_runtime_replies_using_native_text_segments_and_handles_api_echo(tmp_path):
    model = FakeModel()
    runtime = AssistantRuntime(tmp_path, responder=model, allowed_bot_ids=frozenset({"bot1"}))
    principal = PrincipalKey("onebot", "bot1", "group", "g1")
    assistant = runtime.repository.create_assistant("A", AssistantConfig(system_prompt="Persona A"))
    runtime.repository.bind(principal, assistant.assistant_id)
    websocket = FakeWebSocket({"X-Self-ID": "bot1", "X-Client-Role": "Universal",
                               "Authorization": "Bearer " + runtime.onebot.access_token})
    connection = asyncio.create_task(runtime.onebot.handle_connection(websocket))
    try:
        await websocket.feed({"post_type": "message", "message_type": "group", "group_id": "g1",
                              "user_id": "member", "message_id": "incoming1",
                              "message": "[CQ:at,qq=all]hello"})
        reply = await outbound(websocket, message_id="reply1")
        assert reply["action"] == "send_group_msg"
        assert reply["params"]["group_id"] == "g1"
        assert reply["params"]["message"] == [{"type": "text", "data": {"text": "Persona A:  hello"}}]
        # Waiting for the next reply also verifies that the first echo was consumed and
        # its history was committed before this second request was processed.
        await websocket.feed({"post_type": "message", "message_type": "group", "group_id": "g1",
                              "user_id": "other", "message_id": "incoming2", "message": "second"})
        await outbound(websocket, message_id="reply2")
        assert model.turns[-1].history[0]["content"] == " hello"
        assert model.turns[-1].context.actor.actor_id == "other"
    finally:
        await runtime.close()
        await asyncio.wait_for(connection, 2)
    assert runtime.audit.verify(principal)


async def test_runtime_approval_roundtrip_uses_owner_private_reply_and_original_requester(tmp_path):
    registry = ToolRegistry()
    called = asyncio.Event()
    contexts = []
    async def operation(context, arguments):
        contexts.append(context)
        called.set()
        return "safe result"
    registry.register(ToolDefinition("shell", "high risk test", {"type": "object"},
                                     operation, high_risk=True))
    runtime = AssistantRuntime(tmp_path, responder=FakeModel("shell"), registry=registry,
                               allowed_bot_ids=frozenset({"bot1"}))
    principal = PrincipalKey("onebot", "bot1", "group", "g1")
    assistant = runtime.repository.create_assistant("A", AssistantConfig(tools=("shell",)))
    runtime.repository.bind(principal, assistant.assistant_id)
    runtime.repository.set_principal_owner(principal, Actor("onebot", "owner"), enabled=True)
    websocket = FakeWebSocket({"X-Self-ID": "bot1", "X-Client-Role": "Universal",
                               "Authorization": "Bearer " + runtime.onebot.access_token})
    connection = asyncio.create_task(runtime.onebot.handle_connection(websocket))
    try:
        await websocket.feed({"post_type": "message", "message_type": "group", "group_id": "g1",
                              "user_id": "requester", "message_id": "operation1",
                              "message": "operate"})
        card = await outbound(websocket, message_id="card1")
        assert card["action"] == "send_private_msg" and card["params"]["user_id"] == "owner"
        notice = await outbound(websocket, message_id="notice1")
        assert notice["action"] == "send_group_msg"
        assert not called.is_set()
        await websocket.feed({"post_type": "message", "message_type": "private", "user_id": "owner",
                              "message_id": "approval-response1",
                              "message": "[CQ:reply,id=card1] /同意"})
        await asyncio.wait_for(called.wait(), 2)
        result = await outbound(websocket, message_id="result1")
        assert result["params"]["message"][0]["data"]["text"] == "safe result"
        confirmation = await outbound(websocket, message_id="confirmation1")
        assert confirmation["params"]["user_id"] == "owner"
        assert len(contexts) == 1 and contexts[0].actor.actor_id == "requester"
    finally:
        await runtime.close()
        await asyncio.wait_for(connection, 2)


async def test_network_switch_removes_network_schema_and_revokes_captured_authority(tmp_path):
    registry = ToolRegistry()
    registry.register(ToolDefinition("fetch", "HTTP", {"type": "object"}, lambda c, a: None,
                                     network_access=True))
    runtime = AssistantRuntime(tmp_path, responder=FakeModel(), registry=registry)
    principal = PrincipalKey("onebot", "bot1", "group", "g1")
    assistant = runtime.repository.create_assistant("A", AssistantConfig(tools=("fetch",)))
    runtime.repository.bind(principal, assistant.assistant_id)
    captured = await runtime.pipeline.authorizer.capture(principal, Actor("onebot", "user"))
    assert captured.decision.allowed_tools == frozenset({"fetch"})
    runtime.repository.set_network_mode("disabled", can_direct_isolate=False)
    current = await runtime.pipeline.authorizer.capture(principal, Actor("onebot", "user"))
    assert current.decision.allowed_tools == frozenset()
    import pytest
    with pytest.raises(PermissionError):
        await runtime.pipeline.authorizer.ensure_current(captured.context)
    await runtime.close()
