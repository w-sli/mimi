"""Fake-only tests for the OneBot v11 reverse WebSocket adapter."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest

from mimi.models.identity import Actor, PrincipalKey
from mimi.onebot import (
    ApprovalCommand,
    ApprovalDecision,
    OneBotMessageEvent,
    OneBotProtocolError,
    OneBotRequestEvent,
    OneBotReverseWebSocketClient,
    OneBotReverseWebSocketServer,
    parse_onebot_event,
)


class FakeWebSocket:
    _CLOSED = object()

    def __init__(self, headers: dict[str, str] | None = None) -> None:
        self.request = SimpleNamespace(headers=headers or {})
        self.incoming: asyncio.Queue[object] = asyncio.Queue()
        self.outgoing: asyncio.Queue[str] = asyncio.Queue()
        self.recv_started = asyncio.Event()
        self.closed = False
        self.close_code: int | None = None
        self.close_reason: str | None = None
        self.close_count = 0

    async def send(self, data: str) -> None:
        await self.outgoing.put(data)

    async def recv(self) -> str | bytes | None:
        self.recv_started.set()
        frame = await self.incoming.get()
        return None if frame is self._CLOSED else frame  # type: ignore[return-value]

    async def close(self, code: int = 1000, reason: str = "") -> None:
        if not self.closed:
            self.closed = True
            self.close_count += 1
            self.close_code = code
            self.close_reason = reason
            await self.incoming.put(self._CLOSED)

    async def feed(self, frame: dict | str | bytes) -> None:
        if isinstance(frame, dict):
            frame = json.dumps(frame)
        await self.incoming.put(frame)


class FakeAudit:
    def __init__(self) -> None:
        self.events: list[tuple[PrincipalKey, dict]] = []

    async def append(self, principal: PrincipalKey, event: dict) -> str:
        self.events.append((principal, event))
        return "audit-hash"


def test_group_message_uses_header_bot_and_event_sender_identity() -> None:
    event = parse_onebot_event(
        {
            "post_type": "message",
            "message_type": "group",
            "self_id": 42,
            "group_id": 900,
            "user_id": 123,
            "message_id": 7,
            "message": "[CQ:at,qq=42] /审批 approval_1 允许",
        },
        bot_id="42",
    )

    assert isinstance(event, OneBotMessageEvent)
    assert event.principal == PrincipalKey("onebot", "42", "group", "900")
    assert event.actor == Actor("onebot", "123")
    assert event.at_bot
    assert event.approval_command == ApprovalCommand(
        "approval_1", ApprovalDecision.ALLOW, "explicit",
    )


def test_private_message_principal_is_sender_and_does_not_need_a_mention() -> None:
    event = parse_onebot_event(
        {
            "post_type": "message",
            "message_type": "private",
            "user_id": 123,
            "message": [{"type": "text", "data": {"text": "hello"}}],
        },
        bot_id="42",
    )

    assert isinstance(event, OneBotMessageEvent)
    assert event.principal == PrincipalKey("onebot", "42", "private", "123")
    assert event.actor == Actor("onebot", "123")
    assert not event.at_bot
    assert event.text == "hello"


def test_quoted_approval_command_requires_reply_segment() -> None:
    event = parse_onebot_event(
        {
            "post_type": "message",
            "message_type": "group",
            "group_id": "g1",
            "user_id": "u1",
            "message_id": "m2",
            "message": [
                {"type": "reply", "data": {"id": "card-9"}},
                {"type": "text", "data": {"text": "/拒绝"}},
            ],
        },
        bot_id="bot1",
    )
    assert isinstance(event, OneBotMessageEvent)
    assert event.approval_command == ApprovalCommand(
        None, ApprovalDecision.DENY, "quoted", "card-9",
    )

    unquoted = parse_onebot_event(
        {
            "post_type": "message",
            "message_type": "private",
            "user_id": "u1",
            "message": "/同意",
        },
        bot_id="bot1",
    )
    assert isinstance(unquoted, OneBotMessageEvent)
    assert unquoted.approval_command is None


@pytest.mark.parametrize("message_id", [-42, "-42"])
def test_signed_message_and_quote_ids_normalize_consistently(message_id) -> None:
    event = parse_onebot_event({
        "post_type": "message", "message_type": "private", "user_id": 123,
        "message_id": message_id,
        "message": [{"type": "reply", "data": {"id": message_id}},
                    {"type": "text", "data": {"text": "/同意"}}],
    }, bot_id="42")
    assert event.message_id == "-42"
    assert event.approval_command.reply_message_id == "-42"


def test_friend_and_group_request_envelopes_keep_sender_separate() -> None:
    friend = parse_onebot_event(
        {
            "post_type": "request",
            "request_type": "friend",
            "user_id": 77,
            "flag": "friend-flag",
            "comment": "hello",
        },
        bot_id="bot1",
    )
    group = parse_onebot_event(
        {
            "post_type": "request",
            "request_type": "group",
            "sub_type": "invite",
            "group_id": 88,
            "user_id": 77,
            "flag": "group-flag",
        },
        bot_id="bot1",
    )

    assert isinstance(friend, OneBotRequestEvent)
    assert friend.principal == PrincipalKey("onebot", "bot1", "private", "77")
    assert friend.actor == Actor("onebot", "77")
    assert friend.request_type == "friend"
    assert isinstance(group, OneBotRequestEvent)
    assert group.principal == PrincipalKey("onebot", "bot1", "group", "88")
    assert group.actor == Actor("onebot", "77")
    assert group.request_type == "group"


@pytest.mark.parametrize(
    "payload, bot_id",
    [
        ({"post_type": "message", "message_type": "private", "user_id": "u1", "message": "x"}, ""),
        ({"post_type": "message", "message_type": "private", "message": "x"}, "bot1"),
        (
            {
                "post_type": "message",
                "message_type": "private",
                "self_id": "spoofed",
                "user_id": "u1",
                "message": "x",
            },
            "bot1",
        ),
        ({"post_type": "message", "message_type": "group", "user_id": "u1", "message": "x"}, "bot1"),
    ],
)
def test_malformed_or_untrusted_identity_is_rejected(payload, bot_id) -> None:
    with pytest.raises(OneBotProtocolError):
        parse_onebot_event(payload, bot_id=bot_id)


def test_invalid_json_and_non_object_frames_are_rejected() -> None:
    with pytest.raises(OneBotProtocolError):
        parse_onebot_event("{not json", bot_id="bot1")
    with pytest.raises(OneBotProtocolError):
        parse_onebot_event("[]", bot_id="bot1")


@pytest.mark.asyncio
async def test_request_and_approval_callbacks_only_signal_typed_values() -> None:
    websocket = FakeWebSocket()
    approvals = []
    messages = []
    approval_received = asyncio.Event()

    def on_approval(signal) -> None:
        approvals.append(signal)
        approval_received.set()

    client = OneBotReverseWebSocketClient(
        websocket,
        bot_id="bot1",
        role="event",
        on_message=messages.append,
        on_approval=on_approval,
    )
    run_task = asyncio.create_task(client.run())
    await websocket.feed(
        {
            "post_type": "message",
            "message_type": "private",
            "user_id": "u1",
            "message_id": "approval-message-1",
            "message": "/审批 ap-1 拒绝",
        },
    )
    await asyncio.wait_for(approval_received.wait(), timeout=1)

    assert messages == []
    assert approvals[0].actor == Actor("onebot", "u1")
    assert approvals[0].command == ApprovalCommand("ap-1", ApprovalDecision.DENY, "explicit")
    assert websocket.outgoing.empty()
    await client.close()
    await asyncio.wait_for(run_task, timeout=1)
    assert client.closed
    assert websocket.close_count == 1


@pytest.mark.asyncio
async def test_request_event_is_delivered_to_callback_without_api_execution() -> None:
    websocket = FakeWebSocket()
    received = asyncio.Event()
    requests: list[OneBotRequestEvent] = []

    def on_request(event: OneBotRequestEvent) -> None:
        requests.append(event)
        received.set()

    client = OneBotReverseWebSocketClient(
        websocket, bot_id="bot1", role="event", on_request=on_request,
    )
    run_task = asyncio.create_task(client.run())
    await websocket.feed(
        {"post_type": "request", "request_type": "friend", "user_id": "u2", "flag": "f"},
    )
    await asyncio.wait_for(received.wait(), timeout=1)

    assert requests[0].actor == Actor("onebot", "u2")
    assert websocket.outgoing.empty()
    await client.close()
    await asyncio.wait_for(run_task, timeout=1)


@pytest.mark.asyncio
async def test_server_validates_headers_and_dispatches_fake_connection() -> None:
    received = asyncio.Event()
    events: list[OneBotMessageEvent] = []

    def on_message(event: OneBotMessageEvent) -> None:
        events.append(event)
        received.set()

    server = OneBotReverseWebSocketServer(on_message=on_message,
                                           allowed_bot_ids=frozenset({"bot9"}))
    rejected = FakeWebSocket({"X-Client-Role": "Event"})
    await server.handle_connection(rejected)
    assert rejected.closed
    assert rejected.close_code == 1008

    websocket = FakeWebSocket({"x-self-id": "bot9", "x-client-role": "Event",
                               "authorization": "bearer " + server.access_token})
    connection_task = asyncio.create_task(server.handle_connection(websocket))
    await websocket.feed(
        {
            "post_type": "message",
            "message_type": "group",
            "group_id": "g9",
            "user_id": "u9",
            "message_id": "m9",
            "message": "hello",
        },
    )
    await asyncio.wait_for(received.wait(), timeout=1)
    assert server.connected_bots == {"bot9"}
    assert events[0].principal == PrincipalKey("onebot", "bot9", "group", "g9")
    await server.close()
    await asyncio.wait_for(connection_task, timeout=1)
    assert websocket.closed
    assert not server.connected_bots


@pytest.mark.asyncio
async def test_event_role_cannot_issue_outbound_api_calls() -> None:
    client = OneBotReverseWebSocketClient(FakeWebSocket(), bot_id="bot1", role="event")
    with pytest.raises(ConnectionError, match="does not support"):
        await client.call_api("send_msg", {"message": "hello"})


@pytest.mark.asyncio
async def test_api_echoes_correlate_concurrent_calls_out_of_order() -> None:
    websocket = FakeWebSocket()
    client = OneBotReverseWebSocketClient(websocket, bot_id="bot1", role="api")
    run_task = asyncio.create_task(client.run())
    first_task = asyncio.create_task(client.call_api("send_msg", {"message": "first"}))
    second_task = asyncio.create_task(client.call_api("send_msg", {"message": "second"}))
    first_request = json.loads(await asyncio.wait_for(websocket.outgoing.get(), timeout=1))
    second_request = json.loads(await asyncio.wait_for(websocket.outgoing.get(), timeout=1))

    await websocket.feed({
        "echo": second_request["echo"],
        "status": "ok",
        "retcode": 0,
        "data": {"message": "second"},
    })
    await websocket.feed({
        "echo": first_request["echo"],
        "status": "ok",
        "retcode": 0,
        "data": {"message": "first"},
    })
    first_response, second_response = await asyncio.gather(first_task, second_task)

    assert first_response.data == {"message": "first"}
    assert second_response.data == {"message": "second"}
    await client.close()
    await asyncio.wait_for(run_task, timeout=1)
    assert websocket.close_count == 1


@pytest.mark.asyncio
async def test_message_callback_can_await_api_response_on_the_same_connection() -> None:
    websocket = FakeWebSocket()
    completed = asyncio.Event()
    responses = []

    async def reply(event):
        responses.append(await client.call_api("send_private_msg", {"message": event.text}))
        completed.set()

    client = OneBotReverseWebSocketClient(websocket, bot_id="bot1", role="universal",
                                          on_message=reply)
    running = asyncio.create_task(client.run())
    try:
        await websocket.feed({"post_type": "message", "message_type": "private",
                              "user_id": "u1", "message_id": "m1", "message": "hello"})
        request = json.loads(await asyncio.wait_for(websocket.outgoing.get(), 1))
        await websocket.feed({"echo": request["echo"], "status": "ok", "retcode": 0,
                              "data": {"message_id": "reply1"}})
        await asyncio.wait_for(completed.wait(), 1)
        assert responses[0].data == {"message_id": "reply1"}
    finally:
        await client.close()
        await asyncio.wait_for(running, 1)


@pytest.mark.asyncio
async def test_close_cancels_running_event_worker_and_pending_api_call() -> None:
    websocket = FakeWebSocket()
    cancelled = asyncio.Event()

    async def reply(event):
        try:
            await client.call_api("get_status", timeout=30)
        finally:
            cancelled.set()

    client = OneBotReverseWebSocketClient(websocket, bot_id="bot1", role="universal",
                                          on_message=reply)
    running = asyncio.create_task(client.run())
    await websocket.feed({"post_type": "message", "message_type": "private",
                          "user_id": "u1", "message_id": "m1", "message": "hello"})
    await asyncio.wait_for(websocket.outgoing.get(), 1)
    await client.close()
    # A disconnected pending call may fail before the worker receives cancellation.
    try:
        await asyncio.wait_for(running, 1)
    except ConnectionError:
        pass
    assert cancelled.is_set() and client.closed
    assert not client._pending


@pytest.mark.asyncio
async def test_api_timeout_and_close_fail_pending_calls() -> None:
    websocket = FakeWebSocket()
    client = OneBotReverseWebSocketClient(websocket, bot_id="bot1", role="api")
    run_task = asyncio.create_task(client.run())

    timed_out = asyncio.create_task(client.call_api("get_status", timeout=0.01))
    await websocket.outgoing.get()
    with pytest.raises(TimeoutError):
        await timed_out

    pending = asyncio.create_task(client.call_api("get_status", timeout=10))
    await websocket.outgoing.get()
    await client.close()
    with pytest.raises(ConnectionError, match="closed"):
        await pending
    await asyncio.wait_for(run_task, timeout=1)
    assert client.closed
    assert websocket.closed


@pytest.mark.asyncio
async def test_server_api_role_routes_outbound_call_to_x_self_id_connection() -> None:
    server = OneBotReverseWebSocketServer(allowed_bot_ids=frozenset({"bot-api"}))
    websocket = FakeWebSocket({"X-Self-ID": "bot-api", "X-Client-Role": "API",
                               "Authorization": "Bearer " + server.access_token})
    connection_task = asyncio.create_task(server.handle_connection(websocket))
    await asyncio.wait_for(websocket.recv_started.wait(), timeout=1)
    assert server.connected_bots == {"bot-api"}

    api_call = asyncio.create_task(server.call_api("bot-api", "get_status", {"verbose": True}))
    request = json.loads(await asyncio.wait_for(websocket.outgoing.get(), timeout=1))
    await websocket.feed({
        "echo": request["echo"],
        "status": "ok",
        "retcode": 0,
        "data": {"online": True},
    })
    response = await asyncio.wait_for(api_call, timeout=1)

    assert response.data == {"online": True}
    await server.close()
    await asyncio.wait_for(connection_task, timeout=1)


@pytest.mark.asyncio
async def test_audit_records_event_metadata_without_message_content() -> None:
    websocket = FakeWebSocket()
    audit = FakeAudit()
    received = asyncio.Event()
    client = OneBotReverseWebSocketClient(
        websocket,
        bot_id="bot1",
        role="event",
        audit=audit,  # type: ignore[arg-type]
        on_message=lambda event: received.set(),
    )
    run_task = asyncio.create_task(client.run())
    await websocket.feed(
        {
            "post_type": "message",
            "message_type": "private",
            "user_id": "u1",
            "message_id": "private-message-1",
            "message": "private contents",
        },
    )
    await asyncio.wait_for(received.wait(), timeout=1)

    assert audit.events == [(
        PrincipalKey("onebot", "bot1", "private", "u1"),
        {
            "action": "onebot_message_received",
            "actor": Actor("onebot", "u1").storage_key(),
            "status": "accepted",
            "source": "onebot",
        },
    )]
    await client.close()
    await asyncio.wait_for(run_task, timeout=1)
