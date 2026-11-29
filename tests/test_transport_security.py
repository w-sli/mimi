"""OneBot authentication and malformed-frame regressions without real sockets."""

from __future__ import annotations

import asyncio
from unittest.mock import Mock

import pytest
from test_onebot import FakeWebSocket
from websockets.datastructures import Headers

from mimi.models.identity import Actor, PrincipalKey
from mimi.onebot import (
    OneBotProtocolError,
    OneBotReverseWebSocketServer,
    parse_onebot_event,
)

_TOKEN = "test-only-Token-Case-Sensitive-0123456789"


def _headers(authorization=None, *, bot_id="bot1", role="Universal"):
    headers = {"X-Self-ID": bot_id, "X-Client-Role": role}
    if authorization is not None:
        headers["Authorization"] = authorization
    return headers


async def _queue_all_handler_types(websocket):
    """Valid queued frames would exercise every handler if a rejected peer were read."""
    await websocket.feed({
        "post_type": "message", "message_type": "private", "user_id": "member1",
        "message": "ordinary message",
    })
    await websocket.feed({
        "post_type": "request", "request_type": "friend", "user_id": "member1",
        "flag": "request1",
    })
    await websocket.feed({
        "post_type": "message", "message_type": "private", "user_id": "member1",
        "message": "/审批 approval1 允许",
    })


async def _assert_handshake_rejected(headers, *, allowed_bot_ids=frozenset({"bot1"})):
    handlers = [Mock(), Mock(), Mock()]
    server = OneBotReverseWebSocketServer(
        access_token=_TOKEN, allowed_bot_ids=allowed_bot_ids,
        on_message=handlers[0], on_request=handlers[1], on_approval=handlers[2],
    )
    websocket = FakeWebSocket()
    websocket.request.headers = headers
    await _queue_all_handler_types(websocket)
    try:
        await asyncio.wait_for(server.handle_connection(websocket), timeout=1)
        assert websocket.closed
        assert websocket.close_code == 1008
        assert websocket.close_count == 1
        assert websocket.close_reason
        assert _TOKEN not in websocket.close_reason
        assert not websocket.recv_started.is_set()
        assert websocket.outgoing.empty()
        assert server.connected_bots == frozenset()
        for handler in handlers:
            handler.assert_not_called()
    finally:
        await server.close()


@pytest.mark.parametrize(
    "authorization",
    [
        None, "", "Bearer", "Bearer ", "Basic " + _TOKEN,
        "Bearer wrong-token-012345678901234567890", "Bearer " + _TOKEN.swapcase(),
    ],
    ids=["missing", "empty", "scheme-only", "empty-token", "basic", "wrong-token", "token-case"],
)
async def test_onebot_missing_or_wrong_token_rejects_before_any_handler(authorization):
    await _assert_handshake_rejected(_headers(authorization))


@pytest.mark.parametrize("allowed_bot_ids", [frozenset({"different-bot"}), frozenset()])
async def test_onebot_bot_allowlist_mismatch_rejects_before_any_handler(allowed_bot_ids):
    await _assert_handshake_rejected(
        _headers("Bearer " + _TOKEN), allowed_bot_ids=allowed_bot_ids,
    )


async def test_onebot_default_generated_token_still_requires_authentication():
    handlers = [Mock(), Mock(), Mock()]
    server = OneBotReverseWebSocketServer(
        on_message=handlers[0], on_request=handlers[1], on_approval=handlers[2],
    )
    websocket = FakeWebSocket(_headers())
    await _queue_all_handler_types(websocket)
    try:
        assert len(server.access_token) >= 24
        await asyncio.wait_for(server.handle_connection(websocket), timeout=1)
        assert websocket.close_code == 1008
        assert not websocket.recv_started.is_set()
        assert not server.connected_bots
        for handler in handlers:
            handler.assert_not_called()
    finally:
        await server.close()


@pytest.mark.parametrize("scheme", ["Bearer", "bearer", "BEARER", "bEaReR"])
@pytest.mark.parametrize("header_type", [dict, Headers], ids=["mapping", "websockets-headers"])
async def test_onebot_bearer_scheme_is_case_insensitive_and_dispatches_authenticated_peer(
    scheme, header_type,
):
    received = asyncio.Event()
    messages = []
    on_request = Mock()
    on_approval = Mock()

    def on_message(event):
        messages.append(event)
        received.set()

    server = OneBotReverseWebSocketServer(
        access_token=_TOKEN, allowed_bot_ids=frozenset({"bot1"}),
        on_message=on_message, on_request=on_request, on_approval=on_approval,
    )
    websocket = FakeWebSocket()
    websocket.request.headers = header_type({
        "aUtHoRiZaTiOn": scheme + " " + _TOKEN,
        "x-SeLf-Id": "bot1", "x-ClIeNt-RoLe": "eVeNt",
    })
    connection = asyncio.create_task(server.handle_connection(websocket))
    try:
        await websocket.feed({
            "post_type": "message", "message_type": "group", "group_id": "group1",
            "user_id": "member1", "self_id": "bot1", "message_id": "m1",
            "message": "authenticated message",
        })
        await asyncio.wait_for(received.wait(), timeout=1)
        assert server.connected_bots == frozenset({"bot1"})
        assert len(messages) == 1
        assert messages[0].actor == Actor("onebot", "member1")
        assert messages[0].principal == PrincipalKey("onebot", "bot1", "group", "group1")
        assert messages[0].text == "authenticated message"
        assert websocket.outgoing.empty()
        assert not websocket.closed
        on_request.assert_not_called()
        on_approval.assert_not_called()
    finally:
        await server.close()
        await asyncio.wait_for(connection, timeout=1)
    assert websocket.close_code == 1000
    assert not server.connected_bots


@pytest.mark.parametrize("header_name", ["Authorization", "X-Self-ID", "X-Client-Role"])
@pytest.mark.parametrize("header_type", [dict, Headers], ids=["mapping", "websockets-headers"])
async def test_onebot_duplicate_security_headers_are_rejected(header_name, header_type):
    pairs = list(_headers("Bearer " + _TOKEN).items())
    value = dict(pairs)[header_name]
    pairs.append((header_name.lower(), value))
    await _assert_handshake_rejected(header_type(pairs))


@pytest.mark.parametrize(
    "bot_id, role",
    [("../bot1", "event"), ("", "event"), ("bot1", "unknown"), ("bot1", "")],
    ids=["invalid-bot", "missing-bot", "invalid-role", "missing-role"],
)
async def test_onebot_invalid_identity_or_role_rejects_before_any_handler(bot_id, role):
    await _assert_handshake_rejected(_headers("Bearer " + _TOKEN, bot_id=bot_id, role=role))


@pytest.mark.parametrize("token", ["", "short", "x" * 23, False, 42])
def test_onebot_rejects_invalid_configured_tokens(token):
    with pytest.raises(ValueError, match="at least 24 characters"):
        OneBotReverseWebSocketServer(access_token=token)


@pytest.mark.parametrize(
    "payload",
    [
        b"\xff", "{invalid-json", "[]", "null", "true", "0",
        {"post_type": "message", "message_type": "private", "user_id": True, "message": "x"},
        {"post_type": "message", "message_type": "private", "user_id": -1, "message": "x"},
        {"post_type": "message", "message_type": "private", "user_id": "member1",
         "message": [{"type": "text", "data": {"text": 42}}]},
        {"post_type": "message", "message_type": "private", "user_id": "member1",
         "message": [{"type": "text", "data": []}]},
        {"post_type": "message", "message_type": "private", "user_id": "member1",
         "message": [{"type": "reply", "data": {"id": "../fake"}}]},
        {"post_type": "message", "message_type": "private", "user_id": "member1",
         "self_id": "another-bot", "message": "x"},
    ],
    ids=[
        "invalid-utf8", "invalid-json", "array", "null", "boolean", "number", "boolean-sender",
        "negative-sender", "non-text-segment", "non-object-segment-data", "invalid-reply-id",
        "spoofed-self-id",
    ],
)
def test_onebot_malformed_payloads_never_create_a_trusted_event(payload):
    with pytest.raises(OneBotProtocolError):
        parse_onebot_event(payload, bot_id="bot1")


@pytest.mark.parametrize("encoding", ["text", "bytes"])
def test_onebot_event_size_limit_counts_utf8_bytes(encoding):
    # It is short enough in Python characters, but exceeds the 1 MiB wire limit.
    payload = '{"post_type":"meta_event","padding":"' + "中" * 350_000 + '"}'
    assert len(payload) < 1024 * 1024
    assert len(payload.encode("utf-8")) > 1024 * 1024
    if encoding == "bytes":
        payload = payload.encode("utf-8")
    with pytest.raises(OneBotProtocolError, match="size limit"):
        parse_onebot_event(payload, bot_id="bot1")
