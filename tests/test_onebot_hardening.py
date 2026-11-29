"""OneBot hardening regressions: fakes only, no sockets or real credentials."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from test_onebot import FakeWebSocket

from mimi import cli
from mimi.app import AssistantRuntime
from mimi.onebot import OneBotReverseWebSocketClient, OneBotReverseWebSocketServer
from mimi.onebot.client import OneBotEventDispatcher

_TOKEN_A = "test-only-bot-a-token-0123456789"
_TOKEN_B = "test-only-bot-b-token-0123456789"


def message(peer="group1", message_id="m1", *, text="hello", bot_id=None):
    frame = {"post_type": "message", "message_type": "group", "group_id": peer,
             "user_id": "member1", "message": text}
    if message_id is not None:
        frame["message_id"] = message_id
    if bot_id is not None:
        frame["self_id"] = bot_id
    return frame


def headers(bot_id="bot1", token=_TOKEN_A, role="Universal"):
    return {"X-Self-ID": bot_id, "Authorization": "Bearer " + token, "X-Client-Role": role}


async def until(predicate):
    async with asyncio.timeout(2):
        while not predicate():
            await asyncio.sleep(0)


async def ping(client, websocket):
    pending = asyncio.create_task(client.call_api("get_status"))
    frame = json.loads(await asyncio.wait_for(websocket.outgoing.get(), 1))
    await websocket.feed({"echo": frame["echo"], "status": "ok", "retcode": 0, "data": "alive"})
    assert (await asyncio.wait_for(pending, 1)).data == "alive"


async def test_slow_principal_has_bounded_queue_without_blocking_other_principals_or_echoes():
    websocket = FakeWebSocket()
    started, release, other_done = asyncio.Event(), asyncio.Event(), asyncio.Event()
    slow_messages = []

    async def handler(event):
        if event.principal.peer_id == "slow":
            slow_messages.append(event.text)
            started.set()
            await release.wait()
        else:
            other_done.set()

    client = OneBotReverseWebSocketClient(
        websocket, bot_id="bot1", role="universal", on_message=handler,
        principal_queue_size=3, max_concurrent_handlers=2, max_principals=2,
    )
    running = asyncio.create_task(client.run())
    try:
        await websocket.feed(message("slow", "m0", text="0"))
        await asyncio.wait_for(started.wait(), 1)
        for index in range(1, 101):
            await websocket.feed(message("slow", f"m{index}", text=str(index)))
        await websocket.feed(message("healthy"))
        await asyncio.wait_for(other_done.wait(), 1)
        await ping(client, websocket)
        assert slow_messages == ["0"]
        assert client.counters["overloaded_events"] == 98
        assert len(client._dispatcher._principals) <= 2
        assert len(client._dispatcher._workers) == 2
        release.set()
        await until(lambda: client.counters["handled_events"] == 4)
        assert slow_messages == ["0", "1", "2"]
        assert not websocket.closed
    finally:
        await client.close()
        await asyncio.wait_for(running, 1)


async def test_global_concurrency_and_principal_admission_are_bounded_and_ready_work_is_fair():
    websocket = FakeWebSocket()
    gates = {name: asyncio.Event() for name in ("a", "b", "c", "d")}
    order, active = [], set()
    peak = 0

    async def handler(event):
        nonlocal peak
        name = event.principal.peer_id
        assert name not in active
        active.add(name)
        peak = max(peak, len(active))
        order.append((name, event.message_id))
        try:
            await gates[name].wait()
        finally:
            active.remove(name)

    client = OneBotReverseWebSocketClient(
        websocket, bot_id="bot1", role="universal", on_message=handler,
        max_concurrent_handlers=2, max_principals=4, principal_queue_size=2,
    )
    running = asyncio.create_task(client.run())
    try:
        for name in gates:
            await websocket.feed(message(name))
        await websocket.feed(message("a", "m2"))
        await websocket.feed(message("too-many-principals"))
        await until(lambda: len(active) == 2)
        await ping(client, websocket)
        assert order == [("a", "m1"), ("b", "m1")]
        assert client.counters["overloaded_events"] == 1
        gates["a"].set()
        await until(lambda: len(order) == 3)
        assert order[2] == ("c", "m1")
        for gate in gates.values():
            gate.set()
        await until(lambda: client.counters["handled_events"] == 5)
        assert peak == 2
        assert order.index(("a", "m2")) > order.index(("d", "m1"))
    finally:
        await client.close()
        await asyncio.wait_for(running, 1)


@pytest.mark.parametrize("bad_frame", [
    "{invalid", b"\xff", "[]", "null", "\ud800",
    {"post_type": "message", "message_type": [], "user_id": "member1", "message": "bad"},
    {"post_type": "request", "request_type": {}, "user_id": "member1"},
    message(bot_id="spoofed"),
    {"echo": "unknown", "status": "ok", "retcode": False},
])
async def test_bad_frame_is_counted_and_next_event_and_api_response_still_work(bad_frame):
    websocket = FakeWebSocket()
    received = asyncio.Event()
    client = OneBotReverseWebSocketClient(websocket, bot_id="bot1", role="universal",
                                          on_message=lambda event: received.set())
    running = asyncio.create_task(client.run())
    try:
        await websocket.feed(bad_frame)
        await websocket.feed(message())
        await asyncio.wait_for(received.wait(), 1)
        await ping(client, websocket)
        assert client.counters["invalid_frames"] == 1
        assert not client.closed
    finally:
        await client.close()
        await asyncio.wait_for(running, 1)


async def test_malformed_echo_fails_only_its_own_api_call():
    websocket = FakeWebSocket()
    client = OneBotReverseWebSocketClient(websocket, bot_id="bot1", role="api")
    running = asyncio.create_task(client.run())
    try:
        pending = asyncio.create_task(client.call_api("get_status"))
        frame = json.loads(await asyncio.wait_for(websocket.outgoing.get(), 1))
        await websocket.feed({"echo": frame["echo"], "status": "ok", "retcode": "bad"})
        with pytest.raises(ValueError, match="malformed"):
            await pending
        await websocket.feed(message())  # Wrong role is also rejected per frame.
        await ping(client, websocket)
        assert client.counters["invalid_frames"] == 2
    finally:
        await client.close()
        await asyncio.wait_for(running, 1)


@pytest.mark.parametrize("failing_component", ["message", "request", "approval", "audit"])
async def test_handler_and_audit_errors_are_isolated_from_later_events(failing_component):
    websocket = FakeWebSocket()
    delivered = asyncio.Event()

    def fail(value):
        raise RuntimeError("test-only failure")

    audit = None
    if failing_component == "audit":
        audit = SimpleNamespace(append=AsyncMock(side_effect=[RuntimeError("audit failed"), None]))
    client = OneBotReverseWebSocketClient(
        websocket, bot_id="bot1", role="universal", audit=audit,
        on_message=fail if failing_component == "message" else lambda event: delivered.set(),
        on_request=fail, on_approval=fail,
    )
    first = message()
    if failing_component == "approval":
        first = message(text="/审批 test-approval 允许")
    elif failing_component == "request":
        first = {"post_type": "request", "request_type": "friend", "user_id": "member1"}
    running = asyncio.create_task(client.run())
    try:
        await websocket.feed(first)
        await until(lambda: client.counters["handler_errors"] == 1)
        client.on_message = lambda event: delivered.set()
        await websocket.feed(message(message_id="healthy"))
        await asyncio.wait_for(delivered.wait(), 1)
        await ping(client, websocket)
        assert client.counters["handler_errors"] == 1
    finally:
        await client.close()
        await asyncio.wait_for(running, 1)


async def test_total_event_deadline_includes_queue_time_and_reclaims_handler_before_next_event():
    websocket = FakeWebSocket()
    started, cancelled, healthy = asyncio.Event(), asyncio.Event(), asyncio.Event()
    seen = []

    async def handler(event):
        seen.append(event.principal.peer_id)
        if event.principal.peer_id == "slow":
            started.set()
            try:
                await asyncio.Event().wait()
            finally:
                # Cleanup remains ordered before another event can use this worker.
                await asyncio.sleep(0.02)
                cancelled.set()
        else:
            healthy.set()

    client = OneBotReverseWebSocketClient(
        websocket, bot_id="bot1", role="universal", on_message=handler,
        max_concurrent_handlers=1, event_timeout=0.03,
    )
    running = asyncio.create_task(client.run())
    try:
        await websocket.feed(message("slow"))
        await websocket.feed(message("expires-in-queue"))
        await asyncio.wait_for(started.wait(), 1)
        await until(lambda: client.counters["handler_timeouts"] == 2)
        assert cancelled.is_set()
        assert seen == ["slow"]
        await websocket.feed(message("healthy"))
        await asyncio.wait_for(healthy.wait(), 1)
        await ping(client, websocket)
    finally:
        await client.close()
        await asyncio.wait_for(running, 1)


@pytest.mark.parametrize("stop", ["close", "eof", "cancel-run"])
async def test_shutdown_reaps_all_workers_handlers_and_pending_api_calls(stop):
    websocket = FakeWebSocket()
    started, cancelled = set(), set()

    async def handler(event):
        key = event.principal.peer_id
        started.add(key)
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.add(key)

    client = OneBotReverseWebSocketClient(
        websocket, bot_id="bot1", role="universal", on_message=handler,
        max_concurrent_handlers=2,
    )
    running = asyncio.create_task(client.run())
    for index in range(8):
        await websocket.feed(message(f"group{index}"))
    await until(lambda: len(started) == 2)
    workers = tuple(client._dispatcher._workers)
    pending = asyncio.create_task(client.call_api("get_status", timeout=10))
    await asyncio.wait_for(websocket.outgoing.get(), 1)
    if stop == "close":
        await client.close()
    elif stop == "eof":
        await websocket.incoming.put(websocket._CLOSED)
    else:
        running.cancel()
    with pytest.raises(ConnectionError, match="closed"):
        await pending
    if stop == "cancel-run":
        with pytest.raises(asyncio.CancelledError):
            await running
    else:
        await asyncio.wait_for(running, 1)
    await client.close()
    assert cancelled == started
    assert len(started) == 2
    assert all(worker.done() for worker in workers)
    assert not client._dispatcher._active
    assert not client._dispatcher._principals
    assert not client._dispatcher._inflight
    assert not client._pending


async def test_concurrent_close_does_not_cancel_handler_cleanup_twice():
    websocket = FakeWebSocket()
    entered, cleaning, finish_cleanup, cleaned = (asyncio.Event() for _ in range(4))
    interrupted = []

    async def handler(event):
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            cleaning.set()
            try:
                await finish_cleanup.wait()
                cleaned.set()
            except asyncio.CancelledError:
                interrupted.append(True)
                raise

    client = OneBotReverseWebSocketClient(websocket, bot_id="bot1", role="event",
                                          on_message=handler)
    running = asyncio.create_task(client.run())
    closing = None
    try:
        await websocket.feed(message())
        await asyncio.wait_for(entered.wait(), 1)
        closing = asyncio.create_task(client.close())
        await asyncio.wait_for(cleaning.wait(), 1)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert not closing.done()
        assert not interrupted
        finish_cleanup.set()
        await asyncio.wait_for(closing, 1)
        await asyncio.wait_for(running, 1)
        assert cleaned.is_set()
        assert not interrupted
    finally:
        finish_cleanup.set()
        await client.close()
        await asyncio.wait_for(running, 1)
        if closing is not None:
            await asyncio.wait_for(closing, 1)


@pytest.mark.parametrize("blocked_part", ["send-lock", "send"])
async def test_api_timeout_covers_send_lock_and_socket_send(blocked_part):
    websocket = FakeWebSocket()
    client = OneBotReverseWebSocketClient(websocket, bot_id="bot1", role="api")
    running = asyncio.create_task(client.run())
    await asyncio.wait_for(websocket.recv_started.wait(), 1)
    if blocked_part == "send-lock":
        await client._send_lock.acquire()
    else:
        async def blocked_send(data):
            await asyncio.Event().wait()
        websocket.send = blocked_send
    try:
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(client.call_api("get_status", timeout=0.02), 1)
        assert not client._pending
    finally:
        if client._send_lock.locked():
            client._send_lock.release()
        await client.close()
        await asyncio.wait_for(running, 1)


async def test_concurrent_same_role_replacements_leave_only_the_latest_connection():
    close_started, allow_close = asyncio.Event(), asyncio.Event()

    class SlowCloseWebSocket(FakeWebSocket):
        async def close(self, code=1000, reason=""):
            close_started.set()
            await allow_close.wait()
            await super().close(code, reason)

    server = OneBotReverseWebSocketServer(access_token=_TOKEN_A,
                                           allowed_bot_ids=frozenset({"bot1"}))
    old = SlowCloseWebSocket(headers())
    middle, newest = FakeWebSocket(headers()), FakeWebSocket(headers())
    tasks = [asyncio.create_task(server.handle_connection(old))]
    await asyncio.wait_for(old.recv_started.wait(), 1)
    tasks.append(asyncio.create_task(server.handle_connection(middle)))
    await asyncio.wait_for(close_started.wait(), 1)
    tasks.append(asyncio.create_task(server.handle_connection(newest)))
    try:
        await asyncio.sleep(0)
        assert not middle.recv_started.is_set() and not newest.recv_started.is_set()
        allow_close.set()
        await asyncio.wait_for(newest.recv_started.wait(), 1)
        await until(lambda: old.closed and middle.closed)
        assert len(server._connections) == 1
        assert next(iter(server._connections.values())).websocket is newest
        await asyncio.gather(*tasks[:2])
        assert server.connected_bots == {"bot1"}
    finally:
        allow_close.set()
        await server.close()
        await asyncio.wait_for(asyncio.gather(*tasks), 1)
    assert all(websocket.closed for websocket in (old, middle, newest))


async def test_two_bots_cannot_register_or_replace_each_other_using_their_own_token():
    server = OneBotReverseWebSocketServer(
        access_tokens={"bot1": _TOKEN_A, "bot2": _TOKEN_B},
        allowed_bot_ids=frozenset({"bot1", "bot2"}),
    )
    first, second = FakeWebSocket(headers()), FakeWebSocket(headers("bot2", _TOKEN_B))
    tasks = [asyncio.create_task(server.handle_connection(websocket))
             for websocket in (first, second)]
    try:
        await asyncio.wait_for(first.recv_started.wait(), 1)
        await asyncio.wait_for(second.recv_started.wait(), 1)
        for claimed, token in (("bot1", _TOKEN_B), ("bot2", _TOKEN_A)):
            forged = FakeWebSocket(headers(claimed, token))
            await forged.feed(message())
            await asyncio.wait_for(server.handle_connection(forged), 1)
            assert forged.close_code == 1008
            assert not forged.recv_started.is_set()
            assert token not in forged.close_reason
        assert server.connected_bots == {"bot1", "bot2"}
        assert not first.closed and not second.closed
        for bot_id, websocket in (("bot1", first), ("bot2", second)):
            pending = asyncio.create_task(server.call_api(bot_id, "get_status"))
            frame = json.loads(await asyncio.wait_for(websocket.outgoing.get(), 1))
            await websocket.feed({"echo": frame["echo"], "status": "ok", "retcode": 0})
            await asyncio.wait_for(pending, 1)
    finally:
        await server.close()
        await asyncio.wait_for(asyncio.gather(*tasks), 1)


@pytest.mark.parametrize("configuration", [
    {"access_token": _TOKEN_A},
    {"access_tokens": {"bot1": _TOKEN_A, "bot2": _TOKEN_A}},
    {"access_tokens": {"bot1": _TOKEN_A}},
    {"access_tokens": {"bot1": _TOKEN_A, "bot2": "short"}},
    {"access_tokens": {"bot1": _TOKEN_A, "bot2": _TOKEN_B}, "access_token": _TOKEN_A},
    {"access_tokens": []},
])
def test_invalid_multi_bot_token_configuration_is_rejected(configuration):
    with pytest.raises(ValueError):
        OneBotReverseWebSocketServer(allowed_bot_ids=frozenset({"bot1", "bot2"}), **configuration)


async def test_server_and_application_default_allowlist_deny_all(tmp_path):
    model = SimpleNamespace(respond=AsyncMock())
    runtime = AssistantRuntime(tmp_path, responder=model, onebot_access_token=_TOKEN_A)
    server = OneBotReverseWebSocketServer(access_token=_TOKEN_A)
    try:
        for adapter in (runtime.onebot, server):
            websocket = FakeWebSocket(headers())
            await websocket.feed(message())
            await asyncio.wait_for(adapter.handle_connection(websocket), 1)
            assert adapter.allowed_bot_ids == frozenset()
            assert websocket.close_code == 1008
            assert not websocket.recv_started.is_set()
            assert not adapter.connected_bots
        model.respond.assert_not_called()
    finally:
        await runtime.close()
        await server.close()


def test_runtime_rejects_invalid_credentials_before_creating_storage(tmp_path):
    root = tmp_path / "must-not-exist"
    with pytest.raises(ValueError, match="access_tokens"):
        AssistantRuntime(root, responder=Mock(), onebot_access_token=_TOKEN_A,
                         allowed_bot_ids=frozenset({"bot1", "bot2"}))
    assert not root.exists()


async def test_shared_dispatcher_preserves_principal_order_and_dedup_across_roles_and_reconnects():
    started, release = asyncio.Event(), asyncio.Event()
    received = []

    async def handler(event):
        received.append(event.message_id)
        if event.message_id == "first":
            started.set()
            await release.wait()

    server = OneBotReverseWebSocketServer(
        access_token=_TOKEN_A, allowed_bot_ids=frozenset({"bot1"}), on_message=handler,
        max_concurrent_handlers=2,
    )
    first = FakeWebSocket(headers(role="Event"))
    other = FakeWebSocket(headers())
    tasks = [asyncio.create_task(server.handle_connection(websocket))
             for websocket in (first, other)]
    try:
        await asyncio.wait_for(first.recv_started.wait(), 1)
        await asyncio.wait_for(other.recv_started.wait(), 1)
        await first.feed(message(message_id="first"))
        await asyncio.wait_for(started.wait(), 1)
        await other.feed(message(message_id="first", text="replayed content"))
        await other.feed(message(message_id="second"))
        await until(lambda: server.counters["accepted_events"] == 2)
        assert server.counters["duplicate_messages"] == 1
        assert received == ["first"]
        release.set()
        await until(lambda: server.counters["handled_events"] == 2)
        replacement = FakeWebSocket(headers(role="Event"))
        tasks.append(asyncio.create_task(server.handle_connection(replacement)))
        await asyncio.wait_for(replacement.recv_started.wait(), 1)
        await replacement.feed(message(message_id="first"))
        await until(lambda: server.counters["duplicate_messages"] == 2)
        assert received == ["first", "second"]
    finally:
        await server.close()
        await asyncio.wait_for(asyncio.gather(*tasks), 1)
    assert not server._dispatcher._workers
    assert not server._dispatcher._active


async def test_dedup_key_separates_bot_group_and_private_principals_and_rejects_missing_message_ids():
    received = []
    server = OneBotReverseWebSocketServer(
        access_tokens={"bot1": _TOKEN_A, "bot2": _TOKEN_B},
        allowed_bot_ids=frozenset({"bot1", "bot2"}), on_message=received.append,
    )
    first, second = FakeWebSocket(headers()), FakeWebSocket(headers("bot2", _TOKEN_B))
    tasks = [asyncio.create_task(server.handle_connection(websocket))
             for websocket in (first, second)]
    try:
        await first.feed(message())
        await first.feed(message("group2"))
        await first.feed({"post_type": "message", "message_type": "private", "user_id": "group1",
                          "message_id": "m1", "message": "private"})
        await second.feed(message())
        await first.feed(message(message_id=None))
        await first.feed(message(message_id=None))
        await until(lambda: server.counters["handled_events"] == 4
                    and server.counters["invalid_frames"] == 2)
        assert len(received) == 4
        assert server.counters["duplicate_messages"] == 0
    finally:
        await server.close()
        await asyncio.wait_for(asyncio.gather(*tasks), 1)


async def test_dedup_inflight_reservation_outlives_ttl_and_failed_side_effects_remain_protected():
    websocket = FakeWebSocket()
    started, release = asyncio.Event(), asyncio.Event()
    calls = []

    async def handler(event):
        calls.append(event.message_id)
        started.set()
        await release.wait()
        raise RuntimeError("side effect already happened")

    client = OneBotReverseWebSocketClient(
        websocket, bot_id="bot1", role="universal", on_message=handler, dedup_ttl=0.02,
    )
    running = asyncio.create_task(client.run())
    try:
        await websocket.feed(message())
        await asyncio.wait_for(started.wait(), 1)
        await asyncio.sleep(0.04)
        await websocket.feed(message())
        await until(lambda: client.counters["duplicate_messages"] == 1)
        release.set()
        await until(lambda: client.counters["handler_errors"] == 1)
        await websocket.feed(message())
        await until(lambda: client.counters["duplicate_messages"] == 2)
        assert calls == ["m1"]
        await asyncio.sleep(0.04)
        await websocket.feed(message())
        await until(lambda: client.counters["handler_errors"] == 2)
        assert calls == ["m1", "m1"]
    finally:
        await client.close()
        await asyncio.wait_for(running, 1)


async def test_full_dedup_cache_rejects_new_ids_without_evicting_replay_protection():
    websocket = FakeWebSocket()
    calls = []
    client = OneBotReverseWebSocketClient(
        websocket, bot_id="bot1", role="universal", on_message=lambda event: calls.append(event.message_id),
        dedup_capacity=4,
    )
    running = asyncio.create_task(client.run())
    try:
        await websocket.feed(message(message_id="m1"))
        await websocket.feed(message(message_id="m2"))
        await until(lambda: client.counters["handled_events"] == 2)
        await websocket.feed(message(message_id="m3"))
        await websocket.feed(message(message_id="m1"))
        await websocket.feed(message("other-principal", message_id="m4"))
        await until(lambda: client.counters["handled_events"] == 3)
        await ping(client, websocket)
        assert calls == ["m1", "m2", "m4"]
        assert client.counters["overloaded_events"] == 1
        assert client.counters["duplicate_messages"] == 1
        assert len(client._dispatcher._seen) == 3
        await websocket.feed(message("other-principal", message_id="m5"))
        await until(lambda: client.counters["handled_events"] == 4)
        await websocket.feed(message("new-principal", message_id="m6"))
        await ping(client, websocket)
        assert client.counters["overloaded_events"] == 2
        assert len(client._dispatcher._seen) == 4
        assert calls == ["m1", "m2", "m4", "m5"]
    finally:
        await client.close()
        await asyncio.wait_for(running, 1)


async def test_overload_does_not_reserve_message_id_and_later_retry_can_run():
    websocket = FakeWebSocket()
    release = asyncio.Event()
    calls = []

    async def handler(event):
        calls.append(event.message_id)
        await release.wait()

    client = OneBotReverseWebSocketClient(
        websocket, bot_id="bot1", role="universal", on_message=handler, principal_queue_size=1,
    )
    running = asyncio.create_task(client.run())
    try:
        await websocket.feed(message(message_id="m1"))
        await until(lambda: calls == ["m1"])
        await websocket.feed(message(message_id="m2"))
        await until(lambda: client.counters["overloaded_events"] == 1)
        release.set()
        await until(lambda: client.counters["handled_events"] == 1)
        await websocket.feed(message(message_id="m2"))
        await until(lambda: client.counters["handled_events"] == 2)
        assert calls == ["m1", "m2"]
    finally:
        await client.close()
        await asyncio.wait_for(running, 1)


@pytest.mark.parametrize("configuration", [
    {"principal_queue_size": 0}, {"max_principals": False}, {"max_concurrent_handlers": -1},
    {"event_timeout": float("nan")}, {"event_timeout": float("inf")}, {"dedup_ttl": 0},
    {"dedup_capacity": 0},
])
def test_dispatch_limits_reject_invalid_configuration(configuration):
    with pytest.raises(ValueError):
        OneBotEventDispatcher(**configuration)


@pytest.fixture
def cli_env(monkeypatch):
    monkeypatch.setenv("MIMI_MODEL_ENDPOINT", "https://model.example.invalid/v1")
    monkeypatch.setenv("MIMI_MODEL", "test-only-model")
    monkeypatch.setenv("MIMI_API_KEY", "test-only-key")
    monkeypatch.delenv("MIMI_ONEBOT_TOKEN", raising=False)
    monkeypatch.delenv("MIMI_ONEBOT_TOKENS", raising=False)
    monkeypatch.setenv("MIMI_ONEBOT_TOKENS", json.dumps({"bot1": _TOKEN_A, "bot2": _TOKEN_B}))


@pytest.mark.parametrize("raw_tokens", [
    "{", "[]", "null", "42", "{}", '{"bot1":"short"}',
    json.dumps({"bot1": _TOKEN_A, "bot2": _TOKEN_A}),
    json.dumps({"bot1": _TOKEN_A, "other-bot": _TOKEN_B}),
    '{"bot1":"' + _TOKEN_A + '","bot1":"' + _TOKEN_B + '"}',
])
def test_cli_rejects_invalid_token_json_before_storage_or_listeners(
    raw_tokens, cli_env, monkeypatch, tmp_path, capsys,
):
    monkeypatch.setenv("MIMI_ONEBOT_TOKENS", raw_tokens)
    components = Mock(side_effect=AssertionError("invalid credentials created storage"))
    run = Mock(side_effect=AssertionError("invalid credentials started a listener"))
    monkeypatch.setattr(cli, "_admin_components", components)
    monkeypatch.setattr("uvicorn.run", run)
    root = tmp_path / "unused"
    assert cli.main(["--data-dir", str(root), "serve", "--bot-id", "bot1", "--bot-id", "bot2"]) == 2
    output = capsys.readouterr()
    assert "MIMI_ONEBOT_TOKENS" in output.err
    assert _TOKEN_A not in output.err and _TOKEN_B not in output.err
    assert not root.exists()
    components.assert_not_called()
    run.assert_not_called()


@pytest.mark.parametrize("mode", ["shared-multiple-bots", "both-variables"])
def test_cli_rejects_ambiguous_or_shared_multi_bot_tokens_before_storage(
    mode, cli_env, monkeypatch, tmp_path, capsys,
):
    monkeypatch.setenv("MIMI_ONEBOT_TOKEN", _TOKEN_A)
    if mode == "shared-multiple-bots":
        monkeypatch.delenv("MIMI_ONEBOT_TOKENS")
    components = Mock(side_effect=AssertionError("invalid credentials created storage"))
    monkeypatch.setattr(cli, "_admin_components", components)
    assert cli.main(["--data-dir", str(tmp_path / "unused"), "serve",
                     "--bot-id", "bot1", "--bot-id", "bot2"]) == 2
    assert "MIMI_ONEBOT_TOKENS" in capsys.readouterr().err
    components.assert_not_called()


def test_cli_passes_token_mapping_to_runtime_using_only_fake_lifespan_components(
    cli_env, monkeypatch, tmp_path,
):
    application = SimpleNamespace(router=SimpleNamespace())
    repository = SimpleNamespace(get_network_mode=lambda: ("controlled", 1))
    monkeypatch.setattr(cli, "_admin_components", Mock(return_value=(
        repository, Mock(), Mock(), SimpleNamespace(is_configured=lambda: True),
    )))
    monkeypatch.setattr(cli, "create_admin_app", Mock(return_value=application))
    runtime = SimpleNamespace(onebot=SimpleNamespace(start=AsyncMock()), close=AsyncMock())
    runtime_factory = Mock(return_value=runtime)
    responder = SimpleNamespace(aclose=AsyncMock())
    monkeypatch.setattr("mimi.app.AssistantRuntime", runtime_factory)
    monkeypatch.setattr("mimi.responder.CompatibleResponder", Mock(return_value=responder))

    def run(app, **options):
        assert app is application
        async def lifespan():
            async with app.router.lifespan_context(app):
                pass
        asyncio.run(lifespan())

    monkeypatch.setattr("uvicorn.run", run)
    assert cli.main(["--data-dir", str(tmp_path), "serve", "--bot-id", "bot1",
                     "--bot-id", "bot2"]) == 0
    options = runtime_factory.call_args.kwargs
    assert options["onebot_access_token"] is None
    assert options["onebot_access_tokens"] == {"bot1": _TOKEN_A, "bot2": _TOKEN_B}
    assert options["allowed_bot_ids"] == frozenset({"bot1", "bot2"})
    runtime.onebot.start.assert_awaited_once_with("127.0.0.1", 8765)
    runtime.close.assert_awaited_once()
    responder.aclose.assert_awaited_once()
