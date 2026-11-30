"""End-to-end scheduling isolation with temporary runtime data and fake transports."""

import asyncio

import pytest
from test_onebot import FakeWebSocket

from mimi.app import AssistantRuntime
from mimi.assistant.models import AssistantConfig
from mimi.concurrency import KeyedLockPool, LockPoolFull
from mimi.models.identity import Actor, PrincipalKey
from mimi.onebot.events import parse_onebot_event
from mimi.onebot.server import OneBotReverseWebSocketServer
from mimi.pipeline import ModelReply, ToolCall

TOKEN_A = "test-only-bot-a-token-0123456789"
TOKEN_B = "test-only-bot-b-token-0123456789"


def frame(peer, message_id=1, text="hello"):
    return {"post_type": "message", "message_type": "group", "group_id": peer,
            "user_id": "member", "message_id": message_id, "message": text}


async def until(predicate):
    async with asyncio.timeout(5):
        while not predicate():
            await asyncio.sleep(0)


class FakeTransport:
    async def send_text(self, _principal, _text):
        return "fake-message"


async def test_runtime_hash_collisions_cannot_exhaust_workers_and_stall_a_healthy_principal(tmp_path):
    entered, release, healthy_started = asyncio.Event(), asyncio.Event(), asyncio.Event()
    calls = []
    buckets = {}
    for index in range(10000):
        principal = PrincipalKey("onebot", "bot1", "group", f"group{index}")
        bucket = buckets.setdefault(hash(principal) % 128, [])
        bucket.append(principal)
        if len(bucket) == 8:
            colliders = bucket
            break
    else:
        raise AssertionError("no modulo-128 collision set found")
    healthy = next(PrincipalKey("onebot", "bot1", "group", f"healthy{index}")
                   for index in range(1000)
                   if hash(PrincipalKey("onebot", "bot1", "group", f"healthy{index}")) % 128
                   != hash(colliders[0]) % 128)

    class Model:
        async def respond(self, turn):
            principal = turn.context.principal
            calls.append(principal)
            if principal == colliders[0]:
                entered.set()
                await release.wait()
            elif principal == healthy:
                healthy_started.set()
            return ModelReply("ok")

    runtime = AssistantRuntime(tmp_path, responder=Model(), onebot_access_token=TOKEN_A,
                               allowed_bot_ids=frozenset({"bot1"}))
    runtime.pipeline.transport = FakeTransport()
    dispatcher = runtime.onebot._dispatcher
    assistant = runtime.repository.create_assistant("A")
    for principal in [*colliders, healthy]:
        runtime.repository.bind(principal, assistant.assistant_id)

    def submit(principal, index):
        event = parse_onebot_event(frame(principal.peer_id, index), bot_id="bot1")
        assert dispatcher.submit(event, owner=runtime, dispatch=runtime.onebot.on_message)

    try:
        submit(colliders[0], 0)
        await asyncio.wait_for(entered.wait(), 3)
        for index, principal in enumerate([*colliders[1:], healthy], 1):
            submit(principal, index)
        await asyncio.wait_for(healthy_started.wait(), 3)
        await until(lambda: dispatcher.counters["handled_events"] == 8)
        assert not release.is_set() and set(calls) == {*colliders, healthy}
        release.set()
        await until(lambda: dispatcher.counters["handled_events"] == 9)
        assert runtime.pipeline._locks._entries == {}
    finally:
        release.set()
        await runtime.close()


async def test_keyed_lock_pool_bounds_keys_reclaims_cancellation_and_serializes_waiters():
    pool = KeyedLockPool(max_keys=2)
    first_entered, release_first = asyncio.Event(), asyncio.Event()
    waiter_entered = asyncio.Event()

    async def first():
        async with pool.hold("first"):
            first_entered.set()
            await release_first.wait()

    async def waiter():
        async with pool.hold("first"):
            waiter_entered.set()

    holder = asyncio.create_task(first())
    await first_entered.wait()
    waiting = asyncio.create_task(waiter())
    try:
        await until(lambda: pool._entries["first"].users == 2)
        assert not waiter_entered.is_set()
        waiting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiting
        assert pool._entries["first"].users == 1
        async with pool.hold("second"):
            with pytest.raises(LockPoolFull):
                async with pool.hold("third"):
                    pytest.fail("pool exceeded its key bound")
        next_waiter = asyncio.create_task(waiter())
        await until(lambda: pool._entries["first"].users == 2)
        assert not waiter_entered.is_set()
        release_first.set()
        await asyncio.gather(holder, next_waiter)
        assert waiter_entered.is_set()
    finally:
        release_first.set()
        await asyncio.gather(holder, waiting, return_exceptions=True)
    assert pool._entries == {}
    for index in range(200):
        async with pool.hold(index):
            assert len(pool._entries) == 1
    assert pool._entries == {}
    with pytest.raises(ValueError):
        async with pool.hold("raises"):
            raise ValueError("synthetic failure")
    assert pool._entries == {}


async def test_runtime_same_principal_stays_ordered_and_retains_history(tmp_path):
    entered, release = asyncio.Event(), asyncio.Event()
    turns = []

    class Model:
        async def respond(self, turn):
            turns.append(turn)
            if turn.user_text == "first":
                entered.set()
                await release.wait()
            return ModelReply(turn.user_text + " reply")

    runtime = AssistantRuntime(tmp_path, responder=Model(), onebot_access_token=TOKEN_A,
                               allowed_bot_ids=frozenset({"bot1"}))
    runtime.pipeline.transport = FakeTransport()
    principal = PrincipalKey("onebot", "bot1", "group", "group1")
    runtime.repository.bind(principal, runtime.repository.create_assistant("A").assistant_id)
    tasks = []
    try:
        for index, text in enumerate(("first", "second")):
            event = parse_onebot_event(frame("group1", index, text), bot_id="bot1")
            tasks.append(asyncio.create_task(runtime.pipeline.handle_message(event)))
            if index == 0:
                await asyncio.wait_for(entered.wait(), 3)
        await until(lambda: runtime.pipeline._locks._entries[principal].users == 2)
        assert len(turns) == 1
        release.set()
        assert await asyncio.gather(*tasks) == ["replied", "replied"]
        assert [entry["content"] for entry in turns[1].history] == ["first", "first reply"]
        assert runtime.pipeline._locks._entries == {}
    finally:
        release.set()
        await asyncio.gather(*tasks, return_exceptions=True)
        await runtime.close()


def headers(bot="A", role="Universal"):
    return {"X-Self-ID": bot, "Authorization": "Bearer " + (TOKEN_A if bot == "A" else TOKEN_B),
            "X-Client-Role": role}


@pytest.mark.parametrize("other_identity", ["bot", "role"])
async def test_slow_reconnect_cleanup_does_not_block_other_bots_or_roles(other_identity):
    entered, cleanup, release = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def handler(_event):
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            cleanup.set()
            await release.wait()

    server = OneBotReverseWebSocketServer(on_message=handler,
                                          access_tokens={"A": TOKEN_A, "B": TOKEN_B},
                                          allowed_bot_ids=frozenset({"A", "B"}))
    old, newer = FakeWebSocket(headers()), FakeWebSocket(headers())
    healthy = FakeWebSocket(headers("B") if other_identity == "bot" else headers("A", "API"))
    tasks = [asyncio.create_task(server.handle_connection(old))]
    try:
        await asyncio.wait_for(old.recv_started.wait(), 2)
        await old.feed(frame("group1"))
        await asyncio.wait_for(entered.wait(), 2)
        tasks.append(asyncio.create_task(server.handle_connection(newer)))
        await asyncio.wait_for(cleanup.wait(), 2)
        tasks.append(asyncio.create_task(server.handle_connection(healthy)))
        await asyncio.wait_for(healthy.recv_started.wait(), 2)
        assert not release.is_set() and not newer.recv_started.is_set()
        assert not server._connection_lock.locked()
        release.set()
        await asyncio.wait_for(newer.recv_started.wait(), 2)
        assert old.closed and not healthy.closed
    finally:
        release.set()
        await server.close()
        await asyncio.wait_for(asyncio.gather(*tasks), 3)
    assert server.connected_bots == frozenset()


async def test_approval_timeout_history_is_written_before_next_origin_turn(tmp_path, monkeypatch):
    tool_entered, release_tool = asyncio.Event(), asyncio.Event()
    outcome_entered, release_outcome = asyncio.Event(), asyncio.Event()
    next_turn_entered = asyncio.Event()
    turns, executions = [], []

    class Model:
        async def respond(self, turn):
            turns.append(turn)
            if turn.user_text == "request":
                return ModelReply(tool_calls=(ToolCall("shell", {"argv": ["pwd"]}),))
            next_turn_entered.set()
            return ModelReply("ok")

    runtime = AssistantRuntime(tmp_path, responder=Model(), onebot_access_token=TOKEN_A,
                               allowed_bot_ids=frozenset({"bot1"}))
    pipeline = runtime.pipeline
    pipeline.transport = FakeTransport()
    origin = PrincipalKey("onebot", "bot1", "group", "group1")
    assistant = runtime.repository.create_assistant("A", AssistantConfig(tools=("shell",)))
    runtime.repository.bind(origin, assistant.assistant_id)
    runtime.repository.set_principal_owner(origin, Actor("onebot", "owner"), enabled=True)
    append_outcome = pipeline._append_approval_outcome

    async def slow_unknown_outcome(*args, **kwargs):
        assert kwargs.get("unknown")
        outcome_entered.set()
        await release_outcome.wait()
        await append_outcome(*args, **kwargs)

    async def timed_out_tool(*_args):
        executions.append(True)
        tool_entered.set()
        await release_tool.wait()
        raise TimeoutError("synthetic timeout after execution")

    monkeypatch.setattr(pipeline, "_append_approval_outcome", slow_unknown_outcome)
    monkeypatch.setattr(pipeline.tools, "_run_handler", timed_out_tool)
    websocket = FakeWebSocket({"X-Self-ID": "bot1", "X-Client-Role": "Universal",
                               "Authorization": "Bearer " + TOKEN_A})
    connection = asyncio.create_task(runtime.onebot.handle_connection(websocket))
    dispatcher = runtime.onebot._dispatcher
    try:
        await asyncio.wait_for(websocket.recv_started.wait(), 2)
        await websocket.feed(frame("group1", 1, "request"))
        await until(lambda: dispatcher.counters["handled_events"] == 1)
        record = runtime.approvals.list_by_state("pending")[0]
        await websocket.feed({"post_type": "message", "message_type": "private", "user_id": "owner",
                              "message_id": 2, "message": f"/审批 {record['approval_id']} 允许"})
        await asyncio.wait_for(tool_entered.wait(), 2)
        await websocket.feed(frame("group1", 3, "next"))
        await until(lambda: pipeline._locks._entries[origin].users == 2)
        release_tool.set()
        await asyncio.wait_for(outcome_entered.wait(), 2)
        await until(lambda: next_turn_entered.is_set()
                    or (origin in pipeline._locks._entries
                        and pipeline._locks._entries[origin].users == 2))
        assert not next_turn_entered.is_set()
        release_outcome.set()
        await until(lambda: dispatcher.counters["handled_events"] == 3)
        assert next_turn_entered.is_set() and len(executions) == 1
        assert any("结果未知" in item["content"] and "勿自动重试" in item["content"]
                   for item in turns[-1].history)
        stored = runtime.approvals.get_by_id(record["approval_id"])
        assert (stored.state, stored.result_code) == ("consumed", "unknown")
        assert pipeline._locks._entries == {}
    finally:
        release_tool.set()
        release_outcome.set()
        await runtime.close()
        await asyncio.wait_for(connection, 3)


async def test_concurrent_server_close_waits_for_one_complete_handler_cleanup():
    entered, cleanup, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
    second_started = asyncio.Event()
    cleanup_completed, cleanup_interrupted = asyncio.Event(), asyncio.Event()

    async def handler(_event):
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            cleanup.set()
            try:
                await release.wait()
                cleanup_completed.set()
            except asyncio.CancelledError:
                cleanup_interrupted.set()
                raise

    server = OneBotReverseWebSocketServer(on_message=handler, access_token=TOKEN_A,
                                          allowed_bot_ids=frozenset({"A"}))
    websocket = FakeWebSocket(headers())
    connection = asyncio.create_task(server.handle_connection(websocket))
    closes = []

    async def second_close():
        second_started.set()
        await server.close()

    try:
        await asyncio.wait_for(websocket.recv_started.wait(), 2)
        await websocket.feed(frame("group1"))
        await asyncio.wait_for(entered.wait(), 2)
        closes.append(asyncio.create_task(server.close()))
        await asyncio.wait_for(cleanup.wait(), 2)
        closes.append(asyncio.create_task(second_close()))
        await asyncio.wait_for(second_started.wait(), 2)
        assert not any(task.done() for task in closes)
        release.set()
        await asyncio.wait_for(asyncio.gather(*closes, connection), 3)
        assert cleanup_completed.is_set() and not cleanup_interrupted.is_set()
        assert websocket.closed and server.connected_bots == frozenset()
        await server.close()
    finally:
        release.set()
        await asyncio.gather(*closes, return_exceptions=True)
        await server.close()
        await asyncio.wait_for(connection, 3)
