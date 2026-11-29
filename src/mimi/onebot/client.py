"""OneBot reverse-WebSocket connection and echo-correlated API client."""

from __future__ import annotations

import asyncio
import inspect
import json
import math
import re
import uuid
from collections import Counter, OrderedDict, deque
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from websockets.exceptions import ConnectionClosed

from mimi.audit.trail import AuditTrail
from mimi.models.identity import PrincipalKey
from mimi.onebot.events import (
    OneBotApprovalSignal,
    OneBotEvent,
    OneBotMessageEvent,
    OneBotProtocolError,
    OneBotRequestEvent,
    _decode_object,
    _id,
    parse_onebot_event,
)

_ACTION = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
EventHandler = Callable[[OneBotMessageEvent], Any | Awaitable[Any]]
RequestHandler = Callable[[OneBotRequestEvent], Any | Awaitable[Any]]
ApprovalHandler = Callable[[OneBotApprovalSignal], Any | Awaitable[Any]]
_MessageKey = tuple[PrincipalKey, str]


def _positive_seconds(value: float, name: str) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be positive and finite")
    return float(value)


class WebSocketLike(Protocol):
    async def send(self, data: str) -> None: ...

    async def recv(self) -> str | bytes | None: ...

    async def close(self, code: int = 1000, reason: str = "") -> None: ...


@dataclass(frozen=True, slots=True)
class OneBotApiResponse:
    echo: str
    status: str
    retcode: int
    data: Any


async def _call(handler: Callable[[Any], Any | Awaitable[Any]] | None, value: Any) -> None:
    if handler is None:
        return
    result = handler(value)
    if inspect.isawaitable(result):
        await result


@dataclass(slots=True)
class _QueuedEvent:
    event: OneBotEvent
    owner: object
    dispatch: Callable[[OneBotEvent], Awaitable[None]]
    deadline: float
    message_key: _MessageKey | None


@dataclass(slots=True)
class _PrincipalQueue:
    events: deque[_QueuedEvent] = field(default_factory=deque)
    active: bool = False


class OneBotEventDispatcher:
    """Bounded, fair per-principal scheduling shared by all server connections.

    Queue capacity includes the running event. One principal uses at most one
    worker; workers rotate among ready principals after each event. Admission
    never awaits a handler, audit write, or queue space, keeping API echoes live.
    """

    def __init__(self, *, principal_queue_size: int = 16, max_principals: int = 128,
                 max_concurrent_handlers: int = 8, event_timeout: float = 120.0,
                 dedup_ttl: float = 300.0, dedup_capacity: int = 8192) -> None:
        for name, value in (("principal_queue_size", principal_queue_size),
                            ("max_principals", max_principals),
                            ("max_concurrent_handlers", max_concurrent_handlers),
                            ("dedup_capacity", dedup_capacity)):
            if type(value) is not int or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        self.principal_queue_size = principal_queue_size
        self.max_principals = max_principals
        self.max_concurrent_handlers = max_concurrent_handlers
        self.event_timeout = _positive_seconds(event_timeout, "event_timeout")
        self.dedup_ttl = _positive_seconds(dedup_ttl, "dedup_ttl")
        self.dedup_capacity = dedup_capacity
        # A single principal cannot consume the entire shared replay cache.
        self.dedup_principal_capacity = max(1, dedup_capacity // 2)
        self._dedup_counts: Counter[PrincipalKey] = Counter()
        self.counters: Counter[str] = Counter()
        self._principals: dict[PrincipalKey, _PrincipalQueue] = {}
        self._ready: deque[PrincipalKey] = deque()
        self._wake = asyncio.Event()
        self._workers: list[asyncio.Task[None]] = []
        self._active: dict[asyncio.Task[None], _QueuedEvent] = {}
        self._inflight: set[_MessageKey] = set()
        # Completion order is also expiry order; in-flight reservations never expire.
        self._seen: OrderedDict[_MessageKey, float] = OrderedDict()
        self._closing = False

    def submit(self, event: OneBotEvent, *, owner: object,
               dispatch: Callable[[OneBotEvent], Awaitable[None]]) -> bool:
        now = asyncio.get_running_loop().time()
        while self._seen and next(iter(self._seen.values())) <= now:
            expired_key, _ = self._seen.popitem(last=False)
            self._forget_message(expired_key)
        message_key = ((event.principal, event.message_id)
                       if isinstance(event, OneBotMessageEvent) and event.message_id is not None
                       else None)
        if message_key is not None and (message_key in self._inflight or message_key in self._seen):
            self.counters["duplicate_messages"] += 1
            return False
        state = self._principals.get(event.principal)
        if (self._closing
                or (state is None and len(self._principals) >= self.max_principals)
                or (state is not None
                    and len(state.events) + int(state.active) >= self.principal_queue_size)
                or (message_key is not None
                    and (len(self._inflight) + len(self._seen) >= self.dedup_capacity
                         or self._dedup_counts[event.principal] >= self.dedup_principal_capacity))):
            # Do not evict unexpired replay protection to admit new messages.
            self.counters["overloaded_events"] += 1
            return False
        if state is None:
            state = self._principals[event.principal] = _PrincipalQueue()
        if message_key is not None:
            self._inflight.add(message_key)
            self._dedup_counts[event.principal] += 1
        was_idle = not state.active and not state.events
        state.events.append(_QueuedEvent(event, owner, dispatch,
                                         now + self.event_timeout, message_key))
        self.counters["accepted_events"] += 1
        if was_idle:
            self._ready.append(event.principal)
            self._wake.set()
        if not self._workers:
            self._workers = [asyncio.create_task(self._work(), name=f"onebot-worker-{index}")
                             for index in range(self.max_concurrent_handlers)]
        return True

    async def _work(self) -> None:
        while not self._closing:
            if not self._ready:
                self._wake.clear()
                await self._wake.wait()
                continue
            principal = self._ready.popleft()
            state = self._principals[principal]
            item = state.events.popleft()
            state.active = True
            try:
                await self._process(item)
            finally:
                state.active = False
                if state.events:
                    self._ready.append(principal)
                    self._wake.set()
                else:
                    self._principals.pop(principal, None)

    async def _process(self, item: _QueuedEvent) -> None:
        if asyncio.get_running_loop().time() >= item.deadline:
            self.counters["handler_timeouts"] += 1
            self._finish_message(item, started=False)
            return
        task = asyncio.create_task(item.dispatch(item.event), name="onebot-event-handler")
        self._active[task] = item
        try:
            # Includes audit and every handler/API wait, using the admission deadline.
            async with asyncio.timeout_at(item.deadline):
                await task
        except TimeoutError:
            self.counters["handler_timeouts"] += 1
        except asyncio.CancelledError:
            self.counters["cancelled_events"] += 1
            if asyncio.current_task().cancelling():
                raise
        except Exception:
            self.counters["handler_errors"] += 1
        else:
            self.counters["handled_events"] += 1
        finally:
            self._active.pop(task, None)
            # Failed/timed-out handlers may already have side effects: retain their ID.
            self._finish_message(item, started=True)

    def _finish_message(self, item: _QueuedEvent, *, started: bool) -> None:
        if item.message_key is not None:
            self._inflight.discard(item.message_key)
            if started:
                self._seen[item.message_key] = asyncio.get_running_loop().time() + self.dedup_ttl
            else:
                self._forget_message(item.message_key)

    def _forget_message(self, key: _MessageKey) -> None:
        self._dedup_counts[key[0]] -= 1
        if not self._dedup_counts[key[0]]:
            del self._dedup_counts[key[0]]

    def _discard_queued(self, owner: object | None = None) -> None:
        for principal, state in tuple(self._principals.items()):
            kept = deque()
            for item in state.events:
                if owner is None or item.owner is owner:
                    self.counters["cancelled_events"] += 1
                    self._finish_message(item, started=False)
                else:
                    kept.append(item)
            state.events = kept
            if not state.active and not kept:
                self._principals.pop(principal)
        self._ready = deque(key for key in self._ready if key in self._principals)

    async def cancel_owner(self, owner: object) -> None:
        self._discard_queued(owner)
        current = asyncio.current_task()
        tasks = [task for task, item in self._active.items()
                 if item.owner is owner and task is not current]
        for task in tasks:
            if not task.cancelling():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def close(self) -> None:
        self._closing = True
        self._discard_queued()
        for worker in self._workers:
            if not worker.cancelling():
                worker.cancel()
        await asyncio.gather(*self._workers, return_exceptions=True)
        self._workers.clear()
        self._principals.clear()
        self._ready.clear()
        self._inflight.clear()
        self._seen.clear()
        self._dedup_counts.clear()


class OneBotReverseWebSocketClient:
    """Owns one reverse connection and its pending outbound API calls."""

    def __init__(
        self,
        websocket: WebSocketLike,
        *,
        bot_id: str,
        role: str,
        on_message: EventHandler | None = None,
        on_request: RequestHandler | None = None,
        on_approval: ApprovalHandler | None = None,
        audit: AuditTrail | None = None,
        request_timeout: float = 5.0,
        principal_queue_size: int = 16,
        max_principals: int = 128,
        max_concurrent_handlers: int = 8,
        event_timeout: float = 120.0,
        dedup_ttl: float = 300.0,
        dedup_capacity: int = 8192,
        dispatcher: OneBotEventDispatcher | None = None,
    ) -> None:
        if role not in {"universal", "event", "api"}:
            raise ValueError("invalid OneBot client role")
        self.request_timeout = _positive_seconds(request_timeout, "request_timeout")
        self.websocket = websocket
        self.bot_id = _id(bot_id, "X-Self-ID")
        self.role = role
        self.on_message = on_message
        self.on_request = on_request
        self.on_approval = on_approval
        self.audit = audit
        self._dispatcher = dispatcher if dispatcher is not None else OneBotEventDispatcher(
            principal_queue_size=principal_queue_size, max_principals=max_principals,
            max_concurrent_handlers=max_concurrent_handlers, event_timeout=event_timeout,
            dedup_ttl=dedup_ttl, dedup_capacity=dedup_capacity,
        )
        self._owns_dispatcher = dispatcher is None
        self.counters = self._dispatcher.counters
        self._pending: dict[str, asyncio.Future[OneBotApiResponse]] = {}
        self._send_lock = asyncio.Lock()
        self._running = False
        self._closing = False
        self._closed = False
        self._socket_close_sent = False
        self._close_lock = asyncio.Lock()
        self._reader: asyncio.Task[None] | None = None

    @property
    def closed(self) -> bool:
        return self._closed

    async def call_api(
        self,
        action: str,
        params: Mapping[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> OneBotApiResponse:
        if self.role not in {"universal", "api"}:
            raise ConnectionError("this OneBot connection does not support outbound API calls")
        if self._closing or self._closed:
            raise ConnectionError("OneBot connection is closed")
        if not self._running:
            raise ConnectionError("OneBot receive loop is not running")
        if not isinstance(action, str) or not _ACTION.fullmatch(action):
            raise ValueError("invalid OneBot API action")
        if params is not None and not isinstance(params, Mapping):
            raise ValueError("OneBot API params must be a mapping")
        call_timeout = _positive_seconds(self.request_timeout if timeout is None else timeout,
                                         "timeout")

        echo = uuid.uuid4().hex
        future = asyncio.get_running_loop().create_future()
        self._pending[echo] = future
        try:
            frame = json.dumps(
                {"action": action, "params": dict(params or {}), "echo": echo},
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            )
            if len(frame.encode("utf-8")) > 1024 * 1024:
                raise ValueError("OneBot API request exceeds the size limit")
            # One deadline covers waiting for the send lock, send, and echo response.
            async with asyncio.timeout(call_timeout):
                async with self._send_lock:
                    if self._closing or self._closed:
                        raise ConnectionError("OneBot connection is closed")
                    await self.websocket.send(frame)
                return await future
        finally:
            if self._pending.get(echo) is future:
                self._pending.pop(echo, None)
            if not future.done():
                future.cancel()
            elif not future.cancelled():
                future.exception()

    async def run(self) -> None:
        if self._running:
            raise RuntimeError("OneBot receive loop is already running")
        if self._closing or self._closed:
            raise ConnectionError("OneBot connection is closed")
        self._running = True
        self._reader = asyncio.create_task(self._read_frames(), name=f"onebot-reader-{self.bot_id}")
        try:
            await self._reader
        except asyncio.CancelledError:
            if not self._closing:
                raise
        except (ConnectionClosed, EOFError):
            pass
        finally:
            self._closing = True
            self._fail_pending(ConnectionError("OneBot connection closed"))
            self._reader.cancel()
            await asyncio.gather(self._reader, return_exceptions=True)
            await self._dispatcher.cancel_owner(self)
            if self._owns_dispatcher:
                await self._dispatcher.close()
            self._running = False
            self._closed = True

    async def _read_frames(self) -> None:
        while not self._closing:
            frame = await self.websocket.recv()
            if frame is None:
                return
            try:
                await self._receive(frame)
            except (ValueError, TypeError, RecursionError):
                # Treat parser/identity failures as rejection of this frame only.
                self.counters["invalid_frames"] += 1

    async def _receive(self, frame: str | bytes) -> None:
        value = _decode_object(frame)
        if "echo" in value:
            if self.role not in {"universal", "api"}:
                raise OneBotProtocolError("API response received on an event-only connection")
            self._receive_api_response(value)
            return
        if "post_type" not in value:
            raise OneBotProtocolError("inbound OneBot frame is not an event or API response")
        if self.role not in {"universal", "event"}:
            raise OneBotProtocolError("event received on an API-only connection")
        event = parse_onebot_event(value, bot_id=self.bot_id)
        if isinstance(event, OneBotMessageEvent) and event.message_id is None:
            raise OneBotProtocolError("OneBot messages require message_id for replay protection")
        if event is not None:
            self._dispatcher.submit(event, owner=self, dispatch=self._dispatch_event)

    def _receive_api_response(self, value: dict[str, Any]) -> None:
        try:
            echo = _id(value.get("echo"), "API response echo")
            status = value.get("status")
            retcode = value.get("retcode")
            if not isinstance(status, str) or type(retcode) is not int:
                raise OneBotProtocolError("malformed OneBot API response")
            response = OneBotApiResponse(echo, status, retcode, value.get("data"))
        except OneBotProtocolError as exc:
            echo_value = value.get("echo")
            echo = str(echo_value) if isinstance(echo_value, (str, int)) else ""
            future = self._pending.pop(echo, None)
            if future is not None and not future.done():
                future.set_exception(exc)
            raise
        future = self._pending.pop(response.echo, None)
        if future is not None and not future.done():
            future.set_result(response)

    async def _dispatch_event(self, event: OneBotEvent) -> None:
        if self.audit is not None:
            await self.audit.append(event.principal, {
                "action": (
                    "onebot_message_received"
                    if isinstance(event, OneBotMessageEvent)
                    else "onebot_request_received"
                ),
                "actor": event.actor.storage_key(),
                "status": "accepted",
                "source": "onebot",
            })
        if isinstance(event, OneBotMessageEvent):
            if event.approval_command is None:
                await _call(self.on_message, event)
            else:
                await _call(self.on_approval, OneBotApprovalSignal(
                    event.principal, event.actor, event.approval_command, event.message_id,
                ))
        else:
            await _call(self.on_request, event)

    async def close(self, *, code: int = 1000, reason: str = "adapter shutdown") -> None:
        async with self._close_lock:
            if self._socket_close_sent:
                return
            self._closing = True
            self._fail_pending(ConnectionError("OneBot connection closed"))
            if self._reader is not None:
                self._reader.cancel()
            await self._dispatcher.cancel_owner(self)
            if self._owns_dispatcher:
                await self._dispatcher.close()
            try:
                async with asyncio.timeout(self.request_timeout):
                    await self.websocket.close(code=code, reason=reason)
            except (ConnectionClosed, TimeoutError):
                pass
            finally:
                self._socket_close_sent = True
                self._closed = True

    def _fail_pending(self, error: Exception) -> None:
        pending, self._pending = self._pending, {}
        for future in pending.values():
            if not future.done():
                future.set_exception(error)
