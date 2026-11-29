"""Role-aware OneBot v11 reverse WebSocket server."""

from __future__ import annotations

import asyncio
import secrets
from collections.abc import Mapping
from enum import StrEnum
from typing import Any

from mimi.audit.trail import AuditTrail
from mimi.models.identity import PrincipalKey
from mimi.onebot.client import (
    ApprovalHandler,
    EventHandler,
    OneBotApiResponse,
    OneBotEventDispatcher,
    OneBotReverseWebSocketClient,
    RequestHandler,
    WebSocketLike,
    _positive_seconds,
)
from mimi.onebot.events import OneBotProtocolError, _id


class ClientRole(StrEnum):
    UNIVERSAL = "universal"
    EVENT = "event"
    API = "api"


class OneBotReverseWebSocketServer:
    """Accepts bot-initiated reverse connections without starting one itself."""

    def __init__(
        self,
        *,
        on_message: EventHandler | None = None,
        on_request: RequestHandler | None = None,
        on_approval: ApprovalHandler | None = None,
        audit: AuditTrail | None = None,
        request_timeout: float = 5.0,
        max_message_size: int = 1024 * 1024,
        access_token: str | None = None,
        access_tokens: Mapping[str, str] | None = None,
        allowed_bot_ids: frozenset[str] | None = None,
        principal_queue_size: int = 16,
        max_principals: int = 128,
        max_concurrent_handlers: int = 8,
        event_timeout: float = 120.0,
        dedup_ttl: float = 300.0,
        dedup_capacity: int = 8192,
    ) -> None:
        self.request_timeout = _positive_seconds(request_timeout, "request_timeout")
        if type(max_message_size) is not int or max_message_size < 1024:
            raise ValueError("max_message_size must be at least 1024 bytes")
        self.allowed_bot_ids = frozenset(allowed_bot_ids or ())
        for bot_id in self.allowed_bot_ids:
            _id(bot_id, "allowed bot_id")
            PrincipalKey("onebot", bot_id, "private", "identity-check")
        if access_tokens is not None:
            if access_token is not None:
                raise ValueError("configure either access_token or access_tokens, not both")
            if not isinstance(access_tokens, Mapping):
                raise ValueError("OneBot access_tokens must be a bot_id to token mapping")
            tokens = dict(access_tokens)
            if set(tokens) != self.allowed_bot_ids:
                raise ValueError("OneBot access_tokens must exactly match allowed_bot_ids")
            for token in tokens.values():
                self._validate_token(token)
            if len(set(tokens.values())) != len(tokens):
                raise ValueError("each OneBot bot_id requires a distinct access token")
            self.access_token = None
        else:
            if access_token is not None:
                self._validate_token(access_token)
            if len(self.allowed_bot_ids) > 1:
                raise ValueError("multiple OneBot bot IDs require an access_tokens mapping")
            self.access_token = access_token or secrets.token_urlsafe(32)
            tokens = {bot_id: self.access_token for bot_id in self.allowed_bot_ids}
        self._access_tokens = tokens
        self.on_message = on_message
        self.on_request = on_request
        self.on_approval = on_approval
        self.audit = audit
        self.max_message_size = max_message_size
        self._dispatcher = OneBotEventDispatcher(
            principal_queue_size=principal_queue_size, max_principals=max_principals,
            max_concurrent_handlers=max_concurrent_handlers, event_timeout=event_timeout,
            dedup_ttl=dedup_ttl, dedup_capacity=dedup_capacity,
        )
        self.counters = self._dispatcher.counters
        self._connections: dict[tuple[str, ClientRole], OneBotReverseWebSocketClient] = {}
        self._connection_lock = asyncio.Lock()
        self._close_lock = asyncio.Lock()
        # This finite set is bounded by configured identities, never inbound IDs.
        self._replacement_locks = {(bot_id, role): asyncio.Lock()
                                   for bot_id in self.allowed_bot_ids for role in ClientRole}
        self._closing = False
        self._server: Any = None

    @staticmethod
    def _validate_token(token: str) -> None:
        if (not isinstance(token, str) or len(token) < 24
                or any(character.isspace() for character in token)):
            raise ValueError("OneBot access token must contain at least 24 characters without spaces")

    @property
    def connected_bots(self) -> frozenset[str]:
        return frozenset(bot_id for bot_id, _ in self._connections)

    async def start(self, host: str = "127.0.0.1", port: int = 8765) -> Any:
        """Start the listener explicitly; tests can invoke handle_connection directly."""
        if self._closing:
            raise RuntimeError("OneBot reverse WebSocket server is closed")
        if self._server is not None:
            raise RuntimeError("OneBot reverse WebSocket server is already running")
        from websockets.asyncio.server import serve

        self._server = await serve(
            self.handle_connection,
            host,
            port,
            max_size=self.max_message_size,
        )
        return self._server

    async def handle_connection(self, websocket: WebSocketLike) -> None:
        try:
            headers = self._request_headers(websocket)
            authorization = self._header(headers, "Authorization") or ""
            scheme, _, credential = authorization.partition(" ")
            bot_id = _id(self._header(headers, "X-Self-ID"), "X-Self-ID")
            expected_token = self._access_tokens.get(bot_id)
            # RFC 6750 scheme names are case-insensitive; credentials are bound to one bot.
            if (scheme.lower() != "bearer" or expected_token is None
                    or not secrets.compare_digest(credential.strip().encode("utf-8"),
                                                  expected_token.encode("utf-8"))):
                raise OneBotProtocolError("OneBot authentication required for configured identity")
            _ = PrincipalKey("onebot", bot_id, "private", "identity-check")
            role_value = self._header(headers, "X-Client-Role")
            if not isinstance(role_value, str):
                raise OneBotProtocolError("missing X-Client-Role")
            try:
                role = ClientRole(role_value.strip().lower())
            except ValueError as exc:
                raise OneBotProtocolError("invalid X-Client-Role") from exc
        except (OneBotProtocolError, ValueError) as exc:
            self.counters["rejected_connections"] += 1
            await self._close_rejected(websocket, str(exc))
            return

        client = OneBotReverseWebSocketClient(
            websocket,
            bot_id=bot_id,
            role=role.value,
            on_message=self.on_message,
            on_request=self.on_request,
            on_approval=self.on_approval,
            audit=self.audit,
            request_timeout=self.request_timeout,
            dispatcher=self._dispatcher,
        )
        key = (bot_id, role)
        try:
            async with self._replacement_locks[key]:
                async with self._connection_lock:
                    closing = self._closing
                    previous = self._connections.get(key)
                if closing:
                    await client.close(code=1008, reason="OneBot server is closing")
                    return
                if previous is not None:
                    # Cancellation cleanup is serialized only for this bot and role.
                    await previous.close(reason="replaced by a newer reverse connection")
                async with self._connection_lock:
                    closing = self._closing
                    if not closing:
                        self._connections[key] = client
                if closing:
                    await client.close(code=1008, reason="OneBot server is closing")
                    return
            await client.run()
        finally:
            async with self._connection_lock:
                if self._connections.get(key) is client:
                    self._connections.pop(key, None)
            await client.close()

    async def call_api(
        self,
        bot_id: str,
        action: str,
        params: Mapping[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> OneBotApiResponse:
        trusted_bot_id = _id(bot_id, "bot_id")
        api = self._connections.get((trusted_bot_id, ClientRole.API))
        if api is None:
            api = self._connections.get((trusted_bot_id, ClientRole.UNIVERSAL))
        if api is None:
            raise ConnectionError("no API-capable OneBot reverse connection for this bot")
        return await api.call_api(action, params, timeout=timeout)

    async def close(self) -> None:
        # A second shutdown must wait for client cancellation cleanup, rather than
        # cancelling the shared dispatcher workers while they still await it.
        async with self._close_lock:
            async with self._connection_lock:
                self._closing = True
                server, self._server = self._server, None
                if server is not None:
                    server.close()
                clients = tuple(self._connections.values())
                self._connections.clear()
            await asyncio.gather(*(client.close() for client in clients), return_exceptions=True)
            await self._dispatcher.close()
            if server is not None:
                await server.wait_closed()

    @staticmethod
    def _request_headers(websocket: Any) -> Any:
        request = getattr(websocket, "request", None)
        headers = getattr(request, "headers", None)
        if headers is None:
            headers = getattr(websocket, "request_headers", None)
        if headers is None:
            headers = getattr(websocket, "headers", None)
        if headers is None:
            raise OneBotProtocolError("missing WebSocket handshake headers")
        return headers

    @staticmethod
    def _header(headers: Any, name: str) -> str | None:
        if hasattr(headers, "get_all"):
            values = headers.get_all(name)
            if len(values) != 1:
                return None
            value = values[0]
        elif isinstance(headers, Mapping):
            values = [value for key, value in headers.items()
                      if isinstance(key, str) and key.casefold() == name.casefold()]
            if len(values) != 1:
                return None
            value = values[0]
        else:
            return None
        return value if isinstance(value, str) else None

    @staticmethod
    async def _close_rejected(websocket: WebSocketLike, reason: str) -> None:
        try:
            await websocket.close(code=1008, reason=reason[:120])
        except Exception:
            return
