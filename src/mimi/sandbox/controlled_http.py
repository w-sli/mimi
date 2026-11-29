"""SSRF-resistant HTTP transport with DNS address pinning and bounded redirects."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import Any, Awaitable, Callable
from urllib.parse import urljoin

import httpcore
import httpx

from mimi.sandbox.capabilities import require_network_mode

Resolver = Callable[[str, int], Awaitable[list[str]]]


class NetworkPolicyError(PermissionError):
    pass


def _require_controlled(source: str | Callable[[], str]) -> None:
    try:
        mode = source() if callable(source) else source
        require_network_mode(mode)
        if mode != "controlled":
            raise NetworkPolicyError("controlled HTTP is unavailable in this network mode")
    except (RuntimeError, ValueError) as exc:
        raise NetworkPolicyError(str(exc)) from exc


async def _resolve_public(host: str, port: int) -> list[str]:
    try:
        literal = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        loop = asyncio.get_running_loop()
        rows = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        return list(dict.fromkeys(row[4][0] for row in rows))
    return [str(literal)]


def _is_public(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Python's is_global is True for some multicast blocks, so test each class explicitly."""
    return (
        address.is_global
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_unspecified
        and not address.is_private
        and not getattr(address, "is_site_local", False)
    )


def _validate_addresses(addresses: list[str]) -> list[str]:
    if not addresses:
        raise NetworkPolicyError("hostname did not resolve")
    validated: list[str] = []
    for value in addresses:
        try:
            address = ipaddress.ip_address(value)
        except ValueError as exc:
            raise NetworkPolicyError("DNS returned an invalid IP address") from exc
        if not _is_public(address):
            raise NetworkPolicyError("private, local, reserved, and non-global addresses are denied")
        validated.append(str(address))
    return validated


class _PinnedBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, resolver: Resolver | None = None, *,
                 network_mode: str | Callable[[], str] = "controlled") -> None:
        self._network_mode = network_mode
        self._resolver = resolver or _resolve_public
        self._backend = httpcore.AnyIOBackend()

    async def connect_tcp(self, host: str, port: int, timeout: float | None = None,
                          local_address: str | None = None,
                          socket_options: Any = None) -> httpcore.AsyncNetworkStream:
        _require_controlled(self._network_mode)
        loop = asyncio.get_running_loop()
        deadline = None if timeout is None else loop.time() + timeout
        last_error: Exception | None = None
        try:
            # DNS and all verified alternatives share one connection budget.
            async with asyncio.timeout_at(deadline):
                addresses = _validate_addresses(await self._resolver(host, port))
                for address in addresses:
                    _require_controlled(self._network_mode)
                    remaining = None if deadline is None else deadline - loop.time()
                    if remaining is not None and remaining <= 0:
                        raise httpcore.ConnectTimeout("connection budget exhausted") from last_error
                    try:
                        return await self._backend.connect_tcp(
                            address, port, timeout=remaining, local_address=local_address,
                            socket_options=socket_options,
                        )
                    except (OSError, httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                        last_error = exc
        except TimeoutError as exc:
            raise httpcore.ConnectTimeout("connection budget exhausted") from exc
        if last_error is not None:
            raise last_error
        raise NetworkPolicyError("no permitted destination address")

    async def connect_unix_socket(self, path: str, timeout: float | None = None,
                                  socket_options: Any = None) -> httpcore.AsyncNetworkStream:
        raise NetworkPolicyError("Unix domain sockets are disabled")

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)


class _ResponseStream(httpx.AsyncByteStream):
    def __init__(self, response: httpcore.Response) -> None:
        self._response = response

    async def __aiter__(self):
        async for chunk in self._response.aiter_stream():
            yield chunk

    async def aclose(self) -> None:
        await self._response.aclose()


class PinnedHttpTransport(httpx.AsyncBaseTransport):
    """Connects only to individually validated IPs while preserving HTTP Host and TLS SNI."""

    def __init__(self, resolver: Resolver | None = None, *,
                 network_mode: str | Callable[[], str] = "controlled") -> None:
        self._network_mode = network_mode
        self._pool = httpcore.AsyncConnectionPool(
            network_backend=_PinnedBackend(resolver, network_mode=network_mode),
            max_connections=20,
            max_keepalive_connections=5,
            keepalive_expiry=10.0,
            retries=0,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        # This check also covers pool reuse, where connect_tcp is not called again.
        _require_controlled(self._network_mode)
        core_request = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.scheme.encode("ascii"),
                host=request.url.host.encode("ascii"),
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        response = await self._pool.handle_async_request(core_request)
        return httpx.Response(
            status_code=response.status,
            headers=response.headers,
            stream=_ResponseStream(response),
            extensions=response.extensions,
            request=request,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


async def read_bounded_response(response: httpx.Response, limit: int) -> bytes:
    """Read identity bytes only; reject compression before invoking any decoder."""
    encodings = response.headers.get("content-encoding", "identity").lower().split(",")
    if any(encoding.strip() != "identity" for encoding in encodings):
        raise NetworkPolicyError("compressed response encoding is not supported")
    declared = response.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise NetworkPolicyError("response exceeds configured limit")
    # A trusted injected transport may return an already-buffered identity response.
    if response.is_stream_consumed:
        if len(response.content) > limit:
            raise NetworkPolicyError("response exceeds configured limit")
        return response.content
    chunks: list[bytes] = []
    size = 0
    async for chunk in response.aiter_raw():
        if len(chunk) > limit - size:
            raise NetworkPolicyError("response exceeds configured limit")
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks)


class ControlledHttpClient:
    def __init__(
        self,
        *,
        network_mode: str | Callable[[], str] = "controlled",
        resolver: Resolver | None = None,
        timeout_seconds: float = 15.0,
        max_response_bytes: int = 4 * 1024 * 1024,
        max_request_bytes: int = 1024 * 1024,
        max_redirects: int = 3,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if timeout_seconds <= 0 or timeout_seconds > 120:
            raise ValueError("timeout_seconds outside allowed range")
        if not 1 <= max_response_bytes <= 64 * 1024 * 1024:
            raise ValueError("max_response_bytes outside allowed range")
        if not 1 <= max_request_bytes <= 16 * 1024 * 1024:
            raise ValueError("max_request_bytes outside allowed range")
        if not 0 <= max_redirects <= 10:
            raise ValueError("max_redirects outside allowed range")
        self._network_mode = network_mode
        self.timeout_seconds = timeout_seconds
        self.max_response_bytes = max_response_bytes
        self.max_request_bytes = max_request_bytes
        self.max_redirects = max_redirects
        # Tests may inject a transport; production always pins resolved addresses.
        selected = transport if transport is not None else PinnedHttpTransport(
            resolver, network_mode=network_mode)
        self._client = httpx.AsyncClient(
            transport=selected,
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(timeout_seconds),
        )

    @staticmethod
    def _validate_url(value: str | httpx.URL) -> httpx.URL:
        url = httpx.URL(value)
        if url.scheme not in {"http", "https"} or not url.host:
            raise NetworkPolicyError("only HTTP and HTTPS URLs are allowed")
        if url.username or url.password:
            raise NetworkPolicyError("URL userinfo is denied")
        # The transport validates all resolved addresses immediately before connecting.
        try:
            address = ipaddress.ip_address(url.host.strip("[]"))
        except ValueError:
            address = None
        if address is not None and not _is_public(address):
            raise NetworkPolicyError("non-public IP destinations are denied")
        return url

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes | str | None = None,
    ) -> tuple[int, httpx.Headers, bytes]:
        _require_controlled(self._network_mode)
        method = method.upper()
        if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}:
            raise NetworkPolicyError("HTTP method is not allowed")
        body = content.encode() if isinstance(content, str) else (content or b"")
        if not isinstance(body, bytes) or len(body) > self.max_request_bytes:
            raise NetworkPolicyError("request body exceeds configured limit")
        current = self._validate_url(url)
        request_headers = httpx.Headers(headers or {})
        if any(key in request_headers for key in ("host", "proxy-authorization")):
            raise NetworkPolicyError("caller-supplied Host/proxy headers are denied")
        request_headers["Accept-Encoding"] = "identity"

        for redirect_index in range(self.max_redirects + 1):
            _require_controlled(self._network_mode)
            async with self._client.stream(
                method, current, headers=request_headers,
                content=body if method not in {"GET", "HEAD"} else None,
            ) as response:
                if response.status_code in {301, 302, 303, 307, 308}:
                    location = response.headers.get("location")
                    if not location or redirect_index >= self.max_redirects:
                        raise NetworkPolicyError("redirect missing location or redirect limit reached")
                    if method not in {"GET", "HEAD"}:
                        raise NetworkPolicyError("redirects for request bodies are denied")
                    next_url = self._validate_url(urljoin(str(current), location))
                    if current.scheme == "https" and next_url.scheme != "https":
                        raise NetworkPolicyError("HTTPS redirect downgrade is denied")
                    if (next_url.scheme, next_url.host, next_url.port) != (current.scheme, current.host, current.port):
                        request_headers = {
                            key: value for key, value in request_headers.items()
                            if key.lower() not in {"authorization", "cookie"}
                        }
                    current = next_url
                    continue
                content = await read_bounded_response(response, self.max_response_bytes)
                return response.status_code, response.headers, content
        raise NetworkPolicyError("redirect loop")

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "ControlledHttpClient":
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()
