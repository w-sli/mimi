"""Connection fallback and response allocation bounds using fake network primitives only."""

import asyncio
import gzip
import tracemalloc

import httpcore
import httpx
import pytest

from mimi.models.identity import Actor, PrincipalKey, RequestContext
from mimi.pipeline import ConversationTurn
from mimi.responder import CompatibleResponder
from mimi.sandbox.controlled_http import ControlledHttpClient, NetworkPolicyError, _PinnedBackend

ADDRESSES = ["2606:4700:4700::1111", "1.1.1.1"]


async def public_addresses(_host, _port):
    return ADDRESSES


@pytest.mark.parametrize("failure", [OSError, TimeoutError])
async def test_fallback_handles_real_anyio_backend_exception_mapping(monkeypatch, failure):
    attempts = []

    async def connect(**kwargs):
        attempts.append(kwargs["remote_host"])
        if kwargs["remote_host"] == ADDRESSES[0]:
            raise failure("synthetic connection failure")
        return object()

    monkeypatch.setattr("anyio.connect_tcp", connect)
    result = await _PinnedBackend(public_addresses).connect_tcp("public.example", 443, timeout=1)
    assert result is not None and attempts == ADDRESSES


async def test_fallback_uses_remaining_budget_and_preserves_connection_options(monkeypatch):
    backend = _PinnedBackend(public_addresses)
    attempts = []
    sentinel = object()
    options = [(1, 2, 3)]

    async def connect(address, port, **kwargs):
        attempts.append((address, port, kwargs))
        if len(attempts) == 1:
            await asyncio.sleep(0.01)
            raise httpcore.ConnectError("synthetic failure")
        return sentinel

    monkeypatch.setattr(backend._backend, "connect_tcp", connect)
    assert await backend.connect_tcp("public.example", 443, timeout=1,
                                     local_address="0.0.0.0", socket_options=options) is sentinel
    assert 0 < attempts[1][2]["timeout"] < attempts[0][2]["timeout"] <= 1
    assert [item[0] for item in attempts] == ADDRESSES
    assert all(port == 443 and kw["local_address"] == "0.0.0.0" and kw["socket_options"] == options
               for _, port, kw in attempts)


@pytest.mark.parametrize("phase", ["dns", "connect"])
async def test_connection_budget_includes_dns_and_does_not_restart_for_each_address(
        monkeypatch, phase):
    attempts = []

    async def resolve(_host, _port):
        if phase == "dns":
            await asyncio.Event().wait()
        return ADDRESSES

    async def connect(address, _port, **_kwargs):
        attempts.append(address)
        await asyncio.Event().wait()

    backend = _PinnedBackend(resolve)
    monkeypatch.setattr(backend._backend, "connect_tcp", connect)
    with pytest.raises(httpcore.ConnectTimeout, match="budget"):
        await asyncio.wait_for(backend.connect_tcp("public.example", 443, timeout=0.03), 1)
    assert attempts == ([] if phase == "dns" else ADDRESSES[:1])


async def test_fallback_rechecks_network_mode_before_trying_another_address(monkeypatch):
    mode = "controlled"
    backend = _PinnedBackend(public_addresses, network_mode=lambda: mode)
    attempts = []

    async def connect(address, _port, **_kwargs):
        nonlocal mode
        attempts.append(address)
        mode = "disabled"
        raise httpcore.ConnectError("synthetic failure")

    monkeypatch.setattr(backend._backend, "connect_tcp", connect)
    with pytest.raises(NetworkPolicyError):
        await backend.connect_tcp("public.example", 443, timeout=1)
    assert attempts == ADDRESSES[:1]


class RecordingStream(httpx.AsyncByteStream):
    def __init__(self, chunks):
        self.chunks = chunks
        self.read = 0
        self.closed = False

    async def __aiter__(self):
        for chunk in self.chunks:
            self.read += 1
            yield chunk

    async def aclose(self):
        self.closed = True


def model_turn():
    principal = PrincipalKey("onebot", "bot1", "group", "group1")
    context = RequestContext(bot_id="bot1", principal=principal, actor=Actor("onebot", "user"),
                             assistant_id="a" * 32, binding_revision=1, assistant_revision=1,
                             policy_revision=1, session_id="main", session_generation="generation")
    return ConversationTurn(context, "persona", "hello", (), (), ())


@pytest.mark.parametrize("consumer", ["http_tool", "model"])
async def test_compression_bomb_is_rejected_before_body_read_or_decoding(consumer):
    compressed = gzip.compress(b"x" * (16 * 1024 * 1024))
    stream = RecordingStream([compressed])
    seen = []

    async def handler(request):
        seen.append(request)
        return httpx.Response(200, headers={"content-encoding": "gzip",
                                           "content-length": str(len(compressed))}, stream=stream)

    transport = httpx.MockTransport(handler)
    if consumer == "http_tool":
        client = ControlledHttpClient(transport=transport, max_response_bytes=32768)
        call = client.request("GET", "https://public.example/", headers={"accept-encoding": "gzip"})
        error = NetworkPolicyError
    else:
        client = CompatibleResponder(endpoint="https://model.example/v1", model="test-model",
                                     api_key="test-only-key", transport=transport)
        call = client.respond(model_turn())
        error = ValueError
    tracemalloc.start()
    try:
        with pytest.raises(error):
            await call
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
        await client.aclose()
    assert seen[0].headers["accept-encoding"] == "identity"
    assert stream.closed and stream.read == 0
    assert peak < 1024 * 1024, f"compressed body caused allocation peak of {peak} bytes"


@pytest.mark.parametrize("encoding", ["deflate", "br", "zstd", "identity, gzip", "", "unknown"])
async def test_unsupported_response_encodings_are_rejected_without_reading(encoding):
    stream = RecordingStream([b"untrusted encoded bytes"])
    async with ControlledHttpClient(transport=httpx.MockTransport(
            lambda _: httpx.Response(200, headers={"content-encoding": encoding}, stream=stream),
    )) as client:
        with pytest.raises(NetworkPolicyError, match="encoding"):
            await client.request("GET", "https://public.example/")
    assert stream.closed and stream.read == 0


@pytest.mark.parametrize("headers", [{}, {"content-encoding": "identity"}])
async def test_identity_stream_stops_at_limit_without_reading_remaining_chunks(headers):
    stream = RecordingStream([b"x" * 16, b"y", b"must not be read"])
    async with ControlledHttpClient(max_response_bytes=16, transport=httpx.MockTransport(
            lambda _: httpx.Response(200, headers=headers, stream=stream),
    )) as client:
        with pytest.raises(NetworkPolicyError, match="limit"):
            await client.request("GET", "https://public.example/")
    assert stream.closed and stream.read == 2
