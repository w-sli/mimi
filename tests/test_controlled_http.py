"""SSRF enforcement points: address classes, per-connection pinning, URL shape. No egress."""

from __future__ import annotations

import pytest

from mimi.sandbox.controlled_http import (
    ControlledHttpClient,
    NetworkPolicyError,
    _PinnedBackend,
    _validate_addresses,
)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1", "127.255.255.254", "10.0.0.1", "172.16.0.1", "172.31.255.255",
        "192.168.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
        "240.0.0.1", "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1",
        "::ffff:127.0.0.1",
    ],
)
def test_non_global_addresses_are_denied(address):
    with pytest.raises(NetworkPolicyError, match="non-global"):
        _validate_addresses([address])


@pytest.mark.parametrize(
    "address",
    ["93.184.216.34", "8.8.8.8", "2606:2800:220:1:248:1893:25c8:1946"],
)
def test_global_unicast_addresses_are_permitted(address):
    assert _validate_addresses([address]) == [address]


def test_resolution_set_is_rejected_if_any_address_is_private():
    # A rebinding name that resolves to one public and one private address must fail closed.
    with pytest.raises(NetworkPolicyError, match="non-global"):
        _validate_addresses(["93.184.216.34", "10.1.2.3"])
    with pytest.raises(NetworkPolicyError, match="non-global"):
        _validate_addresses(["93.184.216.34", "::1"])


@pytest.mark.parametrize("addresses", [[], ["not-an-ip"], ["127.0.0.1;8.8.8.8"]])
def test_unusable_resolution_results_are_denied(addresses):
    with pytest.raises(NetworkPolicyError):
        _validate_addresses(addresses)


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "gopher://example.test/",
        "ftp://example.test/file",
        "https://user:pw@example.test/",
        "https://user@example.test/",
        "http://127.0.0.1/",
        "http://[::1]/",
        "http://169.254.169.254/latest/meta-data/",
        "http://",  # missing host is rejected by the URL validator
    ],
)
def test_unsafe_urls_are_rejected_before_connecting(url):
    with pytest.raises((NetworkPolicyError, ValueError)):
        ControlledHttpClient._validate_url(url)


@pytest.mark.parametrize(
    "url", ["https://example.test/path?q=1", "http://example.test:8080/x"],
)
def test_public_urls_are_accepted_by_the_url_validator(url):
    assert str(ControlledHttpClient._validate_url(url)) == url


async def test_pinning_backend_revalidates_every_connection_attempt():
    """A rebinding resolver cannot pass a private address to a later connection attempt."""
    calls: list[tuple[str, int]] = []

    async def rebinding(host: str, port: int) -> list[str]:
        calls.append((host, port))
        return ["10.0.0.5"] if len(calls) > 1 else ["127.0.0.1"]

    backend = _PinnedBackend(rebinding)
    for _ in range(2):
        with pytest.raises(NetworkPolicyError, match="non-global"):
            await backend.connect_tcp("rebind.test", 443, timeout=1)
    assert calls == [("rebind.test", 443), ("rebind.test", 443)]


async def test_pinning_backend_refuses_unix_sockets():
    backend = _PinnedBackend()
    with pytest.raises(NetworkPolicyError, match="Unix domain sockets"):
        await backend.connect_unix_socket("/tmp/agent.sock")


async def test_network_mode_other_than_controlled_never_opens_a_connection():
    for mode in ("disabled", "direct_isolated"):
        async with ControlledHttpClient(network_mode=mode) as client:
            with pytest.raises(NetworkPolicyError):
                await client.request("GET", "https://example.test/")


async def test_unknown_http_methods_are_denied():
    async with ControlledHttpClient(network_mode="controlled") as client:
        with pytest.raises(NetworkPolicyError, match="method"):
            await client.request("TRACE", "https://example.test/")


async def _no_sleep(*_args, **_kwargs):
    return None


@pytest.fixture
def redirect_client(monkeypatch):
    import httpx

    seen: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/start":
            return httpx.Response(302, headers={"location": "https://good.example/final"})
        return httpx.Response(200, content=b"ok")

    client = ControlledHttpClient(transport=httpx.MockTransport(handler))
    return client, seen


async def test_redirect_to_private_target_is_rejected(redirect_client):
    client, seen = redirect_client
    import httpx

    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://127.0.0.1/admin"})

    client._client = httpx.AsyncClient(transport=httpx.MockTransport(handler),
                                       follow_redirects=False, trust_env=False)
    with pytest.raises(NetworkPolicyError):
        await client.request("GET", "https://good.example/start")
    await client.aclose()


async def test_https_downgrade_redirect_is_rejected(redirect_client):
    client, seen = redirect_client
    import httpx

    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://good.example/final"})

    client._client = httpx.AsyncClient(transport=httpx.MockTransport(handler),
                                       follow_redirects=False, trust_env=False)
    with pytest.raises(NetworkPolicyError, match="downgrade"):
        await client.request("GET", "https://good.example/start")
    await client.aclose()


async def test_cross_origin_redirect_strips_credentials(monkeypatch):
    import httpx

    seen: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.host == "start.example":
            return httpx.Response(302, headers={"location": "https://other.example/final"})
        return httpx.Response(200, content=b"ok")

    client = ControlledHttpClient(transport=httpx.MockTransport(handler))
    status, _, body = await client.request(
        "GET", "https://start.example/start",
        headers={"Authorization": "Bearer secret", "Cookie": "a=b", "X-Trace": "keep"})
    assert status == 200 and body == b"ok"
    assert len(seen) == 2
    second = seen[1]
    assert "authorization" not in second.headers
    assert "cookie" not in second.headers
    assert second.headers.get("x-trace") == "keep"
    await client.aclose()


async def test_redirect_limit_and_oversized_bodies_fail_closed():
    import httpx

    async def loop(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": str(request.url)})

    client = ControlledHttpClient(transport=httpx.MockTransport(loop))
    with pytest.raises(NetworkPolicyError, match="redirect"):
        await client.request("GET", "https://loop.example/start")
    await client.aclose()

    async def huge(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x" * 64, headers={"content-length": "64"})

    small = ControlledHttpClient(transport=httpx.MockTransport(huge), max_response_bytes=16)
    with pytest.raises(NetworkPolicyError, match="response"):
        await small.request("GET", "https://huge.example/")
    await small.aclose()
