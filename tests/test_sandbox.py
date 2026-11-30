from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

from mimi.sandbox.capabilities import probe_capabilities
from mimi.sandbox.controlled_http import ControlledHttpClient, NetworkPolicyError
from mimi.sandbox.executor import (
    LandlockExecutor,
    OutputLimitExceeded,
    SandboxUnavailable,
    _runtime_roots,
)
from mimi.sandbox.quota import QuotaConfig, QuotaManager


@pytest.mark.asyncio
async def test_quota_is_atomic_and_releases_concurrency_lease(tmp_path: Path) -> None:
    manager = QuotaManager(tmp_path / "quota.sqlite3")
    config = QuotaConfig(daily_calls=2, max_concurrent=1, max_runtime_seconds=3)
    first = await manager.reserve("a", "p", config)
    with pytest.raises(RuntimeError, match="concurrent"):
        await manager.reserve("a", "p", config)
    await first.release()
    assert manager.usage("a", "p") == (1, 0)
    second = await manager.reserve("a", "p", config)
    await second.release()
    assert manager.usage("a", "p") == (2, 0)
    with pytest.raises(RuntimeError, match="daily"):
        await manager.reserve("a", "p", config)


@pytest.mark.asyncio
async def test_simultaneous_quota_reservations_cannot_overdraw_daily_limit(
    tmp_path: Path,
) -> None:
    manager = QuotaManager(tmp_path / "quota.sqlite3")
    config = QuotaConfig(daily_calls=1, max_concurrent=4, max_runtime_seconds=3)

    async def attempt():
        try:
            return await manager.reserve("a", "p", config)
        except RuntimeError:
            return None

    leases = await asyncio.gather(attempt(), attempt())
    winners = [lease for lease in leases if lease is not None]
    assert len(winners) == 1
    await winners[0].release()
    assert manager.usage("a", "p") == (1, 0)


@pytest.mark.asyncio
async def test_controlled_http_rejects_private_addresses_and_unsafe_urls() -> None:
    async def private_resolution(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34", "127.0.0.1"]

    async with ControlledHttpClient(resolver=private_resolution) as client:
        with pytest.raises(NetworkPolicyError, match="non-global"):
            await client.request("GET", "http://example.test/")
        with pytest.raises(NetworkPolicyError, match="userinfo"):
            await client.request("GET", "https://user:secret@example.test/")
        with pytest.raises(NetworkPolicyError, match="HTTP and HTTPS"):
            await client.request("GET", "file:///etc/passwd")
        with pytest.raises(NetworkPolicyError, match="non-public"):
            await client.request("GET", "http://127.0.0.1/")


@pytest.mark.asyncio
async def test_controlled_http_observes_live_global_network_mode() -> None:
    state = {"mode": "disabled"}

    async def public_resolution(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]

    async with ControlledHttpClient(
        network_mode=lambda: state["mode"], resolver=public_resolution
    ) as client:
        with pytest.raises(NetworkPolicyError):
            await client.request("GET", "https://example.test/")
        state["mode"] = "direct_isolated"
        with pytest.raises(NetworkPolicyError):
            await client.request("GET", "https://example.test/")


@pytest.mark.asyncio
@pytest.mark.skipif(
    probe_capabilities().landlock_abi < 4,
    reason="Landlock ABI 4 is required by the executor",
)
async def test_landlock_executor_allows_workspace_and_denies_outside_paths(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "principal-workspace"
    workspace.mkdir()
    quota_manager = QuotaManager(tmp_path / "quota.sqlite3")
    executor = LandlockExecutor(quota_manager)
    quota = QuotaConfig(
        daily_calls=8, max_concurrent=1, max_runtime_seconds=8, max_output_bytes=8192
    )

    code, output, _ = await executor.run(
        [sys.executable, "-c", "from pathlib import Path;Path('ok.txt').write_text('ok');print('done')"],
        assistant_id="a", principal_key="p", workspace=workspace,
        readonly_roots=(), writable_roots=(workspace,),
        allowed_executables=(sys.executable,), quota=quota,
    )
    assert code == 0
    assert output.strip() == b"done"
    assert (workspace / "ok.txt").read_text() == "ok"

    outside = tmp_path / "outside.txt"
    code, _, stderr = await executor.run(
        [sys.executable, "-c", f"from pathlib import Path;Path({str(outside)!r}).write_text('no')"],
        assistant_id="a", principal_key="p", workspace=workspace,
        readonly_roots=(), writable_roots=(workspace,),
        allowed_executables=(sys.executable,), quota=quota,
    )
    assert code != 0
    assert not outside.exists()
    assert b"PermissionError" in stderr

    code, _, stderr = await executor.run(
        [sys.executable, "-c", "open('/etc/passwd').read()"],
        assistant_id="a", principal_key="p", workspace=workspace,
        readonly_roots=(), writable_roots=(workspace,),
        allowed_executables=(sys.executable,), quota=quota,
    )
    assert code != 0
    assert b"PermissionError" in stderr


@pytest.mark.asyncio
@pytest.mark.skipif(
    probe_capabilities().landlock_abi < 4,
    reason="Landlock ABI 4 is required by the executor",
)
async def test_landlock_executor_enforces_output_and_executable_limits(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    executor = LandlockExecutor(QuotaManager(tmp_path / "quota.sqlite3"))
    quota = QuotaConfig(
        daily_calls=4, max_concurrent=1, max_runtime_seconds=8, max_output_bytes=1024
    )
    with pytest.raises(PermissionError, match="allowlist"):
        await executor.run(
            [sys.executable, "-c", "pass"], assistant_id="a", principal_key="p",
            workspace=workspace, readonly_roots=(), writable_roots=(workspace,),
            allowed_executables=(), quota=quota,
        )
    with pytest.raises(OutputLimitExceeded):
        await executor.run(
            [sys.executable, "-c", "print('x' * 10000)"], assistant_id="a", principal_key="p",
            workspace=workspace, readonly_roots=(), writable_roots=(workspace,),
            allowed_executables=(sys.executable,), quota=quota,
        )


@pytest.mark.asyncio
async def test_executor_enforces_network_disabled_mode(tmp_path: Path) -> None:
    mode = {"value": "disabled"}
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    executor = LandlockExecutor(
        QuotaManager(tmp_path / "quota.sqlite3"), network_mode=lambda: mode["value"]
    )
    if probe_capabilities().landlock_abi >= 4:
        code, _, stderr = await executor.run(
            [sys.executable, "-c", "import socket; s=socket.socket(); s.connect(('93.184.216.34', 80))"],
            assistant_id="a", principal_key="p", workspace=workspace,
            readonly_roots=(), writable_roots=(workspace,),
            allowed_executables=(sys.executable,),
            quota=QuotaConfig(daily_calls=2, max_concurrent=1, max_runtime_seconds=3),
        )
        assert code != 0
        assert b"PermissionError" in stderr
    mode["value"] = "direct_isolated"
    with pytest.raises(SandboxUnavailable):
        await executor.run(
            [sys.executable, "-c", "print('should not run')"],
            assistant_id="a", principal_key="p", workspace=workspace,
            readonly_roots=(), writable_roots=(workspace,),
            allowed_executables=(sys.executable,),
            quota=QuotaConfig(daily_calls=2, max_concurrent=1, max_runtime_seconds=3),
        )


@pytest.mark.parametrize("system", ["Darwin", "Windows"])
async def test_executor_refuses_non_linux_before_spawning(tmp_path, monkeypatch, system):
    manager = QuotaManager(tmp_path / "quota.sqlite3")
    executor = LandlockExecutor(manager)
    monkeypatch.setattr("mimi.sandbox.executor.platform.system", lambda: system)

    async def unexpected_spawn(*args, **kwargs):
        pytest.fail("unsupported platform must not start a child process")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", unexpected_spawn)
    with pytest.raises(SandboxUnavailable, match="Landlock is required"):
        await executor.run(
            [sys.executable, "-c", "pass"], assistant_id="a", principal_key="p",
            workspace=tmp_path, readonly_roots=(), writable_roots=(tmp_path,),
            allowed_executables=(sys.executable,), quota=QuotaConfig(daily_calls=2, max_concurrent=1, max_runtime_seconds=3),
        )
    assert manager.usage("a", "p") == (0, 0)


@pytest.mark.parametrize("argv, allowed, error, message", [
    (["python", "-c", "pass"], (sys.executable,), ValueError, "must be absolute"),
    ([sys.executable, "-c", "pass"], (), PermissionError, "allowlist"),
])
async def test_executor_rejects_invalid_executable_before_spawning(
    tmp_path, monkeypatch, argv, allowed, error, message,
):
    manager = QuotaManager(tmp_path / "quota.sqlite3")
    executor = LandlockExecutor(manager)
    monkeypatch.setattr("mimi.sandbox.executor.platform.system", lambda: "Linux")

    async def unexpected_spawn(*args, **kwargs):
        pytest.fail("unapproved executable must not start a child process")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", unexpected_spawn)
    with pytest.raises(error, match=message):
        await executor.run(
            argv, assistant_id="a", principal_key="p", workspace=tmp_path,
            readonly_roots=(), writable_roots=(tmp_path,),
            allowed_executables=allowed, quota=QuotaConfig(daily_calls=2, max_concurrent=1, max_runtime_seconds=3),
        )
    assert manager.usage("a", "p") == (0, 0)


@pytest.mark.parametrize("bootstrap_failure", [True, False])
async def test_executor_distinguishes_bootstrap_failure_and_releases_lease(
    tmp_path, monkeypatch, bootstrap_failure,
):
    manager = QuotaManager(tmp_path / "quota.sqlite3")
    executor = LandlockExecutor(manager)
    monkeypatch.setattr("mimi.sandbox.executor.platform.system", lambda: "Linux")
    error = (b"MIMI_SANDBOX_BOOTSTRAP_FAILURE: OSError: synthetic isolation failure\n"
             if bootstrap_failure else b"command exited with status 125\n")

    class FinishedProcess:
        returncode = 125
        stdin = None

        def __init__(self):
            self.stdout = asyncio.StreamReader()
            self.stdout.feed_eof()
            self.stderr = asyncio.StreamReader()
            self.stderr.feed_data(error)
            self.stderr.feed_eof()

        async def wait(self):
            return self.returncode

    launches = []

    async def fake_spawn(*args, **kwargs):
        launches.append((args, kwargs))
        return FinishedProcess()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_spawn)
    arguments = dict(
        assistant_id="a", principal_key="p", workspace=tmp_path,
        readonly_roots=(), writable_roots=(tmp_path,),
        allowed_executables=(sys.executable,), quota=QuotaConfig(daily_calls=2, max_concurrent=1, max_runtime_seconds=3),
    )
    if bootstrap_failure:
        with pytest.raises(SandboxUnavailable, match="command was not executed"):
            await executor.run([sys.executable, "-c", "pass"], **arguments)
    else:
        assert await executor.run([sys.executable, "-c", "pass"], **arguments) == (125, b"", error)
    assert len(launches) == 1
    assert launches[0][0][1:3] == ("-I", "-c")
    assert "mimi.sandbox.bootstrap" in launches[0][0][3]
    assert manager.usage("a", "p") == (1, 0)


def test_runtime_roots_follow_a_non_system_interpreter(tmp_path, monkeypatch):
    # Hosted runners install Python outside /usr; a venv there re-executes an
    # interpreter whose stdlib lives under its base prefix, not /usr/lib.
    prefix = tmp_path / "python"
    (prefix / "lib" / "python3.12").mkdir(parents=True)
    monkeypatch.setattr(sys, "base_prefix", str(prefix))
    monkeypatch.setattr(sys, "base_exec_prefix", str(prefix))
    assert (prefix.resolve() / "lib") in _runtime_roots()
