"""Native security tests use only synthetic temporary files and no network traffic."""

import base64
import errno
import json
import os
import stat
import sys

import pytest

from mimi.sandbox import bootstrap
from mimi.sandbox.executor import LandlockExecutor
from mimi.sandbox.quota import QuotaConfig, QuotaManager


async def run_python(tmp_path, script):
    workspace = tmp_path / "workspace"
    workspace.mkdir(exist_ok=True)
    executor = LandlockExecutor(QuotaManager(tmp_path / "quota.sqlite3"))
    return await executor.run(
        [sys.executable, "-c", script], assistant_id="test", principal_key="test",
        workspace=workspace, readonly_roots=(), writable_roots=(workspace,),
        allowed_executables=(sys.executable,),
        quota=QuotaConfig(daily_calls=20, max_concurrent=1, max_runtime_seconds=5),
    )


@pytest.mark.parametrize("family, kind", [
    ("AF_INET", "SOCK_STREAM"),
    ("AF_INET", "SOCK_DGRAM"),
    ("AF_INET6", "SOCK_DGRAM"),
    ("AF_UNIX", "SOCK_STREAM"),
])
async def test_all_socket_families_refused_before_any_connection(tmp_path, family, kind):
    # No connect/send/bind call is made, even if the socket restriction were defective.
    code, _, error = await run_python(tmp_path, f"import socket; socket.socket(socket.{family}, socket.{kind})")
    assert code != 0 and b"Operation not permitted" in error


async def test_socketpair_and_process_creation_are_denied(tmp_path):
    for script in ("import socket; socket.socketpair()", "import os; os.fork()"):
        code, _, error = await run_python(tmp_path, script)
        assert code != 0 and b"Operation not permitted" in error


async def test_unapproved_executable_cannot_exec_directly(tmp_path):
    # A failed execution must never create the marker, even via an exec replacement.
    code, _, error = await run_python(tmp_path,
        "import os; os.execve('/usr/bin/touch', ['touch','escaped'], {})")
    assert code != 0 and b"Permission denied" in error
    assert not (tmp_path / "workspace" / "escaped").exists()


async def test_outside_metadata_cannot_be_changed_even_without_file_read(tmp_path):
    sentinel = tmp_path / "outside.txt"
    sentinel.write_text("synthetic protected data")
    sentinel.chmod(0o600)
    code, _, error = await run_python(tmp_path, f"import os; os.chmod({str(sentinel)!r}, 0o777)")
    assert code != 0 and b"Operation not permitted" in error
    assert stat.S_IMODE(sentinel.stat().st_mode) == 0o600
    before = sentinel.stat().st_mtime_ns
    code, _, error = await run_python(tmp_path, f"import os; os.utime({str(sentinel)!r}, (0,0))")
    assert code != 0 and b"Operation not permitted" in error
    assert sentinel.stat().st_mtime_ns == before


async def test_io_uring_is_denied_without_creating_a_ring(tmp_path):
    code, output, _ = await run_python(tmp_path,
        "import ctypes, errno; lib=ctypes.CDLL('libseccomp.so.2'); "
        "lib.seccomp_syscall_resolve_name.argtypes=[ctypes.c_char_p]; "
        "number=lib.seccomp_syscall_resolve_name(b'io_uring_setup'); "
        "c=ctypes.CDLL(None,use_errno=True); r=c.syscall(number,1,0); "
        "print(r, ctypes.get_errno()); assert r == -1 and ctypes.get_errno()==errno.EPERM")
    assert code == 0 and output.strip() == f"-1 {errno.EPERM}".encode()


@pytest.mark.parametrize("name,args", [
    ("clock_settime", "-1, 0"),
    ("settimeofday", "-1, -1"),
    ("adjtimex", "-1"),
    ("clock_adjtime", "-1, -1"),
    ("sethostname", "0, 1"),
    ("setdomainname", "0, 1"),
])
async def test_host_clock_and_identity_syscalls_are_denied(tmp_path, name, args):
    # Invalid pointers/clock IDs ensure even a defective filter cannot change the host.
    code, output, error = await run_python(tmp_path,
        "import ctypes,errno; lib=ctypes.CDLL('libseccomp.so.2'); "
        "lib.seccomp_syscall_resolve_name.argtypes=[ctypes.c_char_p]; "
        f"number=lib.seccomp_syscall_resolve_name({name.encode()!r}); "
        "assert number >= 0; c=ctypes.CDLL(None,use_errno=True); "
        f"r=c.syscall(number,{args}); "
        "print(r,ctypes.get_errno()); assert r == -1 and ctypes.get_errno()==errno.EPERM")
    assert code == 0, error.decode()
    assert output.strip() == f"-1 {errno.EPERM}".encode()


@pytest.mark.parametrize("unavailable", ["apply_landlock", "apply_seccomp"])
def test_failed_filter_installation_aborts_before_exec(monkeypatch, capfd, unavailable):
    config = {"limits": {"cpu_seconds": 1, "memory_bytes": 1000000, "file_bytes": 1000},
              "readonly_roots": [], "writable_roots": [], "executable": "/never/execute",
              "executable_paths": ["/never/execute"], "argv": ["/never/execute"], "environment": {}}
    monkeypatch.setattr(sys, "argv", ["bootstrap", base64.urlsafe_b64encode(json.dumps(config).encode()).decode()])
    monkeypatch.setattr(bootstrap.resource, "setrlimit", lambda *args: None)
    monkeypatch.setattr(bootstrap, "apply_landlock", lambda *args, **kwargs: None)
    monkeypatch.setattr(bootstrap, "apply_seccomp", lambda: None)
    called = []
    def fail(*args, **kwargs):
        raise OSError(f"synthetic {unavailable} unavailability")
    monkeypatch.setattr(bootstrap, unavailable, fail)
    monkeypatch.setattr(os, "execve", lambda *args: called.append(args))
    with pytest.raises(SystemExit) as exc:
        bootstrap.main()
    assert exc.value.code == 125 and called == []
    assert "MIMI_SANDBOX_BOOTSTRAP_FAILURE" in capfd.readouterr().err


async def test_readonly_roots_do_not_gain_execution_permission(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    readable = tmp_path / "readable"
    readable.mkdir()
    script = readable / "forbidden.sh"
    script.write_text("#!/bin/sh\ntouch escaped\n")
    script.chmod(0o755)
    executor = LandlockExecutor(QuotaManager(tmp_path / "quota.sqlite3"))
    code, _, error = await executor.run(
        [sys.executable, "-c", f"import os;os.execve({str(script)!r},['forbidden'],{{}})"],
        assistant_id="test", principal_key="test", workspace=workspace,
        readonly_roots=(readable,), writable_roots=(workspace,), allowed_executables=(sys.executable,),
        quota=QuotaConfig(daily_calls=1, max_concurrent=1, max_runtime_seconds=5),
    )
    assert code != 0 and b"Permission denied" in error
    assert not (workspace / "escaped").exists()
