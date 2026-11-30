"""Small ctypes wrapper for Linux Landlock ABI 4 filesystem/network restrictions."""

from __future__ import annotations

import ctypes
import os
import platform
from pathlib import Path

from mimi.sandbox.capabilities import query_landlock_abi

# Landlock filesystem rights, ABI 1 through 4.
EXECUTE = 1 << 0
WRITE_FILE = 1 << 1
READ_FILE = 1 << 2
READ_DIR = 1 << 3
REMOVE_DIR = 1 << 4
REMOVE_FILE = 1 << 5
MAKE_CHAR = 1 << 6
MAKE_DIR = 1 << 7
MAKE_REG = 1 << 8
MAKE_SOCK = 1 << 9
MAKE_FIFO = 1 << 10
MAKE_BLOCK = 1 << 11
MAKE_SYM = 1 << 12
REFER = 1 << 13
TRUNCATE = 1 << 14
NET_BIND_TCP = 1 << 0
NET_CONNECT_TCP = 1 << 1

_FS_ABI1 = (1 << 13) - 1
_FS_ABI2 = _FS_ABI1 | REFER
_FS_ABI3 = _FS_ABI2 | TRUNCATE
_NET_ABI4 = NET_BIND_TCP | NET_CONNECT_TCP
_PATH_BENEATH = 1
_O_PATH = getattr(os, "O_PATH", 0o10000000)


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64)]


class _PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def _syscall(number: int, *args: object) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    call = libc.syscall
    call.restype = ctypes.c_long
    result = int(call(number, *args))
    if result < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return result


def _canonical_roots(values: tuple[str | Path, ...] | list[str | Path]) -> list[Path]:
    roots: list[Path] = []
    for value in values:
        path = Path(value)
        if not path.is_absolute():
            raise ValueError("Landlock roots must be absolute paths")
        try:
            resolved = path.resolve(strict=True)
        except OSError as exc:
            raise ValueError("Landlock root does not exist") from exc
        if resolved not in roots:
            roots.append(resolved)
    return roots


def _set_no_new_privs() -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    result = libc.prctl(ctypes.c_int(38), ctypes.c_ulong(1), ctypes.c_ulong(0),
                       ctypes.c_ulong(0), ctypes.c_ulong(0))
    if result != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))

def _add_path_rule(ruleset_fd: int, path: Path, access: int) -> None:
    fd = os.open(path, _O_PATH | os.O_CLOEXEC)
    try:
        attr = _PathBeneathAttr(access, fd)
        _syscall(445, ctypes.c_int(ruleset_fd), ctypes.c_uint32(_PATH_BENEATH),
                 ctypes.byref(attr), ctypes.c_uint32(0))
    finally:
        os.close(fd)


def apply_landlock(
    readonly_roots: tuple[str | Path, ...] | list[str | Path],
    writable_roots: tuple[str | Path, ...] | list[str | Path],
    *,
    require_network_denial: bool = True,
    executable_paths: tuple[str | Path, ...] | list[str | Path] = (),
) -> int:
    """Restrict the current process and descendants; errors must abort execution."""
    if platform.system() != "Linux" or platform.machine().lower() not in {
        "x86_64", "amd64", "aarch64", "arm64", "riscv64"
    }:
        raise RuntimeError("Landlock is unsupported on this platform")
    abi = query_landlock_abi()
    if abi < 4:
        raise RuntimeError("Landlock ABI 4 is required; refusing unsandboxed execution")

    fs_handled = _FS_ABI3
    net_handled = _NET_ABI4 if require_network_denial else 0
    attr = _RulesetAttr(fs_handled, net_handled)
    ruleset_fd = _syscall(444, ctypes.byref(attr), ctypes.sizeof(attr), ctypes.c_uint32(0))
    try:
        read_access = READ_FILE | READ_DIR
        write_access = READ_FILE | READ_DIR | WRITE_FILE | MAKE_DIR | MAKE_REG \
            | REMOVE_DIR | REMOVE_FILE | TRUNCATE | REFER
        for path in _canonical_roots(readonly_roots):
            _add_path_rule(ruleset_fd, path, read_access)
        for path in _canonical_roots(writable_roots):
            _add_path_rule(ruleset_fd, path, write_access)
        for path in _canonical_roots(executable_paths):
            if not path.is_file():
                raise ValueError("Landlock executable allowlist must contain files")
            _add_path_rule(ruleset_fd, path, READ_FILE | EXECUTE)
        _set_no_new_privs()
        _syscall(446, ctypes.c_int(ruleset_fd), ctypes.c_uint32(0))
    finally:
        os.close(ruleset_fd)
    return abi
