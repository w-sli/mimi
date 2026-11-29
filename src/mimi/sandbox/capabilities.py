"""Host capability probes for fail-closed execution paths."""

from __future__ import annotations

import ctypes
import platform
from dataclasses import dataclass
from pathlib import Path

_LANDLOCK_CREATE_RULESET_VERSION = 1


@dataclass(frozen=True, slots=True)
class SandboxCapabilities:
    linux: bool
    landlock_abi: int
    landlock_filesystem: bool
    landlock_network: bool
    direct_isolated_network: bool
    reason: str | None = None
    seccomp: bool = False


def query_landlock_abi() -> int:
    """Return the kernel Landlock ABI, or 0 when probing is unavailable."""
    if platform.system() != "Linux" or platform.machine().lower() not in {
        "x86_64", "amd64", "aarch64", "arm64", "riscv64"
    }:
        return 0
    libc = ctypes.CDLL(None, use_errno=True)
    syscall = libc.syscall
    syscall.restype = ctypes.c_long
    result = syscall(444, ctypes.c_void_p(), ctypes.c_size_t(0),
                     ctypes.c_uint32(_LANDLOCK_CREATE_RULESET_VERSION))
    return int(result) if result >= 0 else 0


def query_seccomp() -> bool:
    """libseccomp and kernel seccomp actions are both mandatory for command execution."""
    if platform.system() != "Linux":
        return False
    try:
        ctypes.CDLL("libseccomp.so.2", use_errno=True)
    except OSError:
        return False
    return Path("/proc/sys/kernel/seccomp/actions_avail").is_file()


def probe_capabilities() -> SandboxCapabilities:
    """Probe mandatory kernel support; direct network isolation is never assumed."""
    linux = platform.system() == "Linux"
    abi = query_landlock_abi() if linux else 0
    seccomp = query_seccomp() if linux else False
    if not linux:
        reason = "Landlock is available only on Linux"
    elif abi < 4:
        reason = "Landlock ABI 4 or newer is required for filesystem and TCP restrictions"
    elif not seccomp:
        reason = "libseccomp and kernel seccomp actions are required for command execution"
    else:
        reason = "direct network namespace/firewall isolation has not been verified"
    return SandboxCapabilities(
        linux=linux,
        landlock_abi=abi,
        landlock_filesystem=linux and abi >= 1,
        landlock_network=linux and abi >= 4,
        direct_isolated_network=False,
        reason=reason,
        seccomp=seccomp,
    )


def require_network_mode(mode: str, capabilities: SandboxCapabilities | None = None) -> None:
    if mode not in {"disabled", "controlled", "direct_isolated"}:
        raise ValueError("unsupported network mode")
    caps = capabilities or probe_capabilities()
    if mode == "direct_isolated" and not caps.direct_isolated_network:
        raise RuntimeError("direct isolated networking is unavailable on this host")
