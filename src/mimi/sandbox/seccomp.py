"""Mandatory seccomp restrictions supplement Landlock's path and TCP rules.

Landlock ABI 4 alone does not mediate UDP or abstract Unix sockets. Commands are
single-process tasks: network sockets, process creation and cross-process control
are denied before exec. Missing libseccomp/kernel support is a bootstrap failure.
"""

from __future__ import annotations

import ctypes
import errno
import platform

from mimi.sandbox.landlock import _set_no_new_privs

_ALLOW = 0x7FFF0000
_ERRNO_EPERM = 0x00050000 | errno.EPERM
# Resolve native architecture syscall numbers using libseccomp, not hardcoded tables.
_DENIED = (
    "socket", "socketpair", "connect", "bind", "listen", "accept", "accept4",
    "sendto", "sendmsg", "sendmmsg", "recvfrom", "recvmsg", "recvmmsg",
    "io_uring_setup", "io_uring_enter", "io_uring_register",
    "clone", "clone3", "fork", "vfork",
    "ptrace", "process_vm_readv", "process_vm_writev", "process_madvise",
    "kill", "tkill", "tgkill", "rt_sigqueueinfo", "rt_tgsigqueueinfo",
    "pidfd_send_signal", "pidfd_getfd", "pidfd_open", "kcmp", "perf_event_open",
    "prlimit64", "setrlimit", "sched_setaffinity", "sched_setparam", "sched_setscheduler", "setpriority",
    # Landlock ABI 4 does not mediate chmod/chown/xattr/time metadata changes.
    "chmod", "fchmod", "fchmodat", "fchmodat2", "chown", "lchown", "fchown", "fchownat",
    "utime", "utimes", "futimesat", "utimensat",
    "setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr", "fremovexattr",
    "mount", "umount2", "pivot_root", "chroot", "setns", "unshare",
    "fsopen", "fsconfig", "fsmount", "fspick", "open_tree", "move_mount", "mount_setattr",
    "bpf", "keyctl", "add_key", "request_key",
    "open_by_handle_at", "name_to_handle_at",
    "reboot", "init_module", "finit_module", "delete_module", "kexec_load", "kexec_file_load",
    "swapon", "swapoff",
    # Even allowlisted utilities such as date must never change host-wide state.
    "clock_settime", "clock_settime64", "settimeofday", "adjtimex", "clock_adjtime",
    "clock_adjtime64", "sethostname", "setdomainname",
)


def apply_seccomp() -> None:
    if platform.system() != "Linux":
        raise RuntimeError("seccomp is required on command execution")
    lib = ctypes.CDLL("libseccomp.so.2", use_errno=True)
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    # seccomp_rule_add is variadic; these are its four fixed arguments (no arg filters).
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_rule_add.restype = ctypes.c_int
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_load.restype = ctypes.c_int
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.restype = None
    context = lib.seccomp_init(_ALLOW)
    if not context:
        raise RuntimeError("seccomp ruleset allocation failed")
    try:
        for name in _DENIED:
            number = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
            # libseccomp uses negative pseudo-numbers for architecture-absent syscalls;
            # it rewrites multiplexed socket syscalls as needed.
            if number == -1:
                raise RuntimeError(f"seccomp cannot resolve required syscall: {name}")
            result = lib.seccomp_rule_add(context, _ERRNO_EPERM, number, 0)
            if result < 0:
                raise OSError(-result, f"seccomp cannot restrict syscall: {name}")
        _set_no_new_privs()
        result = lib.seccomp_load(context)
        if result < 0:
            raise OSError(-result, "seccomp filter installation failed")
    finally:
        lib.seccomp_release(context)
