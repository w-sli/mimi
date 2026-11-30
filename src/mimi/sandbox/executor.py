"""Linux command execution that refuses to start unless Landlock is installed."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import platform
import struct
import sys
from contextlib import nullcontext
from pathlib import Path
from typing import Callable, Sequence

from mimi.sandbox.quota import QuotaConfig, QuotaManager


class SandboxUnavailable(RuntimeError):
    pass


class OutputLimitExceeded(RuntimeError):
    pass


def _elf_interpreter(executable: Path) -> Path | None:
    """Read PT_INTERP so only the selected ELF loader gets execute permission."""
    with executable.open("rb") as stream:
        header = stream.read(64)
        if len(header) < 64 or header[:4] != b"\x7fELF" or header[4] not in (1, 2) or header[5] not in (1, 2):
            raise ValueError("command allowlist supports ELF binaries only")
        endian = "<" if header[5] == 1 else ">"
        wide = header[4] == 2
        offset = struct.unpack_from(endian + ("Q" if wide else "I"), header, 32 if wide else 28)[0]
        size, count = struct.unpack_from(endian + "HH", header, 54 if wide else 42)
        if size < (56 if wide else 32) or size > 1024 or count > 1024:
            raise ValueError("invalid ELF program headers")
        for i in range(count):
            stream.seek(offset + i * size)
            entry = stream.read(size)
            if len(entry) != size:
                raise ValueError("truncated ELF program header")
            if struct.unpack_from(endian + "I", entry)[0] != 3:
                continue
            start = struct.unpack_from(endian + ("Q" if wide else "I"), entry, 8 if wide else 4)[0]
            length = struct.unpack_from(endian + ("Q" if wide else "I"), entry, 32 if wide else 16)[0]
            if not 1 <= length <= 4096:
                raise ValueError("invalid ELF interpreter")
            stream.seek(start)
            raw = stream.read(length)
            if len(raw) != length or not raw.endswith(b"\x00"):
                raise ValueError("invalid ELF interpreter path")
            path = Path(os.fsdecode(raw[:-1]))
            if not path.is_absolute() or not path.is_file():
                raise ValueError("ELF interpreter is unavailable")
            return path.resolve(strict=True)
    return None


def _runtime_roots() -> set[Path]:
    """Read-only roots a re-executed interpreter needs for stdlib and extension modules."""
    candidates = {
        Path(sys.prefix), Path(sys.base_prefix) / "lib", Path(sys.base_exec_prefix) / "lib",
        Path("/usr/lib"), Path("/usr/local/lib"), Path("/lib"), Path("/lib64"),
        Path("/usr/bin"), Path("/bin"),
    }
    return {root.resolve(strict=True) for root in candidates if root.exists()}


class LandlockExecutor:
    def __init__(
        self,
        quota_manager: QuotaManager,
        *,
        network_mode: str | Callable[[], str] = "controlled",
    ) -> None:
        self.quota_manager = quota_manager
        self._network_mode = network_mode

    async def run(
        self,
        argv: Sequence[str],
        *,
        assistant_id: str,
        principal_key: str,
        workspace: str | Path,
        readonly_roots: Sequence[str | Path],
        writable_roots: Sequence[str | Path],
        allowed_executables: Sequence[str | Path],
        quota: QuotaConfig,
        runtime_roots: Sequence[str | Path] = (),
        reserve_quota: bool = True,
        workspace_writable: bool = True,
        input_data: bytes | None = None,
    ) -> tuple[int, bytes, bytes]:
        if input_data is not None and (not isinstance(input_data, bytes)
                                       or len(input_data) > 16 * 1024 * 1024):
            raise ValueError("sandbox input exceeds 16 MiB")
        if platform.system() != "Linux":
            raise SandboxUnavailable("Landlock is required; refusing to run without OS isolation")
        mode = self._network_mode() if callable(self._network_mode) else self._network_mode
        if mode not in {"disabled", "controlled", "direct_isolated"}:
            raise SandboxUnavailable("invalid global network mode; refusing execution")
        if mode == "direct_isolated":
            raise SandboxUnavailable("direct isolated networking is unavailable on this host")
        if not argv or any(not isinstance(item, str) or "\x00" in item for item in argv):
            raise ValueError("command arguments must be non-empty strings without NUL")
        if len(argv) > 256 or sum(len(item.encode("utf-8")) for item in argv) > 128 * 1024:
            raise ValueError("command argument list exceeds limits")
        workspace_path = Path(workspace)
        if workspace_path.is_symlink() or not workspace_path.is_dir():
            raise ValueError("workspace must be an existing, non-symlink directory")
        workspace_path = workspace_path.resolve(strict=True)

        allowed: set[Path] = set()
        for item in allowed_executables:
            candidate = Path(item)
            if not candidate.is_absolute():
                raise ValueError("allowed executables must be absolute paths")
            resolved = candidate.resolve(strict=True)
            if not resolved.is_file() or not os.access(resolved, os.X_OK):
                raise ValueError("allowed executable is unavailable")
            allowed.add(resolved)
        executable = Path(argv[0])
        if not executable.is_absolute():
            raise ValueError("executable path must be absolute")
        executable = executable.resolve(strict=True)
        if executable not in allowed:
            raise PermissionError("executable is not in the configured allowlist")
        normalized_argv = [str(executable), *argv[1:]]
        interpreter = _elf_interpreter(executable)
        executable_paths = [str(executable)]
        if interpreter is not None:
            executable_paths.append(str(interpreter))

        ro_roots = {Path(item).resolve(strict=True) for item in readonly_roots}
        ro_roots.update(Path(item).resolve(strict=True) for item in runtime_roots)
        ro_roots.add(executable.parent)
        ro_roots.update(_runtime_roots())
        rw_roots = {workspace_path} if workspace_writable else set()
        if not workspace_writable:
            ro_roots.add(workspace_path)
        for item in writable_roots:
            path = Path(item)
            if path.is_symlink() or not path.is_absolute() or not path.is_dir():
                raise ValueError("writable roots must be existing absolute non-symlink directories")
            rw_roots.add(path.resolve(strict=True))
        if any(root == Path("/") for root in rw_roots):
            raise ValueError("filesystem root may not be writable")

        package_root = Path(__file__).resolve().parents[2]
        bootstrap_code = (
            "import sys;sys.path.insert(0," + repr(str(package_root)) + ");"
            "from mimi.sandbox.bootstrap import main;main()"
        )
        config = {
            "executable": str(executable),
            "executable_paths": executable_paths,
            "argv": normalized_argv,
            "environment": {
                "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                "HOME": str(workspace_path), "TMPDIR": str(workspace_path),
            },
            "readonly_roots": sorted(str(path) for path in ro_roots),
            "writable_roots": sorted(str(path) for path in rw_roots),
            "limits": {
                "cpu_seconds": quota.max_runtime_seconds,
                "memory_bytes": quota.max_memory_bytes,
                "file_bytes": quota.max_output_bytes,
            },
        }
        payload = base64.urlsafe_b64encode(json.dumps(config, separators=(",", ":")).encode()).decode()
        lease = (await self.quota_manager.reserve(assistant_id, principal_key, quota)
                 if reserve_quota else nullcontext())
        async with lease:
            process = await asyncio.create_subprocess_exec(
                sys.executable, "-I", "-c", bootstrap_code, payload,
                cwd=workspace_path,
                stdin=asyncio.subprocess.PIPE if input_data is not None else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
            )
            try:
                stdout, stderr = await asyncio.wait_for(
                    self._collect(process, quota.max_output_bytes, input_data),
                    timeout=quota.max_runtime_seconds + 2,
                )
            except TimeoutError:
                if process.returncode is None:
                    process.kill()
                await process.wait()
                raise TimeoutError("sandbox execution wall-clock timeout") from None
            except BaseException:
                if process.returncode is None:
                    process.kill()
                await process.wait()
                raise
            if process.returncode == 125 and b"MIMI_SANDBOX_BOOTSTRAP_FAILURE:" in stderr:
                raise SandboxUnavailable("Landlock setup failed; command was not executed")
            return int(process.returncode or 0), stdout, stderr

    @staticmethod
    async def _collect(process: asyncio.subprocess.Process, output_limit: int,
                       input_data: bytes | None = None) -> tuple[bytes, bytes]:
        overflow = asyncio.Event()

        async def read_stream(stream: asyncio.StreamReader | None) -> bytes:
            if stream is None:
                return b""
            chunks: list[bytes] = []
            size = 0
            while data := await stream.read(65536):
                size += len(data)
                if size > output_limit:
                    overflow.set()
                    if process.returncode is None:
                        process.kill()
                    break
                chunks.append(data)
            return b"".join(chunks)

        async def feed() -> None:
            if process.stdin is not None:
                try:
                    process.stdin.write(input_data or b"")
                    await process.stdin.drain()
                except (BrokenPipeError, ConnectionResetError):
                    pass
                finally:
                    process.stdin.close()

        feed_task = asyncio.create_task(feed())
        stdout_task = asyncio.create_task(read_stream(process.stdout))
        stderr_task = asyncio.create_task(read_stream(process.stderr))
        wait_task = asyncio.create_task(process.wait())
        await asyncio.gather(feed_task, stdout_task, stderr_task, wait_task)
        if overflow.is_set():
            raise OutputLimitExceeded("sandbox output exceeded configured limit")
        return stdout_task.result(), stderr_task.result()
