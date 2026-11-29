"""Bounded storage for trusted built-ins, not a generic filesystem hard quota.

Only the fixed file helper may write workspace files; shell processes receive no
filesystem write rights. A service-owned flock covers accounting and the complete
child lifetime, including cancellation, across processes and BuiltinTools instances.
Defaults allow 16 MiB of logical file content, 1,024 files/directories/links, depth
16, and 2 MiB per new file (also limited by the executor's RLIMIT_FSIZE). Entry
limits bound empty-file/directory abuse; filesystem metadata/block overhead is not
measured. Existing host-created data is counted rather than trusted as a ledger.

Each execution gets a random tmp child, never the shared parent or a sibling.
Children have read-only access to it: the temporary file-content budget is zero.
At most 16 tmp entries, including directories left after a service crash, may
exist. Normal completion, errors and cancellation remove the owned directory;
crash leftovers fail closed at that bound and require service-side maintenance.
These limits apply to cooperating built-ins, not arbitrary writers on the host.
"""

from __future__ import annotations

import asyncio
import fcntl
import hashlib
import os
import secrets
import shutil
import stat
from collections.abc import AsyncIterator, Awaitable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

from mimi.models.identity import RequestContext


class WorkspaceLimitExceeded(RuntimeError):
    """A built-in would exceed its Principal's bounded storage allowance."""


@dataclass(frozen=True, slots=True)
class WorkspaceLimits:
    max_bytes: int = 16 * 1024 * 1024
    max_entries: int = 1024
    max_file_bytes: int = 2 * 1024 * 1024
    max_depth: int = 16
    max_tmp_entries: int = 16

    def __post_init__(self) -> None:
        if any(type(value) is not int or value <= 0 for value in (
                self.max_bytes, self.max_entries, self.max_file_bytes,
                self.max_depth, self.max_tmp_entries)):
            raise ValueError("workspace limits must be positive integers")


def workspace_paths(data_dir: str | Path, context: RequestContext) -> tuple[Path, Path]:
    """Return service-owned roots; the shared tmp root must never reach a child."""
    root = Path(data_dir).absolute()
    if context.assistant_id in {".", ".."}:
        raise PermissionError("invalid workspace Assistant identity")
    digest = hashlib.sha256(context.principal.storage_key().encode()).hexdigest()
    parent = root / "workspaces" / context.assistant_id / digest
    workspace, temporary = parent / "workspace", parent / "tmp"
    for current in (*reversed(root.parents), root, root / "workspaces",
                    root / "workspaces" / context.assistant_id, parent, workspace, temporary):
        if current.is_symlink():
            raise PermissionError("workspace ancestry cannot contain symbolic links")
        current.mkdir(exist_ok=True, mode=0o700)
        if not current.is_dir():
            raise PermissionError("workspace ancestry must contain directories")
    return workspace.resolve(), temporary.resolve()


async def complete_owned[T](operation: Awaitable[T]) -> T:
    """Join a bounded executor before releasing its lock or deleting its tmp.

    Shielding also covers subprocess creation, before the executor owns a Process
    handle. Cancellation waits for the child's existing wall-clock bound instead
    of risking an orphaned child writing after a capacity reservation is released.
    Repeated caller cancellation cannot interrupt that join.
    """
    worker = asyncio.ensure_future(operation)
    try:
        return await asyncio.shield(worker)
    except asyncio.CancelledError as cancelled:
        while not worker.done():
            try:
                await asyncio.shield(worker)
            except asyncio.CancelledError:
                continue
            except BaseException:
                break
        try:
            worker.result()
        except BaseException:
            pass  # Consume a late error while preserving the caller's cancellation.
        raise cancelled


class WorkspaceStorage:
    def __init__(self, data_dir: str | Path, context: RequestContext,
                 limits: WorkspaceLimits = WorkspaceLimits()) -> None:
        self.workspace, self.temporary = workspace_paths(data_dir, context)
        self.limits = limits

    def _usage(self, root: Path, *, max_bytes: int, max_entries: int) -> tuple[int, int]:
        """Count without following symlinks; stop at bounded traversal limits."""
        size = entries = 0
        pending = [(root, 0)]
        while pending:
            directory, depth = pending.pop()
            with os.scandir(directory) as children:
                for child in children:
                    metadata = child.stat(follow_symlinks=False)
                    entries += 1
                    if stat.S_ISDIR(metadata.st_mode):
                        if depth + 1 >= self.limits.max_depth:
                            raise WorkspaceLimitExceeded("workspace directory depth quota exceeded")
                        pending.append((Path(child.path), depth + 1))
                    elif stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
                        size += metadata.st_size
                        if stat.S_ISREG(metadata.st_mode) and metadata.st_nlink != 1:
                            raise PermissionError("workspace hard links are not supported")
                    else:
                        raise PermissionError("workspace contains an unsupported file type")
                    if size > max_bytes or entries > max_entries:
                        raise WorkspaceLimitExceeded("aggregate workspace storage quota exceeded")
        return size, entries

    def check_write(self, target: Path, size: int) -> None:
        """Reserve a new file and its missing directories while execution holds flock."""
        if size > self.limits.max_file_bytes:
            raise WorkspaceLimitExceeded("workspace per-file byte quota exceeded")
        try:
            parts = target.relative_to(self.workspace).parts
        except ValueError:
            raise PermissionError("writes must stay in the persistent workspace") from None
        if not parts or len(parts) > self.limits.max_depth:
            raise WorkspaceLimitExceeded("workspace path depth quota exceeded")
        current = self.workspace
        missing = 0
        for index, part in enumerate(parts):
            current /= part
            try:
                metadata = current.lstat()
            except FileNotFoundError:
                missing += 1
                continue
            if index == len(parts) - 1:
                raise PermissionError("workspace files are exclusive new creations")
            if not stat.S_ISDIR(metadata.st_mode):
                raise PermissionError("workspace path must contain only real directories")
        used_bytes, used_entries = self._usage(
            self.workspace, max_bytes=self.limits.max_bytes, max_entries=self.limits.max_entries)
        if used_bytes + size > self.limits.max_bytes or used_entries + missing > self.limits.max_entries:
            raise WorkspaceLimitExceeded("aggregate workspace storage quota exceeded")

    @asynccontextmanager
    async def execution(self) -> AsyncIterator[Path]:
        """Serialize this Principal's filesystem calls and own one private tmp."""
        lock_path = self.workspace.parent / ".workspace.lock"
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        locked = False
        temporary = None
        try:
            metadata = os.fstat(fd)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise PermissionError("workspace lock must be a private regular file")
            while not locked:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                except BlockingIOError:
                    await asyncio.sleep(0.01)
            self._usage(self.temporary, max_bytes=0,
                        max_entries=self.limits.max_tmp_entries - 1)
            candidate = self.temporary / secrets.token_hex(16)
            candidate.mkdir(mode=0o700)
            temporary = candidate
            yield temporary
        finally:
            try:
                if temporary is not None:
                    # Only delete the exact random directory created by this execution.
                    if (temporary.parent != self.temporary or temporary.resolve() != temporary
                            or temporary.is_symlink()):
                        raise PermissionError("temporary cleanup target changed")
                    shutil.rmtree(temporary)
            finally:
                if locked:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
