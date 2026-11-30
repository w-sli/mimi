"""Per-principal, redacted audit chains with explicit, verifiable retention anchors."""

from __future__ import annotations

import asyncio
import fcntl
import hashlib
import json
import math
import os
import re
import tempfile
import time
from collections import deque
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from mimi.models.identity import PrincipalKey

_SECRET_KEY = re.compile(r"password|api[_-]?key|token|cookie|secret|authorization|credential", re.I)
_ALLOWED_FIELDS = {
    "action", "actor", "assistant_id", "request_id", "tool", "status",
    "duration_ms", "parameter_fingerprint", "approval_id", "policy_revision",
    "binding_revision", "assistant_revision", "result_code", "reason_code", "source", "version",
    "rule_version", "template_version", "transition_id", "transition_at",
    # Non-secret request metadata needed to reconstruct an incident per record.
    "principal", "bot_id", "session_id", "session_generation", "exit_code",
    "target_principal", "revision", "assistant_revision",
}
_ZERO_HASH = "0" * 64
_HASH = re.compile(r"[0-9a-f]{64}")


def _redact(value: Any, *, key: str = "", depth: int = 0) -> Any:
    if _SECRET_KEY.search(key):
        return "[REDACTED]"
    if depth >= 6:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        return {str(k)[:128]: _redact(v, key=str(k), depth=depth + 1)
                for k, v in list(value.items())[:64]}
    if isinstance(value, (list, tuple)):
        return [_redact(item, depth=depth + 1) for item in value[:64]]
    if isinstance(value, str):
        return value[:512]
    if type(value) is float and not math.isfinite(value):
        return None
    if value is None or type(value) in (int, float, bool):
        return value
    return str(type(value).__name__)


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def parameter_fingerprint(arguments: Any) -> str:
    """Fingerprint untrusted arguments without persisting their values."""
    encoded = json.dumps(arguments, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@contextmanager
def _file_lock(path: Path, *, exclusive: bool = True):
    # The lock inode never changes when retention atomically replaces a log inode.
    fd = os.open(path.with_suffix(path.suffix + ".lock"),
                 os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _replace(path: Path, content: bytes) -> None:
    fd, name = tempfile.mkstemp(prefix=".audit-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def _open_log(path: Path):
    return os.fdopen(os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW), "rb")


class AuditTrail:
    """Local hash chains detect corruption, not a malicious host administrator."""

    def __init__(self, data_dir: str | Path) -> None:
        self.root = Path(data_dir) / "audit"
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.root, 0o700)
        self._locks = tuple(asyncio.Lock() for _ in range(128))

    def _path(self, principal: PrincipalKey) -> tuple[str, Path]:
        digest = hashlib.sha256(principal.storage_key().encode("utf-8")).hexdigest()
        return digest, self.root / f"{digest}.jsonl"

    async def append(self, principal: PrincipalKey, event: dict[str, Any]) -> str:
        digest, _ = self._path(principal)
        async with self._locks[int(digest[:8], 16) % len(self._locks)]:
            return await asyncio.to_thread(self.append_sync, principal, event)

    @staticmethod
    def _signed(record: dict[str, Any]) -> dict[str, Any]:
        return {**record, "hash": hashlib.sha256(_canonical(record)).hexdigest()}

    @staticmethod
    def _chain_tail(record: dict[str, Any]) -> str:
        return record["previous_hash"] if record.get("kind") == "retention_anchor" else record["hash"]

    def append_sync(self, principal: PrincipalKey, event: dict[str, Any]) -> str:
        if not isinstance(event, dict):
            raise TypeError("audit event must be a mapping")
        digest, path = self._path(principal)
        safe = {key: _redact(value, key=key) for key, value in event.items() if key in _ALLOWED_FIELDS}
        if len(_canonical(safe)) > 32768:
            raise ValueError("audit event exceeds size limit")
        with _file_lock(path):
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC | os.O_NOFOLLOW,
                         0o600)
            try:
                os.fchmod(fd, 0o600)
                size = os.lseek(fd, 0, os.SEEK_END)
                previous = _ZERO_HASH
                if size:
                    os.lseek(fd, max(0, size - 65536), os.SEEK_SET)
                    tail = os.read(fd, min(size, 65536))
                    if not tail.endswith(b"\n"):
                        raise ValueError("audit log has an incomplete final record")
                    last = json.loads(tail.splitlines()[-1])
                    previous = self._chain_tail(last)
                    if not isinstance(previous, str) or not _HASH.fullmatch(previous):
                        raise ValueError("audit log has malformed chain metadata")
                    if last.get("principal_hash") != digest:
                        raise ValueError("audit principal mismatch")
                entry = self._signed({"timestamp": time.time(), "principal_hash": digest,
                                      "prev_hash": previous, "event": safe})
                view = memoryview(_canonical(entry) + b"\n")
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError("audit append made no progress")
                    view = view[written:]
                os.fsync(fd)
                return entry["hash"]
            finally:
                os.close(fd)

    def read(self, principal: PrincipalKey, *, limit: int = 200, tool: str | None = None,
             since: float | None = None, until: float | None = None) -> list[dict[str, Any]]:
        """Filter the stream before bounding the result; never load an entire log."""
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("invalid audit read limit")
        if any(value is not None and not math.isfinite(value) for value in (since, until)):
            raise ValueError("invalid audit time")
        if since is not None and until is not None and since > until:
            raise ValueError("audit start exceeds end")
        _, path = self._path(principal)
        records: deque[dict[str, Any]] = deque(maxlen=limit)
        with _file_lock(path, exclusive=False):
            if not path.exists():
                return []
            with _open_log(path) as stream:
                for line in stream:
                    record = json.loads(line)
                    if record.get("kind") == "retention_anchor":
                        continue
                    timestamp, event = record["timestamp"], record["event"]
                    if tool is not None and event.get("tool") != tool:
                        continue
                    if since is not None and timestamp < since:
                        continue
                    if until is not None and timestamp > until:
                        continue
                    records.append({key: record[key] for key in ("timestamp", "hash", "prev_hash", "event")})
        return list(records)

    @staticmethod
    def _verify_path(path: Path, digest: str) -> bool:
        previous = _ZERO_HASH
        if not path.exists():
            return True
        try:
            with _open_log(path) as stream:
                for index, raw in enumerate(stream):
                    if not raw.endswith(b"\n"):
                        return False
                    record = json.loads(raw)
                    current_hash = record.pop("hash", None)
                    if (record.get("principal_hash") != digest
                            or hashlib.sha256(_canonical(record)).hexdigest() != current_hash):
                        return False
                    if record.get("kind") == "retention_anchor":
                        if index != 0 or not _HASH.fullmatch(str(record.get("previous_hash", ""))):
                            return False
                        previous = record["previous_hash"]
                    else:
                        if record.get("prev_hash") != previous:
                            return False
                        previous = current_hash
        except (ValueError, KeyError, TypeError):
            return False
        return True

    def verify(self, principal: PrincipalKey) -> bool:
        digest, path = self._path(principal)
        with _file_lock(path, exclusive=False):
            return self._verify_path(path, digest)

    def retention_days(self) -> int:
        path = self.root / "retention.json"
        with _file_lock(path, exclusive=False):
            if not path.exists():
                return 30
            with _open_log(path) as stream:
                days = json.load(stream)["days"]
        if type(days) is not int or not 1 <= days <= 3650:
            raise ValueError("invalid stored audit retention")
        return days

    def set_retention_days(self, days: int) -> None:
        if type(days) is not int or not 1 <= days <= 3650:
            raise ValueError("audit retention must be 1..3650 days")
        path = self.root / "retention.json"
        with _file_lock(path):
            _replace(path, _canonical({"days": days}))

    def prune(self, *, now: float | None = None) -> dict[str, int]:
        """Explicit admin action; atomic per stream, corruption stops that stream's cleanup."""
        now = time.time() if now is None else now
        if not math.isfinite(now):
            raise ValueError("invalid prune time")
        cutoff = now - self.retention_days() * 86400
        removed, streams = 0, 0
        for path in sorted(self.root.glob("*.jsonl")):
            digest = path.stem
            if not _HASH.fullmatch(digest):
                continue
            with _file_lock(path):
                if not self._verify_path(path, digest):
                    raise ValueError("refusing retention cleanup of an invalid audit chain")
                prior_hash, prior_count, count = _ZERO_HASH, 0, 0
                retained: list[bytes] = []
                with _open_log(path) as stream:
                    for line in stream:
                        record = json.loads(line)
                        if record.get("kind") == "retention_anchor":
                            prior_hash, prior_count = record["previous_hash"], record["removed_count"]
                            continue
                        if not retained and record["timestamp"] < cutoff:
                            prior_hash = record["hash"]
                            count += 1
                        else:
                            retained.append(line)
                if count:
                    # Checkpoint and surviving original records share ONE atomic replacement;
                    # a crash cannot leave a sidecar anchor out of sync with the chain.
                    anchor = self._signed({"kind": "retention_anchor", "principal_hash": digest,
                                           "previous_hash": prior_hash, "removed_count": prior_count + count,
                                           "pruned_at": now, "cutoff": cutoff})
                    _replace(path, _canonical(anchor) + b"\n" + b"".join(retained))
                    removed += count
                    streams += 1
        return {"removed_records": removed, "pruned_streams": streams}
