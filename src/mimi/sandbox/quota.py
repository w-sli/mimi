"""Persistent, atomic per-principal execution quotas."""

from __future__ import annotations

import asyncio
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from mimi.assistant.models import AssistantConfig
from mimi.storage.sqlite import db_connection, initialize, transaction

_SCHEMA = """
CREATE TABLE quota_daily (
  assistant_id TEXT NOT NULL,
  principal_key TEXT NOT NULL,
  utc_day TEXT NOT NULL,
  calls INTEGER NOT NULL CHECK(calls >= 0),
  PRIMARY KEY(assistant_id,principal_key,utc_day)
);
CREATE TABLE quota_leases (
  lease_id TEXT PRIMARY KEY,
  assistant_id TEXT NOT NULL,
  principal_key TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX ix_quota_lease ON quota_leases(assistant_id,principal_key,expires_at);
"""


@dataclass(frozen=True, slots=True)
class QuotaConfig:
    daily_calls: int
    max_concurrent: int
    max_runtime_seconds: int
    max_memory_bytes: int = 512 * 1024 * 1024
    max_output_bytes: int = 2 * 1024 * 1024

    def __post_init__(self) -> None:
        limits = (self.daily_calls, self.max_concurrent, self.max_runtime_seconds,
                  self.max_memory_bytes, self.max_output_bytes)
        if any(type(value) is not int or value <= 0 for value in limits):
            raise ValueError("quota values must be positive integers")
        if self.daily_calls > 10_000_000 or self.max_concurrent > 256:
            raise ValueError("quota exceeds supported upper bound")
        if self.max_runtime_seconds > 86_400 or self.max_memory_bytes > 64 * 1024**3:
            raise ValueError("resource limit exceeds supported upper bound")
        if self.max_output_bytes > 1024 * 1024 * 1024:
            raise ValueError("output limit exceeds supported upper bound")


def config_limits(config: AssistantConfig) -> QuotaConfig:
    """Resolve unset resource limits to restrictive, documented runtime defaults."""
    return QuotaConfig(
        daily_calls=config.daily_calls or 500,
        max_concurrent=config.max_concurrent or 2,
        max_runtime_seconds=config.max_runtime_seconds or 120,
        max_memory_bytes=(config.max_memory_mb or 512) * 1024 * 1024,
    )


async def _wait_for_completion[T](task: asyncio.Task[T]) -> T:
    """Finish an owned worker after cancellation, even if the caller cancels again."""
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            # The worker must keep its result: a completed reservation may need
            # cleanup, and cancellation cannot interrupt an SQLite transaction.
            continue
    return task.result()


class QuotaLease:
    def __init__(self, manager: "QuotaManager", lease_id: str) -> None:
        self._manager = manager
        self.lease_id = lease_id
        self._released = False

    async def release(self) -> None:
        if not self._released:
            worker = asyncio.create_task(asyncio.to_thread(self._manager._release, self.lease_id))
            try:
                await asyncio.shield(worker)
            except asyncio.CancelledError:
                await _wait_for_completion(worker)
                self._released = True
                raise
            self._released = True

    async def __aenter__(self) -> "QuotaLease":
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.release()


class QuotaManager:
    """Quota counters and concurrency leases share one SQLite transaction boundary."""

    def __init__(self, registry_path: str | Path, *, lease_seconds: int = 3600) -> None:
        if type(lease_seconds) is not int or not 30 <= lease_seconds <= 86_400:
            raise ValueError("lease_seconds outside allowed range")
        self.path = Path(registry_path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.lease_seconds = lease_seconds
        initialize(self.path, _SCHEMA)

    def _reserve(self, assistant_id: str, principal_key: str, config: QuotaConfig) -> str:
        if not assistant_id or not principal_key or len(assistant_id) > 128 or len(principal_key) > 2048:
            raise ValueError("quota identity is invalid")
        now = int(time.time())
        day = datetime.now(timezone.utc).date().isoformat()
        lease_id = secrets.token_hex(16)
        with db_connection(self.path) as db, transaction(db):
            db.execute("DELETE FROM quota_leases WHERE expires_at<=?", (now,))
            row = db.execute(
                "SELECT calls FROM quota_daily WHERE assistant_id=? AND principal_key=? AND utc_day=?",
                (assistant_id, principal_key, day),
            ).fetchone()
            used = int(row["calls"]) if row else 0
            active = int(db.execute(
                "SELECT count(*) FROM quota_leases WHERE assistant_id=? AND principal_key=?",
                (assistant_id, principal_key),
            ).fetchone()[0])
            if active >= config.max_concurrent:
                raise RuntimeError("concurrent execution quota exceeded")
            if used >= config.daily_calls:
                raise RuntimeError("daily tool-call quota exceeded")
            db.execute(
                "INSERT INTO quota_daily VALUES(?,?,?,?) ON CONFLICT(assistant_id,principal_key,utc_day) "
                "DO UPDATE SET calls=calls+1",
                (assistant_id, principal_key, day, 1),
            )
            db.execute("INSERT INTO quota_leases VALUES(?,?,?,?)",
                       (lease_id, assistant_id, principal_key,
                        now + max(self.lease_seconds, config.max_runtime_seconds + 30)))
        return lease_id

    def _release(self, lease_id: str) -> None:
        with db_connection(self.path) as db, transaction(db):
            db.execute("DELETE FROM quota_leases WHERE lease_id=?", (lease_id,))

    async def reserve(self, assistant_id: str, principal_key: str,
                      config: QuotaConfig) -> QuotaLease:
        worker = asyncio.create_task(asyncio.to_thread(
            self._reserve, assistant_id, principal_key, config,
        ))
        try:
            lease_id = await asyncio.shield(worker)
        except asyncio.CancelledError as cancelled:
            try:
                lease_id = await _wait_for_completion(worker)
            except Exception:
                # A failed transaction made no lease; consume its exception and
                # preserve the caller's cancellation rather than a late error.
                raise cancelled from None
            cleanup = asyncio.create_task(asyncio.to_thread(self._release, lease_id))
            await _wait_for_completion(cleanup)
            # Daily calls stay charged: cancellation alone cannot prove that
            # an execution did not start. Only the concurrency lease is freed.
            raise
        return QuotaLease(self, lease_id)

    def usage(self, assistant_id: str, principal_key: str) -> tuple[int, int]:
        now = int(time.time())
        day = datetime.now(timezone.utc).date().isoformat()
        with db_connection(self.path) as db:
            row = db.execute(
                "SELECT calls FROM quota_daily WHERE assistant_id=? AND principal_key=? AND utc_day=?",
                (assistant_id, principal_key, day),
            ).fetchone()
            concurrent = int(db.execute(
                "SELECT count(*) FROM quota_leases WHERE assistant_id=? AND principal_key=? "
                "AND expires_at>?", (assistant_id, principal_key, now),
            ).fetchone()[0])
        return (int(row["calls"]) if row else 0, concurrent)
