"""Deterministic authentication/quota races against temporary, real SQLite databases."""

from __future__ import annotations

import asyncio
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from mimi.admin import auth as auth_module
from mimi.admin.auth import AuthError, ConsoleAuth
from mimi.sandbox import quota as quota_module
from mimi.sandbox.quota import QuotaConfig, QuotaManager
from mimi.storage.sqlite import db_connection, transaction

_OLD = "original test password"
_NEW = "replacement test password"
_TIMEOUT = 10


class _ThreadGate:
    def __init__(self) -> None:
        self.entered = threading.Event()
        self.proceed = threading.Event()
        self.finished = threading.Event()

    def pause(self) -> None:
        self.entered.set()
        if not self.proceed.wait(_TIMEOUT):
            raise TimeoutError("test did not unblock the worker thread")


@pytest.fixture
def auth(tmp_path: Path) -> ConsoleAuth:
    instance = ConsoleAuth(tmp_path / "auth.sqlite3")
    instance.setup(_OLD)
    return instance


def _pause_password_verification(monkeypatch: pytest.MonkeyPatch) -> _ThreadGate:
    gate = _ThreadGate()
    original = auth_module._hash_password

    def paused(password: str, salt: bytes, iterations: int) -> str:
        result = original(password, salt, iterations)
        if threading.current_thread().name.startswith("stale-auth") and password == _OLD:
            gate.pause()
        return result

    monkeypatch.setattr(auth_module, "_hash_password", paused)
    return gate


def _credentials(auth: ConsoleAuth) -> tuple[str, str, int]:
    with db_connection(auth.path) as db:
        row = db.execute("SELECT * FROM console_admin WHERE admin_id=1").fetchone()
    return row["password_hash"], row["password_salt"], row["password_iterations"]


def test_login_cannot_create_session_after_password_rotation(auth, monkeypatch):
    session = auth.login(_OLD)
    gate = _pause_password_verification(monkeypatch)
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="stale-auth") as pool:
        pending = pool.submit(auth.login, _OLD)
        try:
            assert gate.entered.wait(_TIMEOUT)
            auth.change_password(session.token, _OLD, _NEW)
        finally:
            gate.proceed.set()
        with pytest.raises(AuthError, match="credentials"):
            pending.result(timeout=_TIMEOUT)
    assert not auth.authenticate(session.token)
    assert auth.authenticate(auth.login(_NEW).token)
    with db_connection(auth.path) as db:
        assert db.execute(
            "SELECT count(*) FROM console_sessions WHERE revoked_at IS NULL"
        ).fetchone()[0] == 1


@pytest.mark.parametrize("operation", ["login", "change_password"])
@pytest.mark.parametrize("column", ["password_hash", "password_salt", "password_iterations"])
def test_verified_credential_snapshot_must_match_at_write(auth, monkeypatch, operation, column):
    session = auth.login(_OLD)
    gate = _pause_password_verification(monkeypatch)
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="stale-auth") as pool:
        if operation == "login":
            pending = pool.submit(auth.login, _OLD)
        else:
            pending = pool.submit(auth.change_password, session.token, _OLD, _NEW)
        try:
            assert gate.entered.wait(_TIMEOUT)
            with db_connection(auth.path) as db, transaction(db):
                value = db.execute(f"SELECT {column} FROM console_admin").fetchone()[0]
                changed = value + 1 if column == "password_iterations" else value + "00"
                db.execute(f"UPDATE console_admin SET {column}=? WHERE admin_id=1", (changed,))
            expected = _credentials(auth)
        finally:
            gate.proceed.set()
        with pytest.raises(AuthError, match="credentials"):
            pending.result(timeout=_TIMEOUT)
    assert _credentials(auth) == expected
    assert auth.authenticate(session.token)
    with db_connection(auth.path) as db:
        assert db.execute("SELECT count(*) FROM console_sessions").fetchone()[0] == 1


def test_password_change_cannot_overwrite_concurrent_rotation(auth, monkeypatch):
    session = auth.login(_OLD)
    gate = _pause_password_verification(monkeypatch)
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="stale-auth") as pool:
        pending = pool.submit(auth.change_password, session.token, _OLD, "stale replacement password")
        try:
            assert gate.entered.wait(_TIMEOUT)
            auth.change_password(session.token, _OLD, _NEW)
        finally:
            gate.proceed.set()
        with pytest.raises(AuthError):
            pending.result(timeout=_TIMEOUT)
    assert not auth.authenticate(session.token)
    assert auth.authenticate(auth.login(_NEW).token)


@pytest.mark.parametrize("invalidated_by", ["revoke", "expiry"])
def test_password_change_rechecks_session_after_entering_write_transaction(
    auth, monkeypatch, invalidated_by,
):
    clock = [int(time.time())]
    monkeypatch.setattr(auth_module, "time", SimpleNamespace(
        time=lambda: clock[0], monotonic=time.monotonic,
    ))
    session = auth.login(_OLD)
    expected = _credentials(auth)
    gate = _ThreadGate()
    original = auth_module.transaction

    @contextmanager
    def delayed_transaction(db):
        if threading.current_thread().name.startswith("stale-auth"):
            gate.pause()
        with original(db):
            yield

    monkeypatch.setattr(auth_module, "transaction", delayed_transaction)
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="stale-auth") as pool:
        pending = pool.submit(auth.change_password, session.token, _OLD, _NEW)
        try:
            assert gate.entered.wait(_TIMEOUT)
            if invalidated_by == "revoke":
                auth.revoke(session.token)
            else:
                clock[0] = session.expires_at
        finally:
            gate.proceed.set()
        with pytest.raises(AuthError, match="session"):
            pending.result(timeout=_TIMEOUT)
    assert _credentials(auth) == expected
    assert not auth.authenticate(session.token)
    assert auth.authenticate(auth.login(_OLD).token)


def test_concurrent_failures_keep_throttle_and_client_lockout(tmp_path):
    auth = ConsoleAuth(tmp_path / "auth.sqlite3", max_failures=2)
    auth.setup(_OLD)
    start = threading.Barrier(9)

    def attempt() -> str:
        start.wait(timeout=_TIMEOUT)
        try:
            auth.login("wrong password", client="shared")
        except AuthError as exc:
            return str(exc)
        raise AssertionError("invalid password was accepted")

    with ThreadPoolExecutor(max_workers=8) as pool:
        pending = [pool.submit(attempt) for _ in range(8)]
        start.wait(timeout=_TIMEOUT)
        results = [future.result(timeout=_TIMEOUT) for future in pending]
    assert results.count("invalid console credentials") == 2
    assert results.count("too many failed console logins; try again later") == 6
    with pytest.raises(AuthError, match="too many"):
        auth.login(_OLD, client="shared")
    assert auth.authenticate(auth.login(_OLD, client="other").token)


def test_login_throttle_retains_success_reset_and_window_expiry(tmp_path, monkeypatch):
    auth = ConsoleAuth(tmp_path / "auth.sqlite3", max_failures=2, failure_window_seconds=30)
    auth.setup(_OLD)
    clock = [100.0]
    monkeypatch.setattr(auth_module, "time", SimpleNamespace(
        time=time.time, monotonic=lambda: clock[0],
    ))
    with pytest.raises(AuthError, match="credentials"):
        auth.login("wrong")
    assert auth.authenticate(auth.login(_OLD).token)
    for _ in range(2):
        with pytest.raises(AuthError, match="credentials"):
            auth.login("wrong")
    with pytest.raises(AuthError, match="too many"):
        auth.login(_OLD)
    clock[0] += 30
    assert auth.authenticate(auth.login(_OLD).token)


async def _wait_event(event: threading.Event) -> None:
    assert await asyncio.wait_for(asyncio.to_thread(event.wait, _TIMEOUT), _TIMEOUT + 1)


async def _loop_turn() -> None:
    """Let cancellation callbacks run, without a timing-dependent sleep."""
    future = asyncio.get_running_loop().create_future()
    asyncio.get_running_loop().call_soon(future.set_result, None)
    await future


def _gate_transactions(monkeypatch, gates: list[_ThreadGate], stage: str) -> None:
    original = quota_module.transaction
    counter = iter(range(len(gates)))
    lock = threading.Lock()

    @contextmanager
    def gated_transaction(db):
        with lock:
            index = next(counter, None)
        gate = gates[index] if index is not None else None
        try:
            with original(db):
                yield
                if gate is not None and stage == "before_commit":
                    gate.pause()
            if gate is not None and stage == "after_commit":
                gate.pause()
        finally:
            if gate is not None:
                gate.finished.set()

    monkeypatch.setattr(quota_module, "transaction", gated_transaction)


@pytest.mark.parametrize("stage", ["before_commit", "after_commit"])
async def test_cancelled_reservation_waits_for_commit_and_cleanup(tmp_path, monkeypatch, stage):
    manager = QuotaManager(tmp_path / "quota.sqlite3")
    config = QuotaConfig(daily_calls=3, max_concurrent=1, max_runtime_seconds=3)
    reservation, cleanup = _ThreadGate(), _ThreadGate()
    _gate_transactions(monkeypatch, [reservation, cleanup], stage)
    pending = asyncio.create_task(manager.reserve("a", "p", config))
    try:
        await _wait_event(reservation.entered)
        assert pending.cancel()
        await _loop_turn()
        assert not pending.done(), "cancellation escaped before the reservation worker finished"
        assert pending.cancel()
        await _loop_turn()
        assert not pending.done()
        reservation.proceed.set()
        await _wait_event(cleanup.entered)
        for _ in range(2):
            assert pending.cancel()
            await _loop_turn()
            assert not pending.done(), "repeated cancellation escaped lease cleanup"
        cleanup.proceed.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(pending, _TIMEOUT)
    finally:
        reservation.proceed.set()
        cleanup.proceed.set()
        await asyncio.gather(pending, return_exceptions=True)
        await _wait_event(reservation.finished)
    assert manager.usage("a", "p") == (1, 0)
    lease = await manager.reserve("a", "p", config)
    await lease.release()
    assert manager.usage("a", "p") == (2, 0)


@pytest.mark.parametrize("stage", ["before_commit", "after_commit"])
async def test_cancelled_release_finishes_before_propagating_cancellation(tmp_path, monkeypatch, stage):
    manager = QuotaManager(tmp_path / "quota.sqlite3")
    config = QuotaConfig(daily_calls=3, max_concurrent=1, max_runtime_seconds=3)
    lease = await manager.reserve("a", "p", config)
    gate = _ThreadGate()
    _gate_transactions(monkeypatch, [gate], stage)
    pending = asyncio.create_task(lease.release())
    try:
        await _wait_event(gate.entered)
        for _ in range(3):
            assert pending.cancel()
            await _loop_turn()
            assert not pending.done(), "cancellation escaped before the lease was released"
        gate.proceed.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(pending, _TIMEOUT)
    finally:
        gate.proceed.set()
        await asyncio.gather(pending, return_exceptions=True)
        await _wait_event(gate.finished)
    assert manager.usage("a", "p") == (1, 0)
    await lease.release()
    next_lease = await manager.reserve("a", "p", config)
    await next_lease.release()
    assert manager.usage("a", "p") == (2, 0)


async def test_cancelled_failed_reservation_preserves_cancellation_and_daily_count(
    tmp_path, monkeypatch,
):
    manager = QuotaManager(tmp_path / "quota.sqlite3")
    config = QuotaConfig(daily_calls=1, max_concurrent=1, max_runtime_seconds=3)
    lease = await manager.reserve("a", "p", config)
    await lease.release()
    original = manager._reserve
    gate = _ThreadGate()

    def delayed_reserve(*args):
        try:
            gate.pause()
            return original(*args)
        finally:
            gate.finished.set()

    monkeypatch.setattr(manager, "_reserve", delayed_reserve)
    pending = asyncio.create_task(manager.reserve("a", "p", config))
    try:
        await _wait_event(gate.entered)
        assert pending.cancel()
        await _loop_turn()
        assert not pending.done()
        gate.proceed.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(pending, _TIMEOUT)
    finally:
        gate.proceed.set()
        await asyncio.gather(pending, return_exceptions=True)
        await _wait_event(gate.finished)
    assert manager.usage("a", "p") == (1, 0)
