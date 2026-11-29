"""Memory isolation, generation invalidation and explicit shared-memory approval."""

import pytest

from mimi.memory.store import AssistantMemoryStore
from mimi.models.identity import PrincipalKey


def test_short_term_history_isolated_by_principal_and_assistant(tmp_path):
    store_a = AssistantMemoryStore(tmp_path, "a" * 32)
    store_b = AssistantMemoryStore(tmp_path, "b" * 32)
    p1 = PrincipalKey("onebot", "bot1", "group", "g1")
    p2 = PrincipalKey("onebot", "bot1", "group", "g2")
    s1, s2 = store_a.capture_session(p1), store_a.capture_session(p2)
    assert store_a.append(s1, [{"role": "user", "content": "alpha"}])
    assert store_a.append(s2, [{"role": "user", "content": "beta"}])
    assert store_a.load(s1)[0]["content"] == "alpha"
    assert store_a.load(s2)[0]["content"] == "beta"
    other = store_b.capture_session(p1)
    assert other.assistant_id == store_b.assistant_id
    assert store_b.load(other) == []


def test_stale_generation_cannot_write_after_clear(tmp_path):
    store = AssistantMemoryStore(tmp_path, "c" * 32)
    principal = PrincipalKey("onebot", "bot1", "private", "u1")
    captured = store.capture_session(principal)
    cleared = store.clear(captured)
    assert cleared.generation != captured.generation
    assert store.append(cleared, [{"role": "assistant", "content": "new"}])
    assert not store.append(captured, [{"role": "assistant", "content": "stale"}])
    assert [entry["content"] for entry in store.load(cleared)] == ["new"]


def test_shared_long_term_memory_requires_owner_confirmation(tmp_path):
    store = AssistantMemoryStore(tmp_path, "d" * 32)
    p1 = PrincipalKey("onebot", "bot1", "group", "g1")
    proposal = store.propose_memory(
        principal=p1, actor_id="member1", request_id="req1", content="approved fact"
    )
    assert store.search_memory("approved") == []
    with pytest.raises(PermissionError):
        store.decide_memory_proposal(
            proposal, approver_actor="intruder", allowed_approvers=frozenset({"owner"}),
            accept=True,
        )
    memory_id = store.decide_memory_proposal(
        proposal, approver_actor="owner", allowed_approvers=frozenset({"owner"}),
        accept=True,
    )
    assert memory_id
    assert store.search_memory("approved")[0]["memory_id"] == memory_id
    assert store.delete_memory(memory_id)
    assert store.search_memory("approved") == []
