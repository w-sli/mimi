"""Transactional assistant and binding registry tests use a temporary SQLite database."""

import pytest

from mimi.assistant.models import AssistantConfig
from mimi.assistant.repository import AssistantRepository
from mimi.models.identity import Actor, PrincipalKey


def test_bindings_are_principal_scoped_and_revisions_increase(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    a = repo.create_assistant("A", AssistantConfig(system_prompt="a", tools=("chat",)))
    b = repo.create_assistant("B", AssistantConfig(system_prompt="b", tools=("search",)))
    group_a = PrincipalKey("onebot", "bot1", "group", "g1")
    group_b = PrincipalKey("onebot", "bot1", "group", "g2")

    first = repo.bind(group_a, a.assistant_id)
    second = repo.bind(group_b, b.assistant_id)
    assert first.revision == second.revision == 1
    assert repo.get_binding(group_a).assistant_id == a.assistant_id
    assert repo.get_binding(group_b).assistant_id == b.assistant_id

    switched = repo.bind(group_a, b.assistant_id)
    assert switched.revision == 2
    assert repo.get_binding(group_a).assistant_id == b.assistant_id
    assert repo.get_binding(group_a).revision == 2


def test_unbound_principal_is_not_implicitly_routed(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    principal = PrincipalKey("onebot", "bot1", "private", "user1")
    assert repo.get_binding(principal) is None


def test_config_inheritance_distinguishes_inherit_from_empty_deny(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    parent = repo.create_assistant(
        "parent", AssistantConfig(system_prompt="parent prompt", tools=("chat", "search"),
                                   readable_roots=("/knowledge",), max_runtime_seconds=30)
    )
    child = repo.create_assistant(
        "child", AssistantConfig(parent_id=parent.assistant_id, tools=())
    )
    effective = repo.resolve_config(child.assistant_id)
    assert effective.system_prompt == "parent prompt"
    assert effective.tools == ()
    assert effective.readable_roots == ("/knowledge",)
    assert effective.max_runtime_seconds == 30


def test_inheritance_cycle_and_stale_revision_are_rejected(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    a = repo.create_assistant("A", AssistantConfig())
    b = repo.create_assistant("B", AssistantConfig(parent_id=a.assistant_id))
    with pytest.raises(ValueError, match="cycle"):
        repo.update_assistant(
            a.assistant_id, name="A", config=AssistantConfig(parent_id=b.assistant_id),
            expected_revision=1,
        )
    updated = repo.update_assistant(
        b.assistant_id, name="B2", config=AssistantConfig(parent_id=a.assistant_id),
        expected_revision=1,
    )
    assert updated.revision == 2
    with pytest.raises(RuntimeError, match="revision conflict"):
        repo.update_assistant(
            b.assistant_id, name="B3", config=AssistantConfig(), expected_revision=1,
        )


def test_group_and_global_personal_policies_are_independent(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    group = PrincipalKey("onebot", "bot1", "group", "g1")
    actor = Actor("onebot", "member1")
    repo.bind(group, repo.create_assistant("A").assistant_id)
    repo.set_group_policy(group, allowed_tools=frozenset({"chat", "search"}), muted=True)
    repo.set_personal_policy(actor, denied_tools=frozenset({"search"}), chat_banned=True)
    snapshot = repo.get_policy_snapshot(group, actor)
    assert snapshot.group.muted
    assert snapshot.personal.chat_banned
    assert "search" in snapshot.group.allowed_tools
    assert "search" in snapshot.personal.denied_tools


def test_owner_and_network_policy_defaults_fail_closed(tmp_path):
    repo = AssistantRepository(tmp_path / "registry.sqlite3")
    actor = Actor("onebot", "owner1")
    assert not repo.is_owner(actor)
    repo.set_owner(actor, enabled=True)
    assert repo.is_owner(actor)
    assert repo.get_network_mode() == ("controlled", 1)
    with pytest.raises(RuntimeError, match="cannot enforce"):
        repo.set_network_mode("direct_isolated", can_direct_isolate=False)
    assert repo.get_network_mode()[0] == "controlled"
    assert repo.set_network_mode("disabled", can_direct_isolate=False) == 2
    assert repo.get_network_mode()[0] == "disabled"
