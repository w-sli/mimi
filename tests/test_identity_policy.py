"""Identity and request-scoped ACL invariants."""

import pytest

from mimi.models.identity import Actor, PrincipalKey, RequestContext
from mimi.policy.models import GroupPolicy, PersonalPolicy, PolicySnapshot, decide


def test_principal_identity_excludes_group_members():
    group = PrincipalKey("onebot", "bot_1", "group", "g_7")
    assert group.storage_key() == PrincipalKey.from_storage_key(group.storage_key()).storage_key()
    assert group != PrincipalKey("onebot", "bot_1", "private", "g_7")
    assert group != PrincipalKey("onebot", "bot_2", "group", "g_7")


def test_request_context_rejects_mismatched_transport_identity():
    principal = PrincipalKey("onebot", "bot_1", "group", "g_7")
    with pytest.raises(ValueError, match="channel"):
        RequestContext(
            bot_id="bot_1", principal=principal, actor=Actor("other", "user_3"),
            assistant_id="a1", binding_revision=1, assistant_revision=1,
            policy_revision=1, session_id="main", session_generation="gen1",
        )


def test_owner_bypasses_only_group_and_personal_restrictions():
    snapshot = PolicySnapshot(
        group=GroupPolicy(frozenset(), chat_enabled=False, muted=True, revision=4),
        personal=PersonalPolicy(frozenset({"search"}), chat_banned=True, revision=3),
        global_revision=8,
    )
    decision = decide(
        assistant_tools=frozenset({"search", "shell"}),
        runtime_tools=frozenset({"search", "shell"}),
        policy=snapshot,
        owner=True,
    )
    assert decision.chat_allowed
    assert not decision.silent
    assert decision.allowed_tools == {"search", "shell"}


def test_owner_does_not_bypass_assistant_or_runtime_boundary():
    snapshot = PolicySnapshot(GroupPolicy(), PersonalPolicy(), global_revision=1)
    decision = decide(
        assistant_tools=frozenset({"search"}),
        runtime_tools=frozenset({"search", "shell"}),
        policy=snapshot,
        owner=True,
    )
    assert decision.allowed_tools == {"search"}
    assert not decision.allows("shell")


def test_personal_and_group_limits_do_not_mutate_shared_policy():
    group = GroupPolicy(frozenset({"search", "chat"}), revision=1)
    policy = PolicySnapshot(group, PersonalPolicy(frozenset({"search"})), 1)
    decision = decide(
        assistant_tools=frozenset({"search", "chat"}),
        runtime_tools=frozenset({"search", "chat"}),
        policy=policy,
        owner=False,
    )
    assert decision.allowed_tools == {"chat"}
    assert group.allowed_tools == {"search", "chat"}


def test_muted_group_is_silent_and_owner_exception_is_request_local():
    policy = PolicySnapshot(GroupPolicy(muted=True), PersonalPolicy(), 1)
    member = decide(
        assistant_tools=frozenset({"chat"}), runtime_tools=frozenset({"chat"}),
        policy=policy, owner=False,
    )
    owner = decide(
        assistant_tools=frozenset({"chat"}), runtime_tools=frozenset({"chat"}),
        policy=policy, owner=True,
    )
    assert member.silent and not member.chat_allowed
    assert not owner.silent and owner.chat_allowed
