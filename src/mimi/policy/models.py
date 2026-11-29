"""Request-scoped authorization decisions and policy snapshots."""

from __future__ import annotations

import re
from dataclasses import dataclass

_TOOL = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def _tool_set(value: frozenset[str] | None, field: str) -> None:
    if value is None:
        return
    if not isinstance(value, frozenset) or any(
        not isinstance(item, str) or not _TOOL.fullmatch(item) for item in value
    ):
        raise ValueError(f"invalid {field}")


@dataclass(frozen=True, slots=True)
class GroupPolicy:
    allowed_tools: frozenset[str] | None = None
    chat_enabled: bool = True
    muted: bool = False
    revision: int = 1

    def __post_init__(self) -> None:
        _tool_set(self.allowed_tools, "group allowed_tools")
        if type(self.chat_enabled) is not bool or type(self.muted) is not bool:
            raise ValueError("group flags must be booleans")
        if type(self.revision) is not int or self.revision < 1:
            raise ValueError("group policy revision must be positive")


@dataclass(frozen=True, slots=True)
class PersonalPolicy:
    denied_tools: frozenset[str] = frozenset()
    chat_banned: bool = False
    revision: int = 1
    tools_banned: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.denied_tools, frozenset):
            raise ValueError("denied_tools must be a frozenset")
        if any(not isinstance(item, str) or not _TOOL.fullmatch(item) for item in self.denied_tools):
            raise ValueError("invalid personal denied_tools")
        if type(self.chat_banned) is not bool or type(self.tools_banned) is not bool:
            raise ValueError("personal policy flags must be boolean")
        if type(self.revision) is not int or self.revision < 1:
            raise ValueError("personal policy revision must be positive")


@dataclass(frozen=True, slots=True)
class PolicySnapshot:
    group: GroupPolicy
    personal: PersonalPolicy
    global_revision: int

    def __post_init__(self) -> None:
        if type(self.global_revision) is not int or self.global_revision < 1:
            raise ValueError("global policy revision must be positive")

    @property
    def revision(self) -> int:
        return max(self.global_revision, self.group.revision, self.personal.revision)


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    chat_allowed: bool
    silent: bool
    allowed_tools: frozenset[str]
    denied_reason: str | None
    owner: bool
    revision: int

    def allows(self, tool_name: str) -> bool:
        return tool_name in self.allowed_tools


def decide(
    *,
    assistant_tools: frozenset[str],
    runtime_tools: frozenset[str],
    policy: PolicySnapshot,
    owner: bool,
) -> PolicyDecision:
    """Intersect restrictions; owner bypasses only group/personal policy."""
    if not isinstance(assistant_tools, frozenset) or not isinstance(runtime_tools, frozenset):
        raise ValueError("tool sets must be immutable")
    if any(not _TOOL.fullmatch(name) for name in assistant_tools | runtime_tools):
        raise ValueError("invalid tool set")

    # Name the actual cause so audit rows are actionable; every silent cause is a
    # non-owner restriction, and owners bypass all of them.
    silent_reason: str | None = None
    if not owner:
        if policy.group.muted:
            silent_reason = "group_muted"
        elif policy.personal.chat_banned:
            silent_reason = "personal_chat_banned"
        elif not policy.group.chat_enabled:
            silent_reason = "group_chat_disabled"
    chat_allowed = owner or silent_reason is None
    silent = silent_reason is not None
    tools = assistant_tools & runtime_tools
    if not owner:
        if policy.group.allowed_tools is not None:
            tools &= policy.group.allowed_tools
        tools -= policy.personal.denied_tools
        if policy.personal.tools_banned:
            tools = frozenset()
    if not chat_allowed:
        tools = frozenset()
    reason = silent_reason if silent_reason is not None else (
        None if chat_allowed else "chat_denied")
    return PolicyDecision(
        chat_allowed=chat_allowed,
        silent=silent,
        allowed_tools=frozenset(tools),
        denied_reason=reason,
        owner=owner,
        revision=policy.revision,
    )
