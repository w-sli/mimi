"""Trusted identity values passed through one inbound request."""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Any

_COMPONENT = re.compile(r"^[A-Za-z0-9_.:@+-]{1,128}$")
_CHANNEL = re.compile(r"^[a-z][a-z0-9_-]{0,39}$")


def _component(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not _COMPONENT.fullmatch(value):
        raise ValueError(f"invalid {field_name}")
    return value


@dataclass(frozen=True, slots=True)
class PrincipalKey:
    """A chat destination, never an individual member of a group."""

    channel: str
    bot_id: str
    scope: str
    peer_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.channel, str) or not _CHANNEL.fullmatch(self.channel):
            raise ValueError("invalid channel")
        _component(self.bot_id, "bot_id")
        if self.scope not in {"group", "private"}:
            raise ValueError("scope must be 'group' or 'private'")
        _component(self.peer_id, "peer_id")

    def storage_key(self) -> str:
        """Unambiguous key for SQL uniqueness and per-principal storage."""
        return json.dumps(
            [self.channel, self.bot_id, self.scope, self.peer_id],
            ensure_ascii=True,
            separators=(",", ":"),
        )

    @classmethod
    def from_storage_key(cls, value: str) -> PrincipalKey:
        raw = json.loads(value)
        if not isinstance(raw, list) or len(raw) != 4:
            raise ValueError("invalid PrincipalKey storage value")
        return cls(*raw)


@dataclass(frozen=True, slots=True)
class Actor:
    """The actual sender from a validated inbound transport event."""

    channel: str
    actor_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.channel, str) or not _CHANNEL.fullmatch(self.channel):
            raise ValueError("invalid channel")
        _component(self.actor_id, "actor_id")

    def storage_key(self) -> str:
        return json.dumps([self.channel, self.actor_id], separators=(",", ":"))


@dataclass(frozen=True, slots=True)
class RequestContext:
    """Server-created authority snapshot; never build this from model arguments."""

    bot_id: str
    principal: PrincipalKey
    actor: Actor
    assistant_id: str
    binding_revision: int
    assistant_revision: int
    policy_revision: int
    session_id: str
    session_generation: str
    request_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    is_owner: bool = False
    is_admin: bool = False
    # Trusted fixed-task identity captured by the document entry point, never model arguments.
    fixed_task: tuple[str, str, str | None, int] | None = None

    def __post_init__(self) -> None:
        _component(self.bot_id, "bot_id")
        _component(self.assistant_id, "assistant_id")
        _component(self.session_id, "session_id")
        _component(self.session_generation, "session_generation")
        _component(self.request_id, "request_id")
        if self.bot_id != self.principal.bot_id:
            raise ValueError("request bot does not match Principal")
        if self.actor.channel != self.principal.channel:
            raise ValueError("request Actor channel does not match Principal")
        for name in ("binding_revision", "assistant_revision", "policy_revision"):
            value = getattr(self, name)
            if type(value) is not int or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if type(self.is_owner) is not bool or type(self.is_admin) is not bool:
            raise ValueError("owner/admin flags must be booleans")
        if self.fixed_task is not None:
            if (not isinstance(self.fixed_task, tuple) or len(self.fixed_task) != 4
                    or type(self.fixed_task[3]) is not int or self.fixed_task[3] < 1):
                raise ValueError("invalid fixed-task snapshot")
            for value in self.fixed_task[:3]:
                if value is not None:
                    _component(value, "fixed-task identity")

    def to_public_dict(self) -> dict[str, Any]:
        """Return non-secret audit metadata; no caller text or tool arguments."""
        return {
            "request_id": self.request_id,
            "bot_id": self.bot_id,
            "principal": self.principal.storage_key(),
            "actor": self.actor.storage_key(),
            "assistant_id": self.assistant_id,
            "binding_revision": self.binding_revision,
            "assistant_revision": self.assistant_revision,
            "policy_revision": self.policy_revision,
            "session_id": self.session_id,
            "session_generation": self.session_generation,
        }
