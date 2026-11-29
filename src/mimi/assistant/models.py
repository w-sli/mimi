"""Validated configuration for one Assistant."""

from __future__ import annotations

import json
import re
import time
import uuid
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

from mimi.models.identity import _component

_TOOL_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


@dataclass(frozen=True, slots=True)
class AssistantConfig:
    """None means inherit; an explicit empty tuple/set means deny all."""

    system_prompt: str | None = None
    tools: tuple[str, ...] | None = None
    readable_roots: tuple[str, ...] | None = None
    writable_roots: tuple[str, ...] | None = None
    max_runtime_seconds: int | None = None
    max_memory_mb: int | None = None
    max_concurrent: int | None = None
    daily_calls: int | None = None
    parent_id: str | None = None
    sandbox_mode: str | None = None

    def __post_init__(self) -> None:
        if self.system_prompt is not None and not isinstance(self.system_prompt, str):
            raise ValueError("system_prompt must be text or inherited")
        if self.system_prompt is not None and len(self.system_prompt) > 100_000:
            raise ValueError("system_prompt is too large")
        if self.tools is not None:
            if not isinstance(self.tools, tuple) or any(
                not isinstance(tool, str) or not _TOOL_NAME.fullmatch(tool)
                for tool in self.tools
            ):
                raise ValueError("tools must be a tuple of safe tool names")
            if len(set(self.tools)) != len(self.tools):
                raise ValueError("duplicate tool name")
        for name in ("readable_roots", "writable_roots"):
            roots = getattr(self, name)
            if roots is not None:
                if not isinstance(roots, tuple):
                    raise ValueError(f"{name} must be a tuple")
                for root in roots:
                    if not isinstance(root, str) or not Path(root).is_absolute():
                        raise ValueError(f"{name} must contain absolute paths")
                    if "\x00" in root:
                        raise ValueError(f"{name} contains NUL")
        # Absolute writable roots would widen the blast radius beyond the per-Principal
        # workspace; reject them at configuration time instead of failing every tool call.
        if self.writable_roots:
            raise ValueError("writable_roots must be empty: only the Principal workspace is writable")
        for name, low, high in (
            ("max_runtime_seconds", 1, 3600),
            ("max_memory_mb", 32, 16_384),
            ("max_concurrent", 1, 256),
            ("daily_calls", 1, 10_000_000),
        ):
            value = getattr(self, name)
            if value is not None and (type(value) is not int or not low <= value <= high):
                raise ValueError(f"{name} outside allowed range")
        if self.sandbox_mode is not None and self.sandbox_mode not in {
                "read-only", "workspace-write", "danger-full-access"}:
            raise ValueError("invalid sandbox_mode")
        if self.parent_id is not None:
            _component(self.parent_id, "parent_id")

    def to_json(self) -> str:
        value = {item.name: getattr(self, item.name) for item in fields(self)}
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_json(cls, value: str) -> AssistantConfig:
        data = json.loads(value)
        if not isinstance(data, dict) or set(data) - {item.name for item in fields(cls)}:
            raise ValueError("invalid AssistantConfig")
        for name in ("tools", "readable_roots", "writable_roots"):
            if data.get(name) is not None:
                if not isinstance(data[name], list):
                    raise ValueError(f"{name} must be an array")
                data[name] = tuple(data[name])
        return cls(**data)

    def overlay(self, child: AssistantConfig) -> AssistantConfig:
        """Child non-None fields override inherited fields; empty collections deny all."""
        values: dict[str, Any] = {}
        for item in fields(self):
            override = getattr(child, item.name)
            values[item.name] = getattr(self, item.name) if override is None else override
        values["parent_id"] = child.parent_id
        return AssistantConfig(**values)


@dataclass(frozen=True, slots=True)
class Assistant:
    assistant_id: str
    name: str
    config: AssistantConfig
    revision: int
    active: bool
    created_at: int
    updated_at: int

    @classmethod
    def create(cls, name: str, config: AssistantConfig) -> Assistant:
        if not isinstance(name, str) or not name.strip() or len(name) > 160:
            raise ValueError("Assistant name is required (max 160 characters)")
        now = int(time.time())
        return cls(uuid.uuid4().hex, name.strip(), config, 1, True, now, now)
