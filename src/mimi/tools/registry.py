"""Validated tool declarations and request-scoped dual authorization."""

from __future__ import annotations

import asyncio
import inspect
import json
import re
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from mimi.audit.trail import AuditTrail, parameter_fingerprint
from mimi.models.identity import Actor, RequestContext
from mimi.policy.models import PolicyDecision
from mimi.sandbox.quota import QuotaConfig, QuotaManager
from mimi.tools.approvals import ApprovalRecord, ApprovalStore

_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


class ToolDenied(PermissionError):
    """A pre-execution refusal that must be audited with a machine-readable code."""

    def __init__(self, reason: str, message: str = "tool execution was denied") -> None:
        super().__init__(message)
        self.reason = reason
_SCHEMA_TYPES = {"object", "array", "string", "integer", "number", "boolean", "null"}
Handler = Callable[[RequestContext, dict[str, Any]], Any | Awaitable[Any]]
FreshAuthorization = Callable[[RequestContext], Awaitable[tuple[RequestContext, PolicyDecision]]]


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    name: str
    description: str
    schema: Mapping[str, Any]
    handler: Handler
    high_risk: bool = False
    revision: int = 1
    network_access: bool = False
    chat_command_only: bool = False

    def __post_init__(self) -> None:
        if not _NAME.fullmatch(self.name):
            raise ValueError("invalid tool name")
        if not isinstance(self.description, str) or len(self.description) > 1000:
            raise ValueError("invalid tool description")
        if (type(self.high_risk) is not bool or type(self.network_access) is not bool
                or type(self.chat_command_only) is not bool
                or type(self.revision) is not int or self.revision < 1):
            raise ValueError("invalid tool metadata")
        normalized = json.loads(json.dumps(self.schema, allow_nan=False))
        if not isinstance(normalized, dict) or normalized.get("type") != "object":
            raise ValueError("tool schema must be a JSON object schema")
        _validate_schema(normalized)
        object.__setattr__(self, "schema", normalized)


def _validate_schema(schema: dict[str, Any], depth: int = 0) -> None:
    if depth > 16:
        raise ValueError("tool schema is too deeply nested")
    allowed = {"type", "properties", "required", "additionalProperties", "enum", "items"}
    if set(schema) - allowed or schema.get("type") not in _SCHEMA_TYPES:
        raise ValueError("unsupported tool schema construct")
    if schema.get("type") == "object":
        props = schema.get("properties", {})
        req = schema.get("required", [])
        if not isinstance(props, dict) or len(props) > 128:
            raise ValueError("invalid tool object properties")
        if not isinstance(req, list) or any(key not in props for key in req):
            raise ValueError("invalid tool required fields")
        if schema.get("additionalProperties", False) is not False:
            raise ValueError("tool schemas must deny additional properties")
        for child in props.values():
            if not isinstance(child, dict):
                raise ValueError("invalid tool property schema")
            _validate_schema(child, depth + 1)
    if schema.get("type") == "array":
        item = schema.get("items")
        if not isinstance(item, dict):
            raise ValueError("array schema requires item type")
        _validate_schema(item, depth + 1)
    if "enum" in schema and (not isinstance(schema["enum"], list) or len(schema["enum"]) > 128):
        raise ValueError("invalid enum")


def validate_arguments(schema: Mapping[str, Any], value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("tool arguments must be an object")
    props = schema.get("properties", {})
    required = schema.get("required", [])
    if set(value) - set(props):
        raise ValueError("unknown tool argument")
    missing = set(required) - set(value)
    if missing:
        raise ValueError("required tool argument is missing")
    for key, item in value.items():
        _validate_value(props[key], item)
    encoded = json.dumps(value, ensure_ascii=False, allow_nan=False)
    if len(encoded.encode("utf-8")) > 64 * 1024:
        raise ValueError("tool arguments exceed size limit")
    return json.loads(encoded)


def _validate_value(schema: Mapping[str, Any], value: Any) -> None:
    kind = schema["type"]
    ok = {
        "object": lambda: isinstance(value, dict),
        "array": lambda: isinstance(value, list),
        "string": lambda: isinstance(value, str),
        "integer": lambda: type(value) is int,
        "number": lambda: type(value) in (int, float),
        "boolean": lambda: type(value) is bool,
        "null": lambda: value is None,
    }[kind]()
    if not ok:
        raise ValueError(f"tool argument must have type {kind}")
    if kind == "object":
        validate_arguments(schema, value)
    if kind == "array":
        for item in value:
            _validate_value(schema["items"], item)
    if "enum" in schema and value not in schema["enum"]:
        raise ValueError("tool argument is not in the allowed enum")


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}

    def register(self, definition: ToolDefinition) -> None:
        if definition.name in self._tools:
            raise ValueError("tool is already registered")
        self._tools[definition.name] = definition

    def get(self, name: str) -> ToolDefinition:
        try:
            return self._tools[name]
        except KeyError:
            raise KeyError("tool not found") from None

    def runtime_names(self, *, network_mode: str) -> frozenset[str]:
        if network_mode not in {"disabled", "controlled", "direct_isolated"}:
            raise ValueError("invalid network mode")
        return frozenset(name for name, tool in self._tools.items()
                         if not tool.network_access or network_mode == "controlled")

    def available(self, allowed_tools: frozenset[str]) -> tuple[ToolDefinition, ...]:
        return tuple(self._tools[name] for name in sorted(self._tools.keys() & allowed_tools)
                     if not self._tools[name].chat_command_only)


@dataclass(frozen=True, slots=True)
class ToolResult:
    status: str
    value: Any = None
    approval: ApprovalRecord | None = None
    result_code: str | None = None


class ToolService:
    """Enforces policy again at execution time; schema hiding is not authorization."""

    def __init__(
        self,
        registry: ToolRegistry,
        approvals: ApprovalStore,
        audit: AuditTrail,
        fresh_authorization: FreshAuthorization,
        *,
        quota_manager: QuotaManager | None = None,
        quota_config: Callable[[RequestContext], QuotaConfig] | None = None,
    ) -> None:
        if (quota_manager is None) != (quota_config is None):
            raise ValueError("quota manager and configuration must be supplied together")
        self.registry = registry
        self.approvals = approvals
        self.audit = audit
        self.fresh_authorization = fresh_authorization
        self.quota_manager = quota_manager
        self.quota_config = quota_config

    async def visible_tools(self, context: RequestContext,
                            decision: PolicyDecision) -> tuple[ToolDefinition, ...]:
        fresh_context, fresh_decision = await self.fresh_authorization(context)
        self._assert_same_context(context, fresh_context)
        if not fresh_decision.chat_allowed:
            return ()
        return self.registry.available(fresh_decision.allowed_tools)

    async def invoke(self, context: RequestContext, decision: PolicyDecision,
                     tool_name: str, arguments: Any, *, from_chat_command: bool = False) -> ToolResult:
        try:
            definition = self.registry.get(tool_name)
        except KeyError:
            # A hallucinated tool name is still a denial and must be audited.
            await self._audit(context, "tool_denied", str(tool_name)[:64],
                              parameter_fingerprint(arguments), "denied", "executor",
                              result_code="unknown_tool")
            raise
        fresh_context, fresh_decision = await self.fresh_authorization(context)
        self._assert_same_context(context, fresh_context)
        if (not fresh_decision.chat_allowed or tool_name not in fresh_decision.allowed_tools
                or (definition.chat_command_only and from_chat_command is not True)):
            await self._audit(context, "tool_denied", tool_name,
                              parameter_fingerprint(arguments), "denied", "policy",
                              result_code="policy_denied")
            raise PermissionError("tool is not allowed by current request policy")
        # The model-facing schema and executor use precisely the same validator.
        try:
            normalized = validate_arguments(definition.schema, arguments)
        except ValueError:
            await self._audit(context, "tool_denied", tool_name,
                              parameter_fingerprint(arguments), "denied", "executor",
                              result_code="invalid_arguments")
            raise
        if definition.high_risk:
            record = await asyncio.to_thread(
                self.approvals.create,
                context,
                definition.name,
                definition.revision,
                normalized,
            )
            await self._audit(context, "tool_approval_requested", tool_name,
                              record.arguments_sha256, "pending", "approval", record.approval_id)
            return ToolResult(status="approval_required", approval=record)
        started = time.monotonic()
        try:
            result = await self._run_handler(definition, fresh_context, normalized)
        except ToolDenied as denied:
            await self._audit(context, "tool_denied", tool_name,
                              parameter_fingerprint(normalized), "denied", "executor",
                              result_code=denied.reason,
                              duration_ms=int((time.monotonic() - started) * 1000))
            raise
        except PermissionError:
            await self._audit(context, "tool_denied", tool_name,
                              parameter_fingerprint(normalized), "denied", "executor",
                              result_code="permission_denied",
                              duration_ms=int((time.monotonic() - started) * 1000))
            raise
        except BaseException:
            await self._audit(context, "tool_executed", tool_name,
                              parameter_fingerprint(normalized), "failed", "executor",
                              duration_ms=int((time.monotonic() - started) * 1000))
            raise
        result_code = self._command_failure(result)
        await self._audit(context, "tool_executed", tool_name,
                          parameter_fingerprint(normalized),
                          "failed" if result_code else "success", "executor",
                          result_code=result_code,
                          duration_ms=int((time.monotonic() - started) * 1000))
        return ToolResult(status="executed", value=result, result_code=result_code)

    async def approve(self, approval_id: str, actor: Actor, principal_key: str,
                      owner_check: Callable[[Actor, str], bool], *, allow: bool) -> ApprovalRecord:
        if not owner_check(actor, principal_key):
            raise PermissionError("only a principal owner may respond to tool approvals")
        return await asyncio.to_thread(
            self.approvals.decide, approval_id, actor.storage_key(), principal_key, allow=allow,
        )

    async def execute_approved(self, approval_id: str, context: RequestContext) -> ToolResult:
        try:
            fresh_context, decision = await self.fresh_authorization(context)
            self._assert_same_context(context, fresh_context)
            pending = await asyncio.to_thread(
                self.approvals.get, approval_id, context.principal.storage_key()
            )
            definition = self.registry.get(pending.tool_name)
            if not definition.high_risk or definition.revision != pending.tool_revision:
                raise PermissionError("approval no longer matches the registered tool")
            args = validate_arguments(definition.schema, pending.arguments)
            if parameter_fingerprint(args) != pending.arguments_sha256:
                raise PermissionError("approved tool arguments changed")
        except (KeyError, PermissionError, ValueError):
            # The card must never stay "approved but unexecutable" until the TTL sweep.
            await asyncio.to_thread(self.approvals.invalidate, approval_id, "authority_changed")
            raise
        record = await asyncio.to_thread(
            self.approvals.claim_execution, approval_id, fresh_context,
            policy_allowed=decision.chat_allowed,
            tool_allowed=lambda name: name in decision.allowed_tools,
            execution_timeout=(self.quota_config(fresh_context).max_runtime_seconds + 30
                               if self.quota_config is not None else 3630),
        )
        started = time.monotonic()
        try:
            result = await self._run_handler(definition, fresh_context, args)
        except (ToolDenied, PermissionError):
            await asyncio.to_thread(self.approvals.finish_execution, approval_id, "failed")
            await self._audit(fresh_context, "approval_execution_denied", definition.name,
                              record.arguments_sha256, "denied", "executor", approval_id,
                              duration_ms=int((time.monotonic() - started) * 1000))
            raise
        except (TimeoutError, asyncio.CancelledError):
            # The child may have partially run: record an unknown outcome, never a
            # definite failure, so no caller treats it as safely re-runnable.
            await asyncio.to_thread(self.approvals.finish_execution, approval_id, "unknown")
            await self._audit(fresh_context, "approval_execution_unknown", definition.name,
                              record.arguments_sha256, "failed", "executor", approval_id,
                              result_code="execution_outcome_unknown",
                              duration_ms=int((time.monotonic() - started) * 1000))
            raise
        except BaseException:
            await asyncio.to_thread(self.approvals.finish_execution, approval_id, "failed")
            await self._audit(fresh_context, "approved_tool_execution", definition.name,
                              record.arguments_sha256, "failed", "executor", approval_id,
                              duration_ms=int((time.monotonic() - started) * 1000))
            raise
        result_code = self._command_failure(result)
        status = "failed" if result_code else "success"
        await asyncio.to_thread(self.approvals.finish_execution, approval_id, status)
        await self._audit(fresh_context, "approved_tool_execution", definition.name,
                          record.arguments_sha256, status, "executor", approval_id,
                          result_code=result_code,
                          duration_ms=int((time.monotonic() - started) * 1000))
        return ToolResult(status="executed", value=result, approval=record,
                          result_code=result_code)

    async def _run_handler(self, definition: ToolDefinition, context: RequestContext,
                           arguments: dict[str, Any]) -> Any:
        async def invoke() -> Any:
            # Python handlers are trusted extensions; untrusted code must use
            # LandlockExecutor, where cancellation also terminates its child.
            value = definition.handler(context, arguments)
            return await value if inspect.isawaitable(value) else value

        if self.quota_manager is None or self.quota_config is None:
            return await invoke()
        config = self.quota_config(context)
        try:
            lease = await self.quota_manager.reserve(
                context.assistant_id, context.principal.storage_key(), config)
        except RuntimeError as exc:
            raise ToolDenied("quota_exceeded", "execution quota exceeded") from exc
        async with lease:
            fresh_context, decision = await self.fresh_authorization(context)
            self._assert_same_context(context, fresh_context)
            if not decision.chat_allowed or definition.name not in decision.allowed_tools:
                raise PermissionError("tool authority was revoked before execution")
            return await asyncio.wait_for(invoke(), config.max_runtime_seconds)

    @staticmethod
    def _command_failure(result: Any) -> str | None:
        """Classify returned process failures before recording one terminal outcome."""
        if (not isinstance(result, dict) or type(result.get("exit_code")) is not int
                or result["exit_code"] == 0):
            return None
        stderr = result.get("stderr")
        denied = isinstance(stderr, str) and (
            "Permission denied" in stderr or "Operation not permitted" in stderr)
        return "sandbox_denied" if denied else "command_failed"

    @staticmethod
    def _assert_same_context(expected: RequestContext, actual: RequestContext) -> None:
        fields = (
            "bot_id", "principal", "actor", "assistant_id", "binding_revision",
            "assistant_revision", "policy_revision", "session_id", "session_generation",
        )
        if any(getattr(expected, name) != getattr(actual, name) for name in fields):
            raise PermissionError("request authority changed; refusing tool execution")

    async def _audit(self, context: RequestContext, action: str, tool: str, fingerprint: str,
                     status: str, source: str, approval_id: str | None = None,
                     duration_ms: int | None = None,
                     result_code: str | None = None) -> None:
        await self.audit.append(context.principal, {
            "action": action,
            "actor": context.actor.storage_key(),
            "assistant_id": context.assistant_id,
            "request_id": context.request_id,
            "tool": tool,
            "status": status,
            "parameter_fingerprint": fingerprint,
            "approval_id": approval_id,
            "policy_revision": context.policy_revision,
            "binding_revision": context.binding_revision,
            "source": source,
            "duration_ms": duration_ms,
            "result_code": result_code,
        })
