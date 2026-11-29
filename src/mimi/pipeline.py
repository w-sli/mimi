"""Trusted inbound routing, per-message authority and conversation/tool orchestration."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Protocol

from mimi.assistant.models import AssistantConfig
from mimi.assistant.repository import AssistantRepository, AuthorityState
from mimi.audit.trail import AuditTrail
from mimi.concurrency import KeyedLockPool, LockPoolFull
from mimi.memory.store import AssistantMemoryStore, SessionSnapshot
from mimi.models.identity import Actor, PrincipalKey, RequestContext
from mimi.onebot.events import ApprovalDecision, OneBotApprovalSignal, OneBotMessageEvent
from mimi.policy.models import PolicyDecision, decide
from mimi.rules import FixedArtifactStore, FixedTask
from mimi.sandbox.quota import QuotaConfig, QuotaManager, config_limits
from mimi.tools.approvals import ApprovalExpired, ApprovalRecord, ApprovalStore
from mimi.tools.registry import ToolRegistry, ToolService

_DOCUMENT = re.compile(r"^/文档\s+([a-z][a-z0-9_-]{0,63})(?:\s+(.*))?$", re.DOTALL)
_MEMORY_EXPORT = re.compile(r"^/导出记忆(?:\s+((?:accepted|pending):[0-9a-f]{32}))?$")
_MEMORY_FORGET = re.compile(r"^/忘记\s+([0-9a-f]{32})$")


class ChatTransport(Protocol):
    async def send_text(self, principal: PrincipalKey, text: str) -> str: ...


@dataclass(frozen=True, slots=True)
class ToolCall:
    name: str
    arguments: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class ModelReply:
    text: str = ""
    tool_calls: tuple[ToolCall, ...] = ()


@dataclass(frozen=True, slots=True)
class ConversationTurn:
    context: RequestContext
    system_prompt: str
    user_text: str
    history: tuple[dict[str, Any], ...]
    memories: tuple[dict[str, Any], ...]
    tools: tuple[dict[str, Any], ...]
    fixed_task: FixedTask | None = None
    tool_results: tuple[dict[str, Any], ...] = ()


class Responder(Protocol):
    async def respond(self, turn: ConversationTurn) -> ModelReply: ...


@dataclass(frozen=True, slots=True)
class RequestAuthorization:
    context: RequestContext
    config: AssistantConfig
    decision: PolicyDecision
    session: SessionSnapshot


class RequestDenied(PermissionError):
    def __init__(self, *, silent: bool, reason: str) -> None:
        super().__init__(reason)
        self.silent = silent
        self.reason = reason


class RequestAuthorizer:
    def __init__(self, repository: AssistantRepository,
                 memory_store: Callable[[str], AssistantMemoryStore],
                 runtime_tools: Callable[[AuthorityState], frozenset[str]]) -> None:
        self.repository = repository
        self.memory_store = memory_store
        self.runtime_tools = runtime_tools

    def _decision(self, state: AuthorityState) -> PolicyDecision:
        return decide(assistant_tools=frozenset(state.config.tools or ()),
                      runtime_tools=self.runtime_tools(state), policy=state.policy, owner=state.owner)

    def chat_gate(self, principal: PrincipalKey, actor: Actor) -> PolicyDecision:
        if principal.channel != actor.channel:
            raise ValueError("actor channel mismatch")
        policy = self.repository.get_policy_snapshot(principal, actor)
        owner = actor in self.repository.owners_for(principal)
        return decide(assistant_tools=frozenset(), runtime_tools=frozenset(),
                      policy=policy, owner=owner)

    def _capture(self, principal: PrincipalKey, actor: Actor) -> RequestAuthorization:
        # Silence gates precede session creation, rule loading and every responder/tool side effect.
        gate = self.chat_gate(principal, actor)
        if not gate.chat_allowed:
            raise RequestDenied(silent=gate.silent, reason=gate.denied_reason or "chat_denied")
        state = self.repository.resolve_authority(principal, actor)
        decision = self._decision(state)
        if not decision.chat_allowed:
            raise RequestDenied(silent=decision.silent, reason="chat_denied")
        session = self.memory_store(state.binding.assistant_id).capture_session(principal)
        context = RequestContext(
            bot_id=principal.bot_id, principal=principal, actor=actor,
            assistant_id=state.binding.assistant_id, binding_revision=state.binding.revision,
            assistant_revision=state.effective_revision, policy_revision=decision.revision,
            session_id=session.session_id, session_generation=session.generation,
            is_owner=state.owner, is_admin=state.admin,
        )
        return RequestAuthorization(context, state.config, decision, session)

    async def capture(self, principal: PrincipalKey, actor: Actor) -> RequestAuthorization:
        return await asyncio.to_thread(self._capture, principal, actor)

    def _fresh(self, context: RequestContext) -> tuple[RequestContext, PolicyDecision]:
        state = self.repository.resolve_authority(context.principal, context.actor)
        session = SessionSnapshot(context.assistant_id, context.principal,
                                  context.session_id, context.session_generation)
        if not self.memory_store(context.assistant_id).is_current(session):
            raise PermissionError("request session is no longer current")
        decision = self._decision(state)
        fresh = replace(context, assistant_id=state.binding.assistant_id,
                        binding_revision=state.binding.revision,
                        assistant_revision=state.effective_revision,
                        policy_revision=decision.revision, is_owner=state.owner, is_admin=state.admin)
        return fresh, decision

    async def fresh(self, context: RequestContext) -> tuple[RequestContext, PolicyDecision]:
        try:
            return await asyncio.to_thread(self._fresh, context)
        except (KeyError, RuntimeError, ValueError) as exc:
            raise PermissionError("request authority is no longer available") from exc

    async def ensure_current(self, context: RequestContext) -> PolicyDecision:
        current, decision = await self.fresh(context)
        ToolService._assert_same_context(context, current)
        if not decision.chat_allowed:
            raise PermissionError("chat is no longer permitted")
        return decision


class MessagePipeline:
    def __init__(self, *, repository: AssistantRepository, data_dir: str | Path,
                 registry: ToolRegistry, approvals: ApprovalStore, audit: AuditTrail,
                 responder: Responder, transport: ChatTransport,
                 runtime_tools: Callable[[AuthorityState], frozenset[str]],
                 max_tool_rounds: int = 8, responder_timeout: float = 120,
                 request_deadline_seconds: float = 600) -> None:
        if type(max_tool_rounds) is not int or not 1 <= max_tool_rounds <= 32:
            raise ValueError("invalid tool round limit")
        if type(responder_timeout) not in (int, float) or not 0 < responder_timeout <= 3600:
            raise ValueError("invalid responder timeout")
        if (type(request_deadline_seconds) not in (int, float)
                or not 30 <= request_deadline_seconds <= 3600):
            raise ValueError("invalid request deadline")
        self.repository, self.data_dir = repository, Path(data_dir)
        self.audit, self.responder, self.transport = audit, responder, transport
        self.approvals, self.registry = approvals, registry
        self.max_tool_rounds, self.responder_timeout = max_tool_rounds, responder_timeout
        self.request_deadline_seconds = request_deadline_seconds
        self.authorizer = RequestAuthorizer(repository, self.memory_store, runtime_tools)
        self.quotas = QuotaManager(self.data_dir / "quotas.sqlite3")
        self.tools = ToolService(registry, approvals, audit, self.authorizer.fresh,
                                 quota_manager=self.quotas, quota_config=self._quota_config)
        # Exact Principal keys cannot stall an unrelated hash-colliding conversation.
        # Entries include waiters, are bounded, and disappear as soon as they become idle.
        self._locks = KeyedLockPool(max_keys=128)

    @property
    def request_budget_seconds(self) -> float:
        """Hard per-request wall clock; transport admission must allow it plus slack."""
        return float(self.request_deadline_seconds) + 120

    def _quota_config(self, context: RequestContext) -> QuotaConfig:
        state = self.repository.resolve_authority(context.principal, context.actor)
        if state.effective_revision != context.assistant_revision:
            raise PermissionError("Assistant limits changed before execution")
        return config_limits(state.config)

    def memory_store(self, assistant_id: str) -> AssistantMemoryStore:
        return AssistantMemoryStore(self.data_dir, assistant_id)

    def artifact_store(self, assistant_id: str) -> FixedArtifactStore:
        return FixedArtifactStore(self.data_dir, assistant_id, admin_check=self.repository.is_admin)

    async def _audit(self, principal: PrincipalKey, actor: Actor, action: str, status: str,
                     context: RequestContext | None = None, **metadata: Any) -> None:
        event = context.to_public_dict() if context is not None else {}
        event.update({"action": action, "actor": actor.storage_key(), "status": status,
                      "source": "pipeline", **metadata})
        await self.audit.append(principal, event)

    async def handle_message(self, event: OneBotMessageEvent) -> str:
        if (event.bot_id != event.principal.bot_id or event.actor.channel != event.principal.channel
                or event.message_type != event.principal.scope
                or (event.principal.scope == "private"
                    and event.principal.peer_id != event.actor.actor_id)):
            raise ValueError("inconsistent inbound event identity")
        if event.approval_command is not None:
            return await self.handle_approval(OneBotApprovalSignal(
                event.principal, event.actor, event.approval_command, event.message_id,
            ))
        try:
            async with self._locks.hold(event.principal):
                return await self._conversation(event)
        except LockPoolFull:
            await self._audit(event.principal, event.actor, "request_denied", "denied",
                              result_code="principal_capacity")
            return "overloaded"

    async def _conversation(self, event: OneBotMessageEvent) -> str:
        context = None
        deadline = asyncio.get_running_loop().time() + self.request_deadline_seconds
        try:
            authorization = await self.authorizer.capture(event.principal, event.actor)
            context, session = authorization.context, authorization.session
            await self._audit(event.principal, event.actor, "request_authorized", "accepted", context)
            if event.text.strip().startswith(("/导出记忆", "/忘记")):
                return await self._memory_command(event, authorization, deadline)
            store = self.memory_store(context.assistant_id)
            history = tuple(await asyncio.to_thread(store.load, session))
            found = await asyncio.to_thread(store.search_memory, event.text[:1000])
            # Shared content is intentional; source tenant/sender identities stay in admin records.
            memories = tuple({key: item[key] for key in ("memory_id", "content", "created_at")}
                             for item in found)
            task = None
            user_text = event.text
            document = _DOCUMENT.fullmatch(event.text.strip())
            if event.text.strip().startswith("/文档"):
                if document is None:
                    await self._reply(context, session, event.text, "文档任务格式：/文档 <任务类型> <内容>")
                    return "invalid_document_task"
                try:
                    task = await asyncio.to_thread(
                        self.artifact_store(context.assistant_id).resolve, document.group(1),
                    )
                except KeyError:
                    await self._reply(context, session, event.text, "文档配置不可用")
                    return "missing_fixed_task"
                context = replace(context, fixed_task=(task.task_type, task.rule.version_id,
                                  task.template.version_id if task.template else None, task.revision))
                user_text = document.group(2) or ""
                await self._audit(event.principal, event.actor, "fixed_task_loaded", "success", context,
                                  rule_version=task.rule.version_id,
                                  template_version=task.template.version_id if task.template else None)
            # OneBot accepts up to 1 MiB messages but short-term history stores at most
            # 100k characters; truncate before the model call and before any send.
            if len(user_text) > 100_000:
                user_text = user_text[:100_000]
            visible = await self.tools.visible_tools(context, authorization.decision)
            specs = tuple({"name": tool.name, "description": tool.description,
                           "parameters": json.loads(json.dumps(tool.schema))} for tool in visible)
            turn = ConversationTurn(context, authorization.config.system_prompt or "", user_text,
                                    history, memories, specs, task)
            for _ in range(self.max_tool_rounds):
                await self.authorizer.ensure_current(context)
                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    raise TimeoutError("request deadline exceeded")
                reply = await asyncio.wait_for(self.responder.respond(turn),
                                               min(self.responder_timeout, remaining))
                self._validate_reply(reply)
                if not reply.tool_calls:
                    if task is not None and task.template is not None:
                        artifacts = [item["result"] for item in turn.tool_results
                                     if item["name"] == "render_docx" and isinstance(item["result"], dict)
                                     and item["result"].get("format_validated") is True
                                     and item["result"].get("rule_version") == task.rule.version_id
                                     and item["result"].get("template_version") == task.template.version_id
                                     and isinstance(item["result"].get("path"), str)]
                        if not artifacts:
                            await self._audit(event.principal, event.actor, "document_not_rendered",
                                              "denied", context,
                                              rule_version=task.rule.version_id,
                                              template_version=task.template.version_id,
                                              result_code="render_not_completed")
                            await self._reply(context, session, event.text,
                                              "文档未生成：尚未完成固定模板渲染与结构校验。")
                            return "document_not_rendered"
                        artifact = artifacts[-1]
                        await self._audit(event.principal, event.actor, "document_rendered",
                                          "success", context,
                                          rule_version=task.rule.version_id,
                                          template_version=task.template.version_id)
                        await self._reply(context, session, event.text,
                                          f"文档已生成并通过模板结构校验：{artifact['path']}\n"
                                          f"规则版本：{task.rule.version_id}\n模板版本：{task.template.version_id}")
                        return "document_rendered"
                    if task is not None and any(heading not in reply.text for heading in task.required_headings):
                        await self._audit(event.principal, event.actor, "document_invalid",
                                          "denied", context,
                                          rule_version=task.rule.version_id,
                                          result_code="missing_required_headings")
                        await self._reply(context, session, event.text, "文档正文未通过必需章节检查。")
                        return "document_invalid"
                    await self._reply(context, session, event.text, reply.text)
                    return "replied"
                results = []
                for call in reply.tool_calls:
                    if deadline - asyncio.get_running_loop().time() <= 0:
                        raise TimeoutError("request deadline exceeded")
                    try:
                        async with asyncio.timeout_at(deadline):
                            result = await self.tools.invoke(context, authorization.decision,
                                                             call.name, dict(call.arguments))
                    except (PermissionError, KeyError):
                        await self._reply(context, session, event.text, "暂无权限")
                        return "tool_denied"
                    if result.approval is not None:
                        await self.authorizer.ensure_current(context)
                        delivered = await self._deliver_approval(context, result.approval)
                        await self._reply(context, session, event.text,
                                          "操作等待所有者审批" if delivered else "审批暂不可用，操作未执行")
                        return "approval_required"
                    results.append({"name": call.name, "result": result.value})
                turn = replace(turn, tool_results=turn.tool_results + tuple(results))
            await self._reply(context, session, event.text, "本次工具调用已达到上限")
            return "tool_limit"
        except asyncio.CancelledError:
            # Transport admission can cancel a slow handler; the audit trail must show it.
            await self._audit(event.principal, event.actor, "request_cancelled", "failed", context)
            raise
        except TimeoutError:
            await self._audit(event.principal, event.actor, "request_timeout", "failed", context)
            await self._notify_if_allowed(event.principal, event.actor,
                                          "本次处理超时，已中止", context)
            return "timeout"
        except RequestDenied as exc:
            await self._audit(event.principal, event.actor, "request_denied", "denied",
                              result_code=exc.reason)
            if not exc.silent:
                await self.transport.send_text(event.principal, "暂无权限")
            return "silent" if exc.silent else "denied"
        except KeyError:
            await self._audit(event.principal, event.actor, "route_denied", "denied",
                              result_code="binding_unavailable")
            if context is None:
                await self._notify_if_allowed(event.principal, event.actor, "助手配置不可用")
            return "unavailable"
        except PermissionError:
            await self._audit(event.principal, event.actor, "request_invalidated", "denied", context)
            return "stale"
        except Exception:
            # Never expose exceptions, paths, model payloads or tool parameters to the chat.
            await self._audit(event.principal, event.actor, "request_failed", "failed", context)
            await self._notify_if_allowed(event.principal, event.actor, "本次处理失败，请稍后重试", context)
            return "failed"

    async def _memory_command(self, event: OneBotMessageEvent,
                              authorization: RequestAuthorization, deadline: float) -> str:
        """Dispatch explicit privacy commands before any model/history loading."""
        context = authorization.context
        exported = _MEMORY_EXPORT.fullmatch(event.text.strip())
        forgotten = _MEMORY_FORGET.fullmatch(event.text.strip())
        if exported is None and forgotten is None:
            await self._notify_if_allowed(event.principal, event.actor,
                                          "记忆命令格式：/导出记忆 [游标] 或 /忘记 <条目ID>", context)
            return "invalid_memory_command"
        name = "memory_export" if exported else "memory_forget"
        arguments = ({"cursor": exported.group(1) or ""} if exported else
                     {"item_id": forgotten.group(1)})
        try:
            definition = self.registry.get(name)
            if not definition.chat_command_only or not definition.high_risk:
                raise PermissionError("privacy commands require registered approval-only handlers")
            async with asyncio.timeout_at(deadline):
                result = await self.tools.invoke(context, authorization.decision, name, arguments,
                                                 from_chat_command=True)
        except (PermissionError, KeyError):
            await self._audit(event.principal, event.actor, "memory_command_denied", "denied",
                              context, tool=name, result_code="policy_denied")
            await self._notify_if_allowed(event.principal, event.actor, "暂无权限", context)
            return "tool_denied"
        await self.authorizer.ensure_current(context)
        delivered = await self._deliver_approval(context, result.approval)
        await self._notify_if_allowed(event.principal, event.actor,
                                      "操作等待所有者审批" if delivered else "审批暂不可用，操作未执行",
                                      context)
        return "approval_required"

    async def _notify_if_allowed(self, principal: PrincipalKey, actor: Actor, text: str,
                                 context: RequestContext | None = None) -> None:
        try:
            if context is not None:
                await self.authorizer.ensure_current(context)
            else:
                gate = await asyncio.to_thread(self.authorizer.chat_gate, principal, actor)
                if not gate.chat_allowed:
                    return
            await self.transport.send_text(principal, text)
        except (PermissionError, KeyError, ValueError, ConnectionError, TimeoutError):
            # Revocation and quiet policies also apply to failure notices.
            return

    @staticmethod
    def _validate_reply(reply: ModelReply) -> None:
        if (not isinstance(reply, ModelReply) or not isinstance(reply.text, str)
                or len(reply.text) > 100_000 or not isinstance(reply.tool_calls, tuple)
                or len(reply.tool_calls) > 16
                or any(not isinstance(call, ToolCall) or not isinstance(call.name, str)
                       or not isinstance(call.arguments, Mapping) for call in reply.tool_calls)):
            raise ValueError("invalid responder output")

    async def _reply(self, context: RequestContext, session: SessionSnapshot,
                     user_text: str, text: str) -> None:
        # History stores at most 100k characters per entry, including command echoes.
        user_text = user_text[:100_000]
        await self.authorizer.ensure_current(context)
        if text:
            await self.transport.send_text(context.principal, text)
        await self.authorizer.ensure_current(context)
        written = await asyncio.to_thread(self.memory_store(context.assistant_id).append, session, [
            {"role": "user", "content": user_text}, {"role": "assistant", "content": text},
        ])
        if not written:
            raise PermissionError("session changed before history write")
        await self._audit(context.principal, context.actor, "reply_completed", "success", context)

    async def _deliver_approval(self, context: RequestContext, record: ApprovalRecord) -> int:
        owners = await asyncio.to_thread(self.repository.owners_for, context.principal)
        delivered = 0
        for owner in sorted(owners, key=lambda actor: actor.actor_id):
            await self.authorizer.ensure_current(context)
            if record.reused and await asyncio.to_thread(
                    self.approvals.delivered_to, record.approval_id, owner.storage_key()):
                delivered += 1
                continue
            # Deliver to owner private chats only, not the originating group or requester.
            destination = PrincipalKey(context.principal.channel, context.bot_id,
                                       "private", owner.actor_id)
            try:
                message_id = await self.transport.send_text(destination, record.card_text())
                await asyncio.to_thread(self.approvals.attach_delivery, record.approval_id,
                                        destination.storage_key(), message_id, owner.storage_key())
                delivered += 1
            except (ConnectionError, TimeoutError):
                await self._audit(context.principal, owner, "approval_delivery_failed", "failed", context,
                                  approval_id=record.approval_id)
        return delivered

    def _owner_check(self, actor: Actor, principal_key: str) -> bool:
        return actor in self.repository.owners_for(PrincipalKey.from_storage_key(principal_key))

    async def _append_approval_outcome(self, context: RequestContext, record: ApprovalRecord, *,
                                       failed: bool = False, unknown: bool = False) -> None:
        """Write the outcome only while the original request still owns this history."""
        await self.authorizer.ensure_current(context)
        origin = context.principal
        if self.registry.get(record.tool_name).chat_command_only:
            # Explicit privacy commands and export cursors stay outside shared history.
            return
        outcome = "结果未知" if unknown else ("执行失败" if failed else "已执行")
        snapshot = SessionSnapshot(record.assistant_id, origin, record.session_id,
                                   record.session_generation)
        try:
            await asyncio.to_thread(
                self.memory_store(record.assistant_id).append, snapshot,
                [{"role": "assistant",
                  "content": f"经所有者批准的 {record.tool_name} 操作{outcome}"
                             f"（审批 {record.approval_id}，勿自动重试）"}],
            )
        except (KeyError, RuntimeError, ValueError, PermissionError, OSError):
            # A stale or revoked session must not fail the already-completed operation.
            return

    async def _deliver_approval_result(self, context: RequestContext,
                                       signal: OneBotApprovalSignal, origin: PrincipalKey,
                                       record: ApprovalRecord, value: str, notice: str) -> None:
        """The side effect already happened; transport failures must not rewrite it."""
        failed = False
        await self.authorizer.ensure_current(context)
        try:
            await self.transport.send_text(origin, value)
        except (ConnectionError, TimeoutError):
            failed = True
        if signal.principal != origin and not await self._notify_approval_owner(
                signal, origin, notice):
            failed = True
        if failed:
            await self._audit(origin, signal.actor, "approval_result_delivery_failed",
                              "failed", context, approval_id=record.approval_id,
                              result_code="transport_unavailable")

    async def _notify_approval_owner(self, signal: OneBotApprovalSignal,
                                     origin: PrincipalKey, notice: str) -> bool:
        """Send a body-free status to the owner; report transport failures to the caller.

        After revocation only a still-authorized owner's private channel may receive
        anything, and the originating group is never used as a fallback.
        """
        if not (signal.principal.scope == "private"
                and signal.principal != origin
                and await asyncio.to_thread(self._owner_check, signal.actor, origin.storage_key())):
            return True
        try:
            gate = await asyncio.to_thread(self.authorizer.chat_gate,
                                           signal.principal, signal.actor)
            if not gate.chat_allowed:
                return True
            await self.transport.send_text(signal.principal, notice)
        except (PermissionError, KeyError, ValueError):
            # The owner's own channel is no longer usable: nothing was attempted.
            return True
        except (ConnectionError, TimeoutError):
            return False
        return True

    async def _deliver_memory_export(self, context: RequestContext,
                                      signal: OneBotApprovalSignal, record: ApprovalRecord,
                                      value: Any) -> str:
        """A completed export is delivered privately, never via group or model results."""
        destination = PrincipalKey(context.principal.channel, context.bot_id,
                                   "private", context.actor.actor_id)
        encoded = json.dumps(value, ensure_ascii=False, indent=2)
        chunks = [encoded[i:i + 16000] for i in range(0, len(encoded), 16000)]
        status = "executed"
        notice = "记忆已私发给请求者；可按导出中的 next_command 继续下一页"
        try:
            for index, chunk in enumerate(chunks, 1):
                gate = await asyncio.to_thread(self.authorizer.chat_gate, destination, context.actor)
                if not gate.chat_allowed:
                    raise PermissionError("private delivery is no longer permitted")
                await self.authorizer.ensure_current(context)
                await self.transport.send_text(
                    destination, f"记忆导出 {record.approval_id} {index}/{len(chunks)}\n{chunk}",
                )
        except PermissionError:
            status, notice = "export_withheld", "授权状态已变化，记忆私发已停止；旧审批不会重试"
            await self._audit(context.principal, context.actor, "memory_export_delivery_stopped",
                              "denied", context, approval_id=record.approval_id,
                              result_code="authority_changed")
        except (ConnectionError, TimeoutError):
            status, notice = "export_delivery_failed", "记忆私发失败；如需重新导出，请重新申请审批"
            await self._audit(context.principal, context.actor, "approval_result_delivery_failed",
                              "failed", context, approval_id=record.approval_id,
                              result_code="transport_unavailable")
        else:
            await self._audit(context.principal, context.actor, "memory_export_delivered",
                              "success", context, approval_id=record.approval_id)
        if destination != context.principal:
            await self._notify_if_allowed(context.principal, context.actor, notice, context)
        if signal.principal != context.principal or destination == context.principal:
            await self._notify_if_allowed(signal.principal, signal.actor, notice)
        return status

    async def handle_approval(self, signal: OneBotApprovalSignal) -> str:
        gate = await asyncio.to_thread(self.authorizer.chat_gate, signal.principal, signal.actor)
        if not gate.chat_allowed:
            await self._audit(signal.principal, signal.actor, "approval_denied", "denied",
                              result_code=gate.denied_reason)
            if not gate.silent:
                await self.transport.send_text(signal.principal, "暂无权限")
            return "silent" if gate.silent else "denied"
        context = None
        record = None
        try:
            command = signal.command
            if command.approval_id is not None:
                record = await asyncio.to_thread(self.approvals.get_by_id, command.approval_id)
            else:
                record = await asyncio.to_thread(
                    self.approvals.find_delivery, signal.principal.storage_key(),
                    command.reply_message_id, signal.actor.storage_key(),
                )
            origin = PrincipalKey.from_storage_key(record.principal_key)
            if (origin.channel != signal.principal.channel or origin.bot_id != signal.principal.bot_id
                    or signal.actor.channel != origin.channel
                    or not await asyncio.to_thread(self._owner_check, signal.actor, record.principal_key)):
                raise PermissionError("approval owner mismatch")
            actor = Actor(*json.loads(record.requester))
            context = RequestContext(
                bot_id=origin.bot_id, principal=origin, actor=actor,
                assistant_id=record.assistant_id, binding_revision=record.binding_revision,
                assistant_revision=record.assistant_revision, policy_revision=record.policy_revision,
                session_id=record.session_id, session_generation=record.session_generation,
                request_id=record.request_id,
            )
            allowed = command.decision == ApprovalDecision.ALLOW
            # Authorization is evaluated as the ORIGINAL requester, never as the approving owner.
            if allowed:
                await self.authorizer.ensure_current(context)
            await self.tools.approve(record.approval_id, signal.actor, record.principal_key,
                                     self._owner_check, allow=allowed)
            await self._audit(origin, signal.actor, "approval_decided", "approved" if allowed else "rejected",
                              context, approval_id=record.approval_id)
            if not allowed:
                await self.transport.send_text(signal.principal, "已拒绝该操作")
                return "rejected"
            async with self._locks.hold(origin):
                try:
                    result = await self.tools.execute_approved(record.approval_id, context)
                except TimeoutError:
                    # Record the unknown outcome before the next origin turn can
                    # load history and mistakenly request the same operation again.
                    try:
                        await self._append_approval_outcome(context, record, unknown=True)
                    except PermissionError:
                        pass
                    await self._audit(signal.principal, signal.actor, "approval_execution_unknown",
                                      "failed", context, result_code="execution_outcome_unknown")
                    notice = "操作结果未知（可能已执行），已记录且不会重试"
                    if signal.principal != origin:
                        if not await self._notify_approval_owner(signal, origin, notice):
                            await self._audit(origin, signal.actor, "approval_result_delivery_failed",
                                              "failed", context, approval_id=record.approval_id,
                                              result_code="transport_unavailable")
                    else:
                        await self._notify_if_allowed(signal.principal, signal.actor, notice, context)
                    return "unknown"
                if (record.tool_name == "memory_export"
                        and self.registry.get(record.tool_name).chat_command_only):
                    return await self._deliver_memory_export(context, signal, record, result.value)
                value = result.value if isinstance(result.value, str) else json.dumps(
                    result.value, ensure_ascii=False, default=str,
                )
                # Execution is final, but history and delivery still require the
                # original authority. A revocation must not disclose the tool body.
                try:
                    await self._append_approval_outcome(context, record,
                                                        failed=result.result_code is not None,
                                                        unknown=result.result_code == "unknown")
                    await self._deliver_approval_result(
                        context, signal, origin, record, str(value)[:8000],
                        "已同意，但操作执行失败，已记录" if result.result_code else "已同意并执行该操作")
                except PermissionError:
                    await self._audit(origin, signal.actor, "approval_executed_after_change",
                                      "denied", context, approval_id=record.approval_id,
                                      result_code="authority_changed")
                    if not await self._notify_approval_owner(
                            signal, origin, "操作已执行并记录；授权状态已变化，结果投递已停止，旧审批不会重试"):
                        await self._audit(origin, signal.actor, "approval_result_delivery_failed",
                                          "failed", context, approval_id=record.approval_id,
                                          result_code="transport_unavailable")
                    return "executed_after_authority_change"
            return "executed"
        except ApprovalExpired:
            # Expiry is a terminal approval outcome, not a policy denial.
            await self._audit(signal.principal, signal.actor, "approval_expired", "denied", context)
            await self._notify_if_allowed(signal.principal, signal.actor, "该审批已过期，操作未执行")
            return "expired"
        except (KeyError, ValueError, PermissionError, RuntimeError):
            await self._audit(signal.principal, signal.actor, "approval_denied", "denied", context)
            await self._notify_if_allowed(signal.principal, signal.actor, "暂无权限")
            return "denied"
        except asyncio.CancelledError:
            await self._audit(signal.principal, signal.actor, "approval_cancelled", "failed", context)
            raise
        except Exception:
            await self._audit(signal.principal, signal.actor, "approval_execution_failed", "failed", context)
            await self._notify_if_allowed(signal.principal, signal.actor, "操作执行失败，已记录")
            return "failed"
