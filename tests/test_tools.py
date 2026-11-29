from __future__ import annotations

import pytest

from mimi.audit.trail import AuditTrail
from mimi.models.identity import Actor, PrincipalKey, RequestContext
from mimi.policy.models import PolicyDecision
from mimi.tools.approvals import ApprovalStore
from mimi.tools.registry import ToolDefinition, ToolRegistry, ToolService


def _context() -> RequestContext:
    principal = PrincipalKey("onebot", "bot01", "group", "group01")
    actor = Actor("onebot", "owner01")
    return RequestContext(
        bot_id="bot01", principal=principal, actor=actor, assistant_id="assistant01",
        binding_revision=3, assistant_revision=2, policy_revision=7,
        session_id="main", session_generation="generation01",
    )


def _decision() -> PolicyDecision:
    return PolicyDecision(
        chat_allowed=True, silent=False, allowed_tools=frozenset({"delete_file"}),
        denied_reason=None, owner=False, revision=7,
    )


@pytest.mark.asyncio
async def test_high_risk_tool_waits_for_principal_owner_and_executes_once(tmp_path) -> None:
    context = _context()
    current = {"context": context, "decision": _decision()}
    handler_calls: list[dict] = []

    async def handler(_ctx, args):
        handler_calls.append(args)
        return {"deleted": True}

    async def fresh(_ctx):
        return current["context"], current["decision"]

    registry = ToolRegistry()
    registry.register(ToolDefinition(
        "delete_file", "Delete one file", {
            "type": "object", "properties": {"path": {"type": "string"}},
            "required": ["path"], "additionalProperties": False,
        }, handler, high_risk=True, revision=4,
    ))
    service = ToolService(
        registry, ApprovalStore(tmp_path / "approval.sqlite3"), AuditTrail(tmp_path), fresh
    )
    pending = await service.invoke(context, _decision(), "delete_file", {"path": "secret.txt"})
    assert pending.status == "approval_required"
    assert pending.approval is not None
    assert handler_calls == []
    card = pending.approval.card_text()
    # The owner must be able to review the exact operation; a bare hash is not reviewable.
    assert "secret.txt" in card and "delete_file" in card and pending.approval.approval_id in card

    with pytest.raises(PermissionError, match="owner"):
        await service.approve(
            pending.approval.approval_id, context.actor, context.principal.storage_key(),
            lambda _actor, _principal: False, allow=True,
        )
    await service.approve(
        pending.approval.approval_id, context.actor, context.principal.storage_key(),
        lambda actor, _principal: actor == context.actor, allow=True,
    )
    result = await service.execute_approved(pending.approval.approval_id, context)
    assert result.status == "executed"
    assert result.value == {"deleted": True}
    assert handler_calls == [{"path": "secret.txt"}]
    with pytest.raises(PermissionError, match="not approved"):
        await service.execute_approved(pending.approval.approval_id, context)
    assert service.audit.verify(context.principal) is True


@pytest.mark.asyncio
async def test_approval_invalidates_when_binding_revision_changes(tmp_path) -> None:
    context = _context()
    pending_store = ApprovalStore(tmp_path / "approval.sqlite3")
    record = pending_store.create(context, "delete_file", 1, {"path": "one.txt"})
    pending_store.decide(record.approval_id, context.actor.storage_key(),
                         context.principal.storage_key(), allow=True)
    changed = RequestContext(
        bot_id=context.bot_id, principal=context.principal, actor=context.actor,
        assistant_id=context.assistant_id, binding_revision=context.binding_revision + 1,
        assistant_revision=context.assistant_revision, policy_revision=context.policy_revision,
        session_id=context.session_id, session_generation=context.session_generation,
    )
    with pytest.raises(PermissionError, match="authority"):
        pending_store.claim_execution(
            record.approval_id, changed, policy_allowed=True, tool_allowed=lambda _name: True,
        )
    assert pending_store.get(record.approval_id, context.principal.storage_key()).state == "invalidated"


def test_tool_argument_validation_rejects_extra_or_wrong_typed_fields() -> None:
    schema = {
        "type": "object", "properties": {"count": {"type": "integer"}},
        "required": ["count"], "additionalProperties": False,
    }
    with pytest.raises(ValueError, match="unknown"):
        from mimi.tools.registry import validate_arguments
        validate_arguments(schema, {"count": 3, "actor_id": "spoofed"})
    with pytest.raises(ValueError, match="type integer"):
        from mimi.tools.registry import validate_arguments
        validate_arguments(schema, {"count": True})
