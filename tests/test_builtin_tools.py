"""Built-in tools: real Landlock/seccomp execution, ACL roots, quotas and network gating."""

import asyncio
import json

import pytest

from mimi.assistant.models import AssistantConfig
from mimi.assistant.repository import AssistantRepository
from mimi.memory.store import AssistantMemoryStore
from mimi.models.identity import Actor, PrincipalKey, RequestContext
from mimi.sandbox.quota import QuotaManager, config_limits
from mimi.tools.builtins import BuiltinTools, workspace_paths


def context_for(repository, principal, actor, assistant, *, owner=False):
    session = AssistantMemoryStore(repository.path.parent, assistant.assistant_id).capture_session(
        principal)
    if owner:
        repository.set_principal_owner(principal, actor, enabled=True)
    state = repository.resolve_authority(principal, actor)
    return RequestContext(
        bot_id=principal.bot_id, principal=principal, actor=actor,
        assistant_id=assistant.assistant_id, binding_revision=state.binding.revision,
        assistant_revision=state.effective_revision, policy_revision=1,
        session_id=session.session_id, session_generation=session.generation,
        is_owner=owner,
    )


@pytest.fixture
def runtime(tmp_path):
    repository = AssistantRepository(tmp_path / "registry.sqlite3")
    quotas = QuotaManager(tmp_path / "quotas.sqlite3")
    builtins = BuiltinTools(tmp_path, repository, quotas)
    return repository, builtins, tmp_path


def bound_assistant(repository, tmp_path, config, principal=None):
    principal = principal or PrincipalKey("onebot", "bot1", "group", "g1")
    assistant = repository.create_assistant("A", config)
    repository.bind(principal, assistant.assistant_id)
    return principal, assistant


def test_workspace_is_per_principal_and_not_shared(runtime):
    repository, builtins, tmp_path = runtime
    config = AssistantConfig(tools=("file_write", "file_read"))
    principal, assistant = bound_assistant(repository, tmp_path, config)
    other = PrincipalKey("onebot", "bot1", "group", "g2")
    repository.bind(other, assistant.assistant_id)

    first = workspace_paths(tmp_path, context_for(repository, principal, Actor("onebot", "u1"),
                                                  assistant))
    second = workspace_paths(tmp_path, context_for(repository, other, Actor("onebot", "u2"),
                                                   assistant))
    assert first[0] != second[0]
    assert first[0].parent.parent == tmp_path / "workspaces" / assistant.assistant_id


@pytest.mark.asyncio
async def test_file_tools_run_in_isolation_and_reject_escapes(runtime):
    repository, builtins, tmp_path = runtime
    principal, assistant = bound_assistant(
        repository, tmp_path, AssistantConfig(tools=("file_write", "file_read", "file_delete")))
    context = context_for(repository, principal, Actor("onebot", "member"), assistant)

    written = await builtins.file_operation(context, "write", "notes/a.txt", b"hello landlock")
    assert written["bytes"] == len(b"hello landlock")
    assert (tmp_path / "workspaces" / assistant.assistant_id).is_dir()
    read = await builtins.file_operation(context, "read", "notes/a.txt")
    assert read["text"] == "hello landlock"

    # Overwriting existing files is refused instead of silently replacing content.
    with pytest.raises(PermissionError):
        await builtins.file_operation(context, "write", "notes/a.txt", b"x")
    with pytest.raises(PermissionError):
        await builtins.file_operation(context, "read", "/etc/passwd")
    with pytest.raises(PermissionError):
        await builtins.file_operation(context, "read", "../../registry.sqlite3")
    assert await builtins.file_operation(context, "delete", "notes/a.txt") == {"deleted": True}
    with pytest.raises(PermissionError):
        await builtins.file_operation(context, "read", "notes/a.txt")


@pytest.mark.asyncio
async def test_readonly_resolved_readable_root_is_visible_but_not_the_servicedata(
        runtime, tmp_path_factory):
    repository, builtins, tmp_path = runtime
    knowledge = tmp_path_factory.mktemp("knowledge-tech")
    (knowledge / "faq.md").write_text("tech answer")
    principal, assistant = bound_assistant(
        repository, tmp_path, AssistantConfig(tools=("file_read",), readable_roots=(str(knowledge),)))
    context = context_for(repository, principal, Actor("onebot", "member"), assistant)
    assert (await builtins.file_operation(context, "read", str(knowledge / "faq.md")))["text"] == (
        "tech answer")
    with pytest.raises(PermissionError):
        await builtins.file_operation(context, "read", str(tmp_path / "registry.sqlite3"))


@pytest.mark.asyncio
async def test_readonly_sandbox_denies_writes_and_writable_roots_are_confined(runtime):
    repository, builtins, tmp_path = runtime
    principal, assistant = bound_assistant(
        repository, tmp_path,
        AssistantConfig(tools=("file_write",), sandbox_mode="read-only"))
    context = context_for(repository, principal, Actor("onebot", "member"), assistant)
    with pytest.raises(PermissionError):
        await builtins.file_operation(context, "write", "a.txt", b"x")

    # Absolute writable roots are rejected at configuration time: the only writable
    # location is the per-Principal workspace, so the field cannot silently disable tools.
    outside = tmp_path / "outside-writable"
    outside.mkdir()
    with pytest.raises(ValueError, match="writable_roots"):
        AssistantConfig(tools=("file_write",), writable_roots=(str(outside),))


@pytest.mark.asyncio
async def test_shell_allowlist_and_network_denial_inside_child(runtime):
    repository, builtins, tmp_path = runtime
    principal, assistant = bound_assistant(repository, tmp_path, AssistantConfig(tools=("shell",)))
    context = context_for(repository, principal, Actor("onebot", "member"), assistant)
    result = await builtins.shell(context, {"argv": ["pwd"]})
    assert result["exit_code"] == 0
    assert str(assistant.assistant_id) in result["stdout"]
    with pytest.raises(PermissionError):
        await builtins.shell(context, {"argv": ["/bin/sh", "-c", "id"]})
    with pytest.raises(PermissionError):
        await builtins.shell(context, {"argv": ["curl", "https://example.com"]})
    # Out-of-root paths are rejected before the child starts, so even stat-only
    # commands cannot report another tenant's metadata.
    for argv in (["cat", "/etc/passwd"], ["ls", "-ln", "/etc/passwd"]):
        with pytest.raises(PermissionError, match="permitted roots"):
            await builtins.shell(context, {"argv": argv})
    # Defense in depth: if the argv boundary were bypassed, the kernel still denies
    # the content read itself and reports no output.
    workspace, _ = workspace_paths(tmp_path, context)
    code, out, err = await builtins.executor.run(
        [builtins.commands["cat"], "/etc/passwd"], assistant_id=assistant.assistant_id,
        principal_key=principal.storage_key(), workspace=workspace,
        readonly_roots=[workspace], writable_roots=[],
        allowed_executables=list(builtins.commands.values()),
        quota=config_limits(assistant.config), reserve_quota=False, workspace_writable=False,
    )
    assert code != 0 and out == b"" and b"Permission denied" in err


@pytest.mark.asyncio
async def test_http_tool_follows_global_network_switch(runtime):
    repository, builtins, tmp_path = runtime
    principal, assistant = bound_assistant(repository, tmp_path, AssistantConfig(tools=("http_get",)))
    context = context_for(repository, principal, Actor("onebot", "member"), assistant)
    from mimi.sandbox.controlled_http import NetworkPolicyError
    with pytest.raises((NetworkPolicyError, PermissionError)):
        await builtins.http_get(context, {"url": "http://127.0.0.1:8080/"})
    repository.set_network_mode("disabled", can_direct_isolate=False)
    with pytest.raises((NetworkPolicyError, PermissionError)):
        await builtins.http_get(context, {"url": "https://example.com/"})


@pytest.mark.asyncio
async def test_memory_proposal_is_pending_and_not_searchable(runtime):
    repository, builtins, tmp_path = runtime
    principal, assistant = bound_assistant(repository, tmp_path,
                                           AssistantConfig(tools=("memory_propose",)))
    context = context_for(repository, principal, Actor("onebot", "member"), assistant)
    result = await builtins.memory_propose(context, {"content": "prefers concise answers"})
    assert result["state"] == "pending" and result["searchable"] is False
    store = AssistantMemoryStore(tmp_path, assistant.assistant_id)
    assert store.search_memory("concise") == []


def test_registry_runtime_names_gate_network_tools(runtime):
    _, builtins, _ = runtime
    registry = builtins.registry()
    controlled = registry.runtime_names(network_mode="controlled")
    disabled = registry.runtime_names(network_mode="disabled")
    assert "http_get" in controlled and "http_get" not in disabled
    assert "file_read" in disabled


def test_builtin_tool_metadata_marks_high_risk_operations(runtime):
    _, builtins, _ = runtime
    registry = builtins.registry()
    assert registry.get("shell").high_risk
    assert registry.get("file_delete").high_risk
    assert registry.get("file_write").high_risk is False
    # A GET query string can carry file contents, so external egress needs approval.
    assert registry.get("http_get").network_access and registry.get("http_get").high_risk
    for name in ("file_read", "shell", "render_docx"):
        registry.get(name)


def test_builtin_arguments_are_validated_by_the_precise_schema(runtime):
    _, builtins, _ = runtime
    from mimi.tools.registry import validate_arguments
    schema = builtins.registry().get("file_read").schema
    assert validate_arguments(schema, {"path": "a.txt"}) == {"path": "a.txt"}
    for bad in ({}, {"path": 3}, {"path": "a", "extra": 1}, {"path": None}):
        with pytest.raises(ValueError):
            validate_arguments(schema, bad)


def test_usage_counters_are_atomic_and_limits_apply(runtime):
    repository, builtins, tmp_path = runtime
    principal, assistant = bound_assistant(repository, tmp_path, AssistantConfig(tools=("shell",)))
    quota = config_limits(AssistantConfig(daily_calls=2, max_concurrent=1,
                                          max_runtime_seconds=10, max_memory_mb=64))

    async def reserve():
        return await builtins.executor.quota_manager.reserve(
            assistant.assistant_id, principal.storage_key(), quota)

    async def scenario():
        first = await reserve()
        with pytest.raises(RuntimeError, match="concurrent"):
            await reserve()
        await first.release()
        second = await reserve()
        await second.release()
        with pytest.raises(RuntimeError, match="daily"):
            await reserve()
        assert builtins.executor.quota_manager.usage(
            assistant.assistant_id, principal.storage_key())[0] == 2

    asyncio.run(scenario())
    assert json.dumps({"ok": True})


@pytest.mark.asyncio
async def test_symlinks_other_principals_and_system_files_are_unreachable(runtime):
    import os

    repository, builtins, tmp_path = runtime
    principal, assistant = bound_assistant(
        repository, tmp_path, AssistantConfig(tools=("file_read", "file_write")))
    other = PrincipalKey("onebot", "bot1", "group", "g2")
    repository.bind(other, assistant.assistant_id)
    context_a = context_for(repository, principal, Actor("onebot", "u1"), assistant)
    context_b = context_for(repository, other, Actor("onebot", "u2"), assistant)

    await builtins.file_operation(context_b, "write", "secret.txt", b"b-only")
    workspace_b, _ = workspace_paths(tmp_path, context_b)
    workspace_a, _ = workspace_paths(tmp_path, context_a)
    assert workspace_a != workspace_b

    # Another Principal's workspace is never readable, even by absolute path.
    with pytest.raises(PermissionError):
        await builtins.file_operation(context_a, "read", str(workspace_b / "secret.txt"))
    # A symlink inside the sandbox cannot redirect a read or a write outside it.
    os.symlink(workspace_b / "secret.txt", workspace_a / "read-link.txt")
    with pytest.raises(PermissionError):
        await builtins.file_operation(context_a, "read", "read-link.txt")
    target = tmp_path / "outside-target.txt"
    os.symlink(target, workspace_a / "write-link.txt")
    with pytest.raises(PermissionError):
        await builtins.file_operation(context_a, "write", "write-link.txt", b"escape")
    assert not target.exists()
    # Device and absolute system paths are outside the permitted roots.
    for path in ("/dev/null", "/etc/passwd", "/proc/self/environ"):
        with pytest.raises(PermissionError):
            await builtins.file_operation(context_a, "read", path)
    # The permitted file itself is still readable after the escape attempts.
    assert (await builtins.file_operation(context_b, "read", "secret.txt"))["text"] == "b-only"
