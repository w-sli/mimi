"""Bounded built-in storage; all real executions use temporary test data only."""

import asyncio
import io
import json
import sys
from dataclasses import asdict, replace
from pathlib import Path

import pytest
from docx import Document

from mimi.assistant.models import AssistantConfig
from mimi.assistant.repository import AssistantRepository
from mimi.models.identity import Actor, PrincipalKey, RequestContext
from mimi.rules import FixedArtifactStore
from mimi.sandbox.executor import SandboxUnavailable
from mimi.sandbox.quota import QuotaManager
from mimi.sandbox.workspace import WorkspaceLimitExceeded, WorkspaceLimits, WorkspaceStorage
from mimi.tools.builtins import BuiltinTools, workspace_paths


def context_for(repository, principal, assistant_id):
    actor = Actor("onebot", "member")
    state = repository.resolve_authority(principal, actor)
    return RequestContext(
        bot_id=principal.bot_id, principal=principal, actor=actor, assistant_id=assistant_id,
        binding_revision=state.binding.revision, assistant_revision=state.effective_revision,
        policy_revision=1, session_id="test-session", session_generation="test-generation",
    )


@pytest.fixture
def runtime(tmp_path):
    repository = AssistantRepository(tmp_path / "registry.sqlite3")
    quotas = QuotaManager(tmp_path / "quotas.sqlite3")
    assistant = repository.create_assistant("bounded", AssistantConfig(
        tools=("file_read", "file_write", "file_delete", "shell", "render_docx")))
    principal = PrincipalKey("onebot", "test-bot", "group", "group-a")
    repository.bind(principal, assistant.assistant_id)
    tools = BuiltinTools(tmp_path, repository, quotas)
    context = context_for(repository, principal, assistant.assistant_id)
    return tools, context


def storage_paths(tools, context):
    return workspace_paths(tools.data_dir, context)


async def test_repeated_writes_account_bytes_and_delete_reclaims_capacity(runtime):
    tools, context = runtime
    tools.workspace_limits = WorkspaceLimits(max_bytes=8)
    workspace, temporary = storage_paths(tools, context)
    for index in range(2):
        await tools.file_operation(context, "write", f"{index}.txt", b"four")
        assert list(temporary.iterdir()) == []
    with pytest.raises(WorkspaceLimitExceeded, match="aggregate"):
        await tools.file_operation(context, "write", "overflow.txt", b"x")
    assert not (workspace / "overflow.txt").exists()
    with pytest.raises(PermissionError):
        await tools.file_operation(context, "write", "0.txt", b"x")
    await tools.file_operation(context, "delete", "0.txt")
    await tools.file_operation(context, "write", "replacement.txt", b"more")
    assert sum(path.stat().st_size for path in workspace.iterdir()) == 8
    assert list(temporary.iterdir()) == []


async def test_empty_files_directories_and_depth_are_bounded(runtime):
    tools, context = runtime
    tools.workspace_limits = WorkspaceLimits(max_entries=3, max_depth=3)
    workspace, temporary = storage_paths(tools, context)
    await tools.file_operation(context, "write", "one/two/empty", b"")
    with pytest.raises(WorkspaceLimitExceeded, match="aggregate"):
        await tools.file_operation(context, "write", "fourth", b"")
    with pytest.raises(WorkspaceLimitExceeded, match="depth"):
        await tools.file_operation(context, "write", "deep/path/to/file", b"")
    assert sorted(str(path.relative_to(workspace)) for path in workspace.rglob("*")) == [
        "one", "one/two", "one/two/empty"]
    assert list(temporary.iterdir()) == []


async def test_single_file_limit_and_existing_host_content_are_counted(runtime):
    tools, context = runtime
    tools.workspace_limits = WorkspaceLimits(max_bytes=6, max_file_bytes=4)
    workspace, temporary = storage_paths(tools, context)
    (workspace / "existing").write_bytes(b"12345")
    with pytest.raises(WorkspaceLimitExceeded, match="per-file"):
        await tools.file_operation(context, "write", "too-large", b"12345")
    with pytest.raises(WorkspaceLimitExceeded, match="aggregate"):
        await tools.file_operation(context, "write", "too-full", b"12")
    await tools.file_operation(context, "write", "last-byte", b"6")
    assert list(temporary.iterdir()) == []


async def test_concurrent_instances_cannot_respend_the_same_capacity(runtime):
    tools, context = runtime
    other = BuiltinTools(tools.data_dir, tools.repository, tools.executor.quota_manager)
    tools.workspace_limits = other.workspace_limits = WorkspaceLimits(max_bytes=10)
    results = await asyncio.gather(*(
        (tools if index % 2 else other).file_operation(
            replace(context, request_id=f"request-{index}"), "write", f"file-{index}", b"abc")
        for index in range(8)), return_exceptions=True)
    assert sum(isinstance(result, dict) for result in results) == 3
    assert sum(isinstance(result, WorkspaceLimitExceeded) for result in results) == 5
    workspace, temporary = storage_paths(tools, context)
    assert sum(path.stat().st_size for path in workspace.iterdir()) == 9
    assert list(temporary.iterdir()) == []


_PROCESS_WRITER = """
import asyncio,json,sys
from pathlib import Path
from mimi.assistant.repository import AssistantRepository
from mimi.models.identity import Actor,PrincipalKey,RequestContext
from mimi.sandbox.quota import QuotaManager
from mimi.sandbox.workspace import WorkspaceLimits,WorkspaceLimitExceeded
from mimi.tools.builtins import BuiltinTools
root=Path(sys.argv[1])
raw=json.loads(sys.argv[2])
raw['actor']=Actor(**raw['actor'])
raw['principal']=PrincipalKey(**raw['principal'])
context=RequestContext(**raw)
tools=BuiltinTools(root,AssistantRepository(root/'registry.sqlite3'),QuotaManager(root/'quotas.sqlite3'))
tools.workspace_limits=WorkspaceLimits(max_bytes=6)
try:
    asyncio.run(tools.file_operation(context,'write','process-'+sys.argv[3],b'four'))
except WorkspaceLimitExceeded:
    sys.exit(3)
"""


async def test_flock_accounts_concurrent_creations_across_processes(runtime):
    tools, context = runtime
    processes = await asyncio.gather(*(
        asyncio.create_subprocess_exec(
            sys.executable, "-I", "-c", _PROCESS_WRITER, str(tools.data_dir),
            json.dumps(asdict(context)), str(index),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        for index in range(4)))
    outputs = await asyncio.gather(*(process.communicate() for process in processes))
    assert sorted(process.returncode for process in processes) == [0, 3, 3, 3], outputs
    workspace, temporary = storage_paths(tools, context)
    assert sum(path.stat().st_size for path in workspace.iterdir()) == 4
    assert list(temporary.iterdir()) == []


@pytest.mark.parametrize("option", [["-o", "output"], ["--output=output"], ["-ooutput"]])
async def test_shell_output_writes_are_denied_by_the_kernel(runtime, option):
    tools, context = runtime
    workspace, temporary = storage_paths(tools, context)
    await tools.file_operation(context, "write", "input", b"b\na\n")
    await tools.file_operation(context, "write", "output", b"preserve")
    result = await tools.shell(context, {"argv": ["sort", *option, "input"]})
    assert result["exit_code"] != 0
    assert (workspace / "output").read_bytes() == b"preserve"
    assert list(temporary.iterdir()) == []
    read = await tools.shell(context, {"argv": ["sort", "input"]})
    assert read["exit_code"] == 0 and read["stdout"] == "a\nb\n"


async def test_shell_cannot_create_outputs_or_sort_spill_files(runtime):
    tools, context = runtime
    workspace, temporary = storage_paths(tools, context)
    # More than sort's minimum buffer, with stdout still below the output limit.
    await tools.file_operation(context, "write", "input", b"b\na\n" * 40_000)
    created = await tools.shell(context, {"argv": ["sort", "-o", "new-output", "input"]})
    assert created["exit_code"] != 0 and not (workspace / "new-output").exists()
    spilled = await tools.shell(context, {"argv": ["sort", "-S", "1K", "input"]})
    assert spilled["exit_code"] != 0
    assert sorted(path.name for path in workspace.iterdir()) == ["input"]
    assert list(temporary.iterdir()) == []


async def test_unique_tmp_is_cleaned_and_siblings_are_not_exposed(runtime, monkeypatch):
    tools, context = runtime
    workspace, temporary = storage_paths(tools, context)
    sibling = temporary / "old-execution"
    sibling.mkdir()
    (sibling / "empty-private-file").touch()
    original = tools.executor.run
    observed = []

    async def capture(*args, **kwargs):
        roots = list(map(Path, kwargs["readonly_roots"]))
        private = [path for path in roots if path.parent == temporary]
        assert len(private) == 1 and private[0].is_dir()
        assert temporary not in roots and sibling not in roots
        assert private[0] not in kwargs["writable_roots"]
        observed.append(private[0])
        return await original(*args, **kwargs)

    monkeypatch.setattr(tools.executor, "run", capture)
    for _ in range(2):
        result = await tools.shell(context, {"argv": ["pwd"]})
        assert result["exit_code"] == 0
    # A sibling execution's private directory is not a permitted argument root.
    with pytest.raises(PermissionError, match="permitted roots"):
        await tools.shell(context, {"argv": ["cat", str(sibling / "empty-private-file")]})
    assert len(set(observed)) == 2
    assert all(not path.exists() for path in observed)
    assert sorted(temporary.iterdir()) == [sibling]
    with pytest.raises(PermissionError):
        await tools.file_operation(context, "write", str(sibling / "new"), b"x")
    assert list(workspace.iterdir()) == []


@pytest.mark.parametrize("failure", [
    SandboxUnavailable("isolation unavailable"), TimeoutError("timed out"),
    RuntimeError("executor failed"),
])
async def test_tmp_cleanup_on_executor_failure_is_fail_closed(runtime, monkeypatch, failure):
    tools, context = runtime
    workspace, temporary = storage_paths(tools, context)
    observed = []

    async def fail(*args, **kwargs):
        private = next(Path(path) for path in kwargs["readonly_roots"]
                       if Path(path).parent == temporary)
        observed.append(private)
        assert private.exists()
        raise failure

    monkeypatch.setattr(tools.executor, "run", fail)
    with pytest.raises(type(failure), match=str(failure)):
        await tools.file_operation(context, "write", "no-fallback", b"x")
    assert len(observed) == 1 and not observed[0].exists()
    assert list(workspace.iterdir()) == [] and list(temporary.iterdir()) == []


async def test_cancellation_keeps_lock_until_child_finishes_and_cleans_tmp(runtime, monkeypatch):
    tools, context = runtime
    tools.workspace_limits = WorkspaceLimits(max_bytes=4)
    workspace, temporary = storage_paths(tools, context)
    entered, finish = asyncio.Event(), asyncio.Event()
    original = tools.executor.run
    calls = 0

    async def delayed(*args, **kwargs):
        nonlocal calls
        calls += 1
        entered.set()
        await finish.wait()
        return await original(*args, **kwargs)

    monkeypatch.setattr(tools.executor, "run", delayed)
    first = asyncio.create_task(tools.file_operation(context, "write", "first", b"four"))
    await asyncio.wait_for(entered.wait(), timeout=5)
    first.cancel()
    waiting = asyncio.create_task(tools.file_operation(context, "write", "waiting", b"four"))
    await asyncio.sleep(0.03)
    assert not first.done() and not waiting.done()
    assert calls == 1 and len(list(temporary.iterdir())) == 1
    # Repeated cancellation must not delete the first child's tmp or unlock it.
    first.cancel()
    waiting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiting
    assert len(list(temporary.iterdir())) == 1
    finish.set()
    with pytest.raises(asyncio.CancelledError):
        await first
    assert (workspace / "first").read_bytes() == b"four"
    assert not (workspace / "waiting").exists()
    assert list(temporary.iterdir()) == []
    with pytest.raises(WorkspaceLimitExceeded):
        await tools.file_operation(context, "write", "after-cancel", b"x")


async def test_other_principal_has_independent_capacity_and_tmp(runtime, monkeypatch):
    tools, context = runtime
    other_principal = PrincipalKey("onebot", "test-bot", "group", "group-b")
    tools.repository.bind(other_principal, context.assistant_id)
    other = context_for(tools.repository, other_principal, context.assistant_id)
    tools.workspace_limits = WorkspaceLimits(max_bytes=4)
    workspace_a, tmp_a = storage_paths(tools, context)
    workspace_b, tmp_b = storage_paths(tools, other)
    entered, finish = asyncio.Event(), asyncio.Event()
    original = tools.executor.run

    async def delayed(*args, **kwargs):
        if kwargs["principal_key"] == context.principal.storage_key():
            entered.set()
            await finish.wait()
        return await original(*args, **kwargs)

    monkeypatch.setattr(tools.executor, "run", delayed)
    first = asyncio.create_task(tools.file_operation(context, "write", "private-a", b"aaaa"))
    try:
        await asyncio.wait_for(entered.wait(), timeout=5)
        await asyncio.wait_for(tools.file_operation(other, "write", "private-b", b"bbbb"), timeout=5)
        assert len(list(tmp_a.iterdir())) == 1 and list(tmp_b.iterdir()) == []
        private_a = next(tmp_a.iterdir())
        # Another execution's private directory can never be named as an argument.
        with pytest.raises(PermissionError, match="permitted roots"):
            await tools.shell(other, {"argv": ["ls", "-ln", str(private_a)]})
    finally:
        finish.set()
        await first
    assert (workspace_a / "private-a").read_bytes() == b"aaaa"
    assert (workspace_b / "private-b").read_bytes() == b"bbbb"
    with pytest.raises(PermissionError):
        await tools.file_operation(context, "read", str(workspace_b / "private-b"))
    with pytest.raises(WorkspaceLimitExceeded):
        await tools.file_operation(context, "write", "overflow", b"x")
    assert list(tmp_a.iterdir()) == [] and list(tmp_b.iterdir()) == []


async def test_crash_tmp_entry_cap_and_zero_content_budget_fail_closed(runtime):
    tools, context = runtime
    tools.workspace_limits = WorkspaceLimits(max_tmp_entries=2)
    _, temporary = storage_paths(tools, context)
    (temporary / "old-a").mkdir()
    (temporary / "old-b").mkdir()
    with pytest.raises(WorkspaceLimitExceeded):
        await tools.shell(context, {"argv": ["pwd"]})
    assert sorted(path.name for path in temporary.iterdir()) == ["old-a", "old-b"]
    tools.workspace_limits = WorkspaceLimits()
    (temporary / "old-a" / "unexpected-content").write_bytes(b"x")
    with pytest.raises(WorkspaceLimitExceeded):
        await tools.shell(context, {"argv": ["pwd"]})


async def test_workspace_and_lock_symlinks_are_rejected(runtime, tmp_path):
    tools, context = runtime
    workspace, temporary = storage_paths(tools, context)
    outside = tmp_path / "outside"
    outside.mkdir()
    (workspace / "link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(PermissionError):
        await tools.file_operation(context, "write", "link/escape", b"x")
    lock = workspace.parent / ".workspace.lock"
    assert lock.resolve() == lock and lock.parent == workspace.parent
    lock.unlink()
    lock.symlink_to(outside / "lock")
    with pytest.raises(OSError):
        await tools.shell(context, {"argv": ["pwd"]})
    assert list(outside.iterdir()) == [] and list(temporary.iterdir()) == []


async def test_render_output_obeys_the_same_aggregate_quota(runtime):
    tools, context = runtime
    admin = Actor("onebot", "admin")
    tools.repository.set_admin(admin, enabled=True)
    store = FixedArtifactStore(tools.data_dir, context.assistant_id,
                               admin_check=tools.repository.is_admin)
    document = Document()
    document.add_heading("Report", level=1)
    document.add_paragraph("{{body}}")
    blob = io.BytesIO()
    document.save(blob)
    rule = store.stage_rule(admin, "report", "Use report", source="test",
                            required_headings=("Report",))
    template = store.stage_template(admin, "report", blob.getvalue(), source="test")
    task = store.activate(admin, "report", rule_id=rule.version_id,
                          template_id=template.version_id, expected_revision=0,
                          confirmed_hashes={rule.version_id: rule.sha256,
                                            template.version_id: template.sha256})
    size = len(store.render(task, {"body": "first"}).content)
    tools.workspace_limits = WorkspaceLimits(max_bytes=size + 100)
    result = await tools.render_docx(context, {
        "task_type": "report", "values": [{"name": "body", "value": "first"}]})
    workspace, temporary = storage_paths(tools, context)
    assert result["format_validated"] and (workspace / result["path"]).stat().st_size == size
    with pytest.raises(WorkspaceLimitExceeded, match="aggregate"):
        await tools.render_docx(context, {
            "task_type": "report", "values": [{"name": "body", "value": "second"}]})
    assert len(list(workspace.iterdir())) == 1 and list(temporary.iterdir()) == []


async def test_read_only_mode_preserves_denial_for_files_render_and_shell(runtime):
    tools, context = runtime
    assistant = tools.repository.get_active_assistant(context.assistant_id)
    tools.repository.update_assistant(
        context.assistant_id, name=assistant.name, expected_revision=assistant.revision,
        config=AssistantConfig(tools=("file_write", "shell", "render_docx"),
                               sandbox_mode="read-only"))
    context = context_for(tools.repository, context.principal, context.assistant_id)
    for operation in (
        tools.file_operation(context, "write", "no-write", b"x"),
        tools.render_docx(context, {"task_type": "report", "values": []}),
    ):
        with pytest.raises(PermissionError, match="read-only"):
            await operation
    workspace, temporary = storage_paths(tools, context)
    result = await tools.shell(context, {"argv": ["sort", "-o", "no-write"]})
    assert result["exit_code"] != 0
    assert list(workspace.iterdir()) == [] and list(temporary.iterdir()) == []


async def test_tmp_and_workspace_ancestry_do_not_follow_symlinks(runtime, tmp_path):
    tools, context = runtime
    _, temporary = storage_paths(tools, context)
    # Replace only an empty service root after verifying its exact location.
    assert temporary == temporary.resolve() and temporary.name == "tmp"
    temporary.rmdir()
    outside = tmp_path / "outside-tmp"
    outside.mkdir()
    temporary.symlink_to(outside, target_is_directory=True)
    with pytest.raises(PermissionError, match="symbolic"):
        WorkspaceStorage(tools.data_dir, context)
    assert list(outside.iterdir()) == []
