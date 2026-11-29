"""Shell arguments are bounded by the caller's roots, including metadata-only commands.

Landlock restricts file opens but not stat-family queries, so the argv boundary is the
only defence against `ls -l <other tenant's path>` reporting permissions, sizes or mtime.
"""

from __future__ import annotations

import json

import pytest

from mimi.assistant.models import AssistantConfig
from mimi.assistant.repository import AssistantRepository
from mimi.audit.trail import AuditTrail
from mimi.memory.store import AssistantMemoryStore
from mimi.models.identity import Actor, PrincipalKey, RequestContext
from mimi.onebot.events import OneBotMessageEvent, parse_onebot_event
from mimi.pipeline import ConversationTurn, MessagePipeline, ModelReply, ToolCall
from mimi.sandbox.quota import QuotaManager
from mimi.tools.approvals import ApprovalStore
from mimi.tools.builtins import BuiltinTools, workspace_paths

GROUP_A = PrincipalKey("onebot", "bot1", "group", "group-a")
GROUP_B = PrincipalKey("onebot", "bot1", "group", "group-b")
OWNER_PRIVATE = PrincipalKey("onebot", "bot1", "private", "owner")
READER = Actor("onebot", "reader")
OTHER = Actor("onebot", "other")
OWNER = Actor("onebot", "owner")


def context_for(repository, principal, actor, assistant):
    session = AssistantMemoryStore(repository.path.parent, assistant.assistant_id).capture_session(
        principal)
    state = repository.resolve_authority(principal, actor)
    return RequestContext(
        bot_id=principal.bot_id, principal=principal, actor=actor,
        assistant_id=assistant.assistant_id, binding_revision=state.binding.revision,
        assistant_revision=state.effective_revision, policy_revision=1,
        session_id=session.session_id, session_generation=session.generation,
    )


@pytest.fixture
def runtime(tmp_path):
    repository = AssistantRepository(tmp_path / "registry.sqlite3")
    assistant = repository.create_assistant("shell boundary", AssistantConfig(tools=("shell",)))
    for principal in (GROUP_A, GROUP_B):
        repository.bind(principal, assistant.assistant_id)
    tools = BuiltinTools(tmp_path, repository, QuotaManager(tmp_path / "quotas.sqlite3"))
    context_a = context_for(repository, GROUP_A, READER, assistant)
    context_b = context_for(repository, GROUP_B, OTHER, assistant)
    return repository, tools, assistant, context_a, context_b


async def test_metadata_queries_cannot_name_another_principals_file(runtime):
    _, tools, _, context_a, context_b = runtime
    await tools.file_operation(context_b, "write", "secret.txt", b"x" * 22)
    workspace_b, _ = workspace_paths(tools.data_dir, context_b)
    target = str(workspace_b / "secret.txt")
    # `ls` never opens the file, so only the argv boundary can stop the metadata reply.
    for argv in (["ls", "-ln", target], ["ls", "-l", target], ["ls", target],
                 ["wc", target], ["ls", "-n", "--", target]):
        with pytest.raises(PermissionError, match="permitted roots"):
            await tools.shell(context_a, {"argv": argv})


async def test_internal_data_other_assistants_and_system_paths_are_unreachable(runtime):
    repository, tools, assistant, context_a, _ = runtime
    other_assistant = repository.create_assistant("other", AssistantConfig(tools=("shell",)))
    other_workspace, _ = workspace_paths(
        tools.data_dir, context_for(repository, GROUP_A, READER, other_assistant))
    other_workspace.mkdir(parents=True, exist_ok=True)
    for target in (str(tools.data_dir / "registry.sqlite3"), str(tools.data_dir / "audit"),
                   str(other_workspace), "/etc/passwd", "/proc/self/environ", "/dev/null",
                   "..", "../..", str(tools.data_dir)):
        with pytest.raises(PermissionError, match="permitted roots"):
            await tools.shell(context_a, {"argv": ["ls", "-ln", target]})
    assert assistant.assistant_id != other_assistant.assistant_id


async def test_workspace_symlink_cannot_redirect_a_metadata_query(runtime):
    _, tools, _, context_a, context_b = runtime
    await tools.file_operation(context_b, "write", "secret.txt", b"y" * 22)
    workspace_a, _ = workspace_paths(tools.data_dir, context_a)
    workspace_b, _ = workspace_paths(tools.data_dir, context_b)
    workspace_a.mkdir(parents=True, exist_ok=True)
    (workspace_a / "link").symlink_to(workspace_b)
    with pytest.raises(PermissionError, match="permitted roots"):
        await tools.shell(context_a, {"argv": ["ls", "-ln", "link/secret.txt"]})


@pytest.mark.parametrize("argv", [
    ["ls", "-lF", "."],
    ["ls", "-F"],
    ["ls", "-Fln", "."],
    ["grep", "-R", "x", "."],
    ["grep", "-R", "x"],
    ["grep", "-inR", "x", "."],
])
async def test_indirect_symlink_metadata_options_are_rejected_before_execution(
        runtime, monkeypatch, argv):
    _, tools, _, context_a, context_b = runtime
    await tools.file_operation(context_a, "write", "input", b"local\n")
    await tools.file_operation(context_b, "write", "secret.txt", b"x\n")
    workspace_a, _ = workspace_paths(tools.data_dir, context_a)
    workspace_b, _ = workspace_paths(tools.data_dir, context_b)
    (workspace_b / "secret.txt").chmod(0o700)
    (workspace_a / "sibling-file").symlink_to(workspace_b / "secret.txt")
    (workspace_a / "sibling-directory").symlink_to(workspace_b)

    async def must_not_execute(*args, **kwargs):
        pytest.fail("symlink-dereferencing option reached the executor")

    monkeypatch.setattr(tools.executor, "run", must_not_execute)
    with pytest.raises(PermissionError, match="option is not in the allowlist"):
        await tools.shell(context_a, {"argv": argv})


async def test_allowed_directory_options_do_not_reveal_indirect_target_changes(runtime):
    _, tools, _, context_a, context_b = runtime
    await tools.file_operation(context_a, "write", "input", b"local\n")
    await tools.file_operation(context_b, "write", "secret.txt", b"x\n")
    workspace_a, _ = workspace_paths(tools.data_dir, context_a)
    workspace_b, _ = workspace_paths(tools.data_dir, context_b)
    target = workspace_b / "secret.txt"
    (workspace_a / "sibling-file").symlink_to(target)
    (workspace_a / "sibling-directory").symlink_to(workspace_b)
    commands = (["ls", "-l", "."], ["ls", "-lp", "."], ["ls", "-p", "."],
                ["ls", "-R", "."], ["grep", "-r", "x", "."])
    before = [await tools.shell(context_a, {"argv": argv}) for argv in commands]
    target.chmod(0o700)
    executable = [await tools.shell(context_a, {"argv": argv}) for argv in commands]
    target.unlink()
    missing = [await tools.shell(context_a, {"argv": argv}) for argv in commands]
    assert before == executable == missing
    assert [result["exit_code"] for result in before] == [0, 0, 0, 0, 1]
    assert all(not result["stderr"] for result in before)


@pytest.mark.parametrize("argv", [
    ["sort", "-o", "OUTSIDE", "input"],
    ["sort", "--output=OUTSIDE", "input"],
    ["sort", "-oOUTSIDE", "input"],
    ["head", "-c", "10", "OUTSIDE"],
    ["grep", "-f", "OUTSIDE", "input"],
    ["date", "-r", "OUTSIDE"],
    ["date", "--file=OUTSIDE"],
    ["ls", "-Z", "input"],
    ["ls", "--color=always", "input"],
])
async def test_file_carrying_options_are_allowlisted_or_bounded(runtime, argv):
    _, tools, _, context_a, context_b = runtime
    await tools.file_operation(context_a, "write", "input", b"a\nb\n")
    await tools.file_operation(context_b, "write", "secret.txt", b"z")
    workspace_b, _ = workspace_paths(tools.data_dir, context_b)
    resolved = [item.replace("OUTSIDE", str(workspace_b / "secret.txt")) for item in argv]
    with pytest.raises(PermissionError):
        await tools.shell(context_a, {"argv": resolved})


async def test_permitted_roots_and_supported_options_still_run(runtime):
    repository, tools, assistant, context_a, _ = runtime
    await tools.file_operation(context_a, "write", "input", b"b\na\n")
    readable = tools.data_dir.parent / "readable-kb"
    readable.mkdir()
    (readable / "note.txt").write_bytes(b"kb\n")
    updated = repository.update_assistant(
        assistant.assistant_id, name=assistant.name,
        config=AssistantConfig(tools=("shell",), readable_roots=(str(readable),)),
        expected_revision=assistant.revision)
    context = context_for(repository, GROUP_A, READER, updated)
    for argv, expected in (
        (["pwd"], 0),
        (["ls", "-ln", "."], 0),
        (["cat", "input"], 0),
        (["head", "-n", "1", "input"], 0),
        (["sort", "-S", "1K", "input"], 0),
        (["sort", "--", "input"], 0),
        (["wc", "-l", "input"], 0),
        (["grep", "-i", "A", "input"], 0),
        (["date", "-u"], 0),
        (["uname", "-a"], 0),
        (["cat", str(readable / "note.txt")], 0),
    ):
        result = await tools.shell(context, {"argv": argv})
        assert result["exit_code"] == expected, (argv, result)
    # A write target inside the workspace passes validation but the read-only
    # sandbox mount still denies the write itself.
    workspace, _ = workspace_paths(tools.data_dir, context)
    denied = await tools.shell(context, {"argv": ["sort", "-o", "no-write", "input"]})
    assert denied["exit_code"] != 0 and not (workspace / "no-write").exists()


@pytest.mark.parametrize("argv", [
    [],
    [123],
    ["ls", 5],
    ["ls", *["x"] * 65],
    ["ls", "-ln", ""],
])
async def test_malformed_argument_lists_fail_closed(runtime, argv):
    _, tools, _, context_a, _ = runtime
    with pytest.raises(PermissionError):
        await tools.shell(context_a, {"argv": argv})


class FakeTransport:
    def __init__(self):
        self.sent = []

    async def send_text(self, principal, text):
        message_id = f"message-{len(self.sent) + 1}"
        self.sent.append((principal, text, message_id))
        return message_id


class ShellResponder:
    def __init__(self):
        self.argv = None
        self.turns: list[ConversationTurn] = []

    async def respond(self, turn):
        self.turns.append(turn)
        if self.argv is not None and not turn.tool_results:
            return ModelReply(tool_calls=(ToolCall("shell", {"argv": self.argv}),))
        return ModelReply("done")


def message(principal, actor, text):
    payload = {"post_type": "message", "message_type": principal.scope,
               "user_id": actor.actor_id, "message": text}
    if principal.scope == "group":
        payload["group_id"] = principal.peer_id
    event = parse_onebot_event(payload, bot_id=principal.bot_id)
    assert isinstance(event, OneBotMessageEvent)
    return event


@pytest.fixture
def pipeline(tmp_path):
    repository = AssistantRepository(tmp_path / "registry.sqlite3")
    assistant = repository.create_assistant("approved", AssistantConfig(tools=("shell",)))
    for principal in (GROUP_A, GROUP_B):
        repository.bind(principal, assistant.assistant_id)
        repository.set_principal_owner(principal, OWNER, enabled=True)
    tools = BuiltinTools(tmp_path, repository, QuotaManager(tmp_path / "quotas.sqlite3"))
    registry = tools.registry()
    transport, responder = FakeTransport(), ShellResponder()
    pipeline = MessagePipeline(
        repository=repository, data_dir=tmp_path, registry=registry,
        approvals=ApprovalStore(tmp_path / "approvals.sqlite3"), audit=AuditTrail(tmp_path),
        responder=responder, transport=transport,
        runtime_tools=lambda state: registry.runtime_names(network_mode=state.network_mode),
    )
    return pipeline, repository, tools, assistant, transport, responder


@pytest.mark.parametrize("argv", [
    ["ls", "-ln", "OUTSIDE"],
    ["ls", "-lF", "."],
    ["grep", "-R", "x", "."],
])
async def test_approved_shell_cannot_leak_sibling_metadata_to_the_group(pipeline, argv):
    pipeline, repository, tools, assistant, transport, responder = pipeline
    context_a = context_for(repository, GROUP_A, READER, assistant)
    context_b = context_for(repository, GROUP_B, OTHER, assistant)
    workspace_b, _ = workspace_paths(tools.data_dir, context_b)
    await tools.file_operation(context_a, "write", "input", b"local\n")
    await tools.file_operation(context_b, "write", "secret.txt", b"k" * 22)
    workspace_a, _ = workspace_paths(tools.data_dir, context_a)
    target = str(workspace_b / "secret.txt")
    (workspace_b / "secret.txt").chmod(0o700)
    (workspace_a / "sibling-file").symlink_to(target)
    responder.argv = [item.replace("OUTSIDE", target) for item in argv]
    assert await pipeline.handle_message(
        message(GROUP_A, READER, "list a known sibling path")) == "approval_required"
    card = next(item for item in transport.sent if "高风险操作待审批" in item[1])
    record = pipeline.approvals.find_delivery(
        card[0].storage_key(), card[2], OWNER.storage_key())
    assert await pipeline.handle_message(
        message(OWNER_PRIVATE, OWNER, f"/审批 {record.approval_id} 允许")) == "denied"
    group_texts = [text for principal, text, _ in transport.sent if principal == GROUP_A]
    assert not any(target in text for text in group_texts)
    assert pipeline.approvals.get_by_id(record.approval_id).state == "consumed"
    assert pipeline.approvals.get_by_id(record.approval_id).result_code == "failed"
    events = pipeline.audit.read(GROUP_A)
    assert any(item["event"]["action"] == "approval_execution_denied" for item in events)
    # The owner's approval card names the requested path by design; the audit chain
    # and every group message must not.
    assert target not in json.dumps(events, ensure_ascii=False)
    assert not any(target in text for principal, text, _ in transport.sent
                   if principal != OWNER_PRIVATE)


async def test_approved_allowed_command_still_returns_its_output(pipeline):
    pipeline, _, tools, _, transport, responder = pipeline
    responder.argv = ["pwd"]
    assert await pipeline.handle_message(message(GROUP_A, READER, "where am i")) == "approval_required"
    card = next(item for item in transport.sent if "高风险操作待审批" in item[1])
    record = pipeline.approvals.find_delivery(
        card[0].storage_key(), card[2], OWNER.storage_key())
    assert await pipeline.handle_message(
        message(OWNER_PRIVATE, OWNER, f"/审批 {record.approval_id} 允许")) == "executed"
    workspace, _ = workspace_paths(tools.data_dir, context_for(
        pipeline.repository, GROUP_A, READER,
        pipeline.repository.get_active_assistant(record.assistant_id)))
    assert any(str(workspace) in text for principal, text, _ in transport.sent
               if principal == GROUP_A)
