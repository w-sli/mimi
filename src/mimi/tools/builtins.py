"""Built-in tools: trusted arguments, per-Principal roots, mandatory kernel isolation."""

from __future__ import annotations

import asyncio
import json
import shutil
import sys
from pathlib import Path
from typing import Any

from mimi.assistant.repository import AssistantRepository
from mimi.memory.store import AssistantMemoryStore
from mimi.models.identity import RequestContext
from mimi.rules import FixedArtifactStore
from mimi.sandbox.controlled_http import ControlledHttpClient
from mimi.sandbox.executor import LandlockExecutor
from mimi.sandbox.quota import QuotaManager, config_limits
from mimi.sandbox.workspace import (
    WorkspaceLimits,
    WorkspaceStorage,
    complete_owned,
    workspace_paths,
)
from mimi.tools.registry import ToolDefinition, ToolRegistry

# No interpreter, shell, dynamic loader or arbitrary program supplied by the model.
_COMMANDS = ("ls", "cat", "grep", "head", "tail", "wc", "sort", "pwd", "date", "uname")
_FILE_SCRIPT = """
import base64,json,os,sys
from pathlib import Path
args=json.loads(sys.stdin.buffer.read(16*1024*1024))
p=Path(args['path'])
action=args['action']
if action=='read':
    with p.open('rb') as f: data=f.read(32769)
    if len(data)>32768: raise ValueError('file exceeds read limit')
    print(json.dumps({'text':data.decode('utf-8'),'bytes':len(data)},ensure_ascii=False))
elif action=='write':
    data=base64.b64decode(args['data'],validate=True)
    # Directory creation also runs inside the kernel-enforced workspace boundary.
    p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    # Exclusive creation prevents an existing symlink/hardlink from redirecting writes.
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f: f.write(data)
    print(json.dumps({'path':str(p),'bytes':len(data)}))
elif action=='delete':
    p.unlink()
    print(json.dumps({'deleted':True}))
else: raise ValueError('unknown file operation')
"""

# Landlock restricts opening other tenants' files, but not stat-family metadata
# (`ls -l`, `date -r`, `wc` errors). Every operand and file-carrying option must
# therefore be proven inside the caller's permitted roots before the child starts.
# Directory operands can contain external symlinks: never allow `ls -F` (referent
# classification) or `grep -R` (recursive dereference), even with no explicit path.
_FLAG, _PLAIN, _PATH, _NONE = "flag", "plain", "path", "none"
_SHELL_GRAMMAR: dict[str, dict[str, Any]] = {
    "ls": {"short": {key: _FLAG for key in "aAlnhRrtSdipqUX1"}, "long": {},
           "operand": _PATH, "max_operands": 64},
    "cat": {"short": {key: _FLAG for key in "nbsETAvetu"}, "long": {},
            "operand": _PATH, "max_operands": 64},
    "grep": {"short": {key: _FLAG for key in "inrlLcvwxEFHhsqo"}, "long": {},
             "operand": _PATH, "max_operands": 64},
    "head": {"short": {"n": _PLAIN, "c": _PLAIN, "q": _FLAG, "v": _FLAG, "z": _FLAG},
             "long": {}, "operand": _PATH, "max_operands": 64},
    "tail": {"short": {"n": _PLAIN, "c": _PLAIN, "q": _FLAG, "v": _FLAG, "z": _FLAG},
             "long": {}, "operand": _PATH, "max_operands": 64},
    "wc": {"short": {key: _FLAG for key in "lwcmL"}, "long": {},
           "operand": _PATH, "max_operands": 64},
    "sort": {"short": {"r": _FLAG, "n": _FLAG, "u": _FLAG, "f": _FLAG, "b": _FLAG,
                       "h": _FLAG, "V": _FLAG, "M": _FLAG, "s": _FLAG, "c": _FLAG,
                       "C": _FLAG, "S": _PLAIN, "t": _PLAIN, "k": _PLAIN, "o": _PATH},
             "long": {"--output": _PATH}, "operand": _PATH, "max_operands": 64},
    "pwd": {"short": {}, "long": {}, "operand": _NONE, "max_operands": 0},
    # `date -r/--reference FILE` and `-f/--file FILE` read files, so they stay out.
    "date": {"short": {"u": _FLAG, "R": _FLAG, "d": _PLAIN}, "long": {},
             "operand": _PLAIN, "max_operands": 1},
    "uname": {"short": {key: _FLAG for key in "asnrvmpio"}, "long": {},
              "operand": _NONE, "max_operands": 0},
}
_MAX_ARGV = 65
_MAX_PLAIN_VALUE = 256


def _plain_value(raw: str) -> None:
    if (not raw or len(raw) > _MAX_PLAIN_VALUE or "\x00" in raw
            or raw.startswith("/")):
        raise PermissionError("command option value is not a plain token")


def _command_path(raw: str, workspace: Path, roots: list[Path]) -> None:
    if not raw or len(raw) > 4096 or "\x00" in raw or raw.startswith("-"):
        raise PermissionError("invalid command path argument")
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = workspace / candidate
    try:
        # Symlinked existing components resolve here; a lexical-only check would let
        # a workspace symlink point the child at another tenant's metadata.
        resolved = candidate.resolve(strict=False)
    except (OSError, RuntimeError):
        raise PermissionError("invalid command path argument") from None
    if not any(resolved == root or resolved.is_relative_to(root) for root in roots):
        raise PermissionError("command path argument is outside the permitted roots")


def _shell_operand(raw: str, *, kind: str, workspace: Path, roots: list[Path]) -> None:
    if kind == _PLAIN:
        _plain_value(raw)
    elif kind == _PATH:
        _command_path(raw, workspace, roots)
    else:
        raise PermissionError("this command does not accept operands")


def validate_shell_arguments(argv: list[str], *, workspace: Path,
                            roots: list[Path]) -> None:
    """Fail closed unless every operand and file option stays inside the roots."""
    if not isinstance(argv, list) or not 1 <= len(argv) <= _MAX_ARGV:
        raise PermissionError("invalid command argument list")
    if any(not isinstance(item, str) for item in argv):
        raise PermissionError("command arguments must be strings")
    grammar = _SHELL_GRAMMAR[argv[0]]
    operands: list[str] = []
    index = 1
    while index < len(argv):
        argument = argv[index]
        if argument == "--":
            operands.extend(argv[index + 1:])
            break
        if argument.startswith("--"):
            name, separator, value = argument.partition("=")
            kind = grammar["long"].get(name)
            if kind is None:
                raise PermissionError("command option is not in the allowlist")
            if kind == _FLAG:
                if separator:
                    raise PermissionError("command option does not accept a value")
            else:
                if not separator:
                    index += 1
                    if index >= len(argv):
                        raise PermissionError("command option requires a value")
                    value = argv[index]
                if kind == _PLAIN:
                    _plain_value(value)
                else:
                    _command_path(value, workspace, roots)
        elif argument.startswith("-") and len(argument) > 1:
            position = 1
            while position < len(argument):
                key = argument[position]
                kind = grammar["short"].get(key)
                if kind is None:
                    raise PermissionError("command option is not in the allowlist")
                if kind == _FLAG:
                    position += 1
                    continue
                attached = argument[position + 1:]
                if not attached:
                    index += 1
                    if index >= len(argv):
                        raise PermissionError("command option requires a value")
                    attached = argv[index]
                if kind == _PLAIN:
                    _plain_value(attached)
                else:
                    _command_path(attached, workspace, roots)
                break
        else:
            operands.append(argument)
        index += 1
    if len(operands) > int(grammar["max_operands"]):
        raise PermissionError("too many command operands")
    for operand in operands:
        _shell_operand(operand, kind=str(grammar["operand"]), workspace=workspace,
                       roots=roots)


class BuiltinTools:
    def __init__(self, data_dir: str | Path, repository: AssistantRepository,
                 quotas: QuotaManager) -> None:
        self.data_dir = Path(data_dir).resolve()
        self.repository = repository
        self.workspace_limits = WorkspaceLimits()
        self.executor = LandlockExecutor(quotas, network_mode=lambda: repository.get_network_mode()[0])
        self.commands = {name: str(Path(path).resolve()) for name in _COMMANDS
                         if (path := shutil.which(name)) is not None}

    def _state(self, context: RequestContext):
        state = self.repository.resolve_authority(context.principal, context.actor)
        if (state.binding.assistant_id != context.assistant_id
                or state.binding.revision != context.binding_revision
                or state.effective_revision != context.assistant_revision):
            raise PermissionError("request configuration changed")
        return state

    def _roots(self, context: RequestContext, *, write: bool, temporary: Path | None = None):
        config = self._state(context).config
        workspace, _ = workspace_paths(self.data_dir, context)
        mode = config.sandbox_mode or "workspace-write"
        if write and mode == "read-only":
            raise PermissionError("Assistant sandbox is read-only")
        # Never expose the shared tmp parent, including to other concurrent calls.
        readonly = [workspace] + ([temporary] if temporary is not None else [])
        for raw in config.readable_roots or ():
            path = Path(raw).resolve(strict=True)
            # Registry, auth, memory, fixed artifacts and other tenants are never tool-readable.
            if path == Path("/") or path.is_relative_to(self.data_dir) or self.data_dir.is_relative_to(path):
                raise PermissionError("internal data directories cannot be exposed to tools")
            readonly.append(path)
        writable = [workspace] if write and mode != "read-only" else []
        for raw in config.writable_roots or ():
            path = Path(raw).resolve(strict=True)
            if not path.is_relative_to(workspace):
                raise PermissionError("writable roots must belong to this Principal's workspace")
        return config, workspace, readonly, writable

    @staticmethod
    def _path(raw: Any, workspace: Path, roots: list[Path]) -> Path:
        if not isinstance(raw, str) or not raw or "\x00" in raw:
            raise ValueError("invalid file path")
        path = Path(raw)
        path = (path if path.is_absolute() else workspace / path).resolve()
        if not any(path.is_relative_to(root) for root in roots):
            raise PermissionError("path is outside the allowed roots")
        return path

    async def file_operation(self, context: RequestContext, action: str,
                             path: str, data: bytes = b"") -> Any:
        import base64

        if action not in {"read", "write", "delete"} or not isinstance(data, bytes):
            raise ValueError("invalid file operation")
        self._state(context)
        storage = WorkspaceStorage(self.data_dir, context, self.workspace_limits)
        async with storage.execution() as temporary:
            config, workspace, readonly, writable = self._roots(
                context, write=action != "read", temporary=temporary)
            target = self._path(path, workspace, readonly if action == "read" else writable)
            if action == "write":
                storage.check_write(target, len(data))
            payload = json.dumps({"action": action, "path": str(target),
                                  "data": base64.b64encode(data).decode()}).encode()
            code, out, _ = await complete_owned(self.executor.run(
                [sys.executable, "-I", "-c", _FILE_SCRIPT], assistant_id=context.assistant_id,
                principal_key=context.principal.storage_key(), workspace=workspace,
                readonly_roots=readonly, writable_roots=writable,
                allowed_executables=[sys.executable], quota=config_limits(config),
                reserve_quota=False, workspace_writable=bool(writable), input_data=payload,
            ))
            if code != 0:
                raise PermissionError("isolated file operation failed")
            result = json.loads(out)
            if action == "write":
                result["path"] = str(target.relative_to(workspace))
            return result

    async def shell(self, context: RequestContext, args: dict[str, Any]) -> Any:
        argv = args["argv"]
        if not argv or argv[0] not in self.commands:
            raise PermissionError("command is not in the system allowlist")
        self._state(context)
        storage = WorkspaceStorage(self.data_dir, context, self.workspace_limits)
        async with storage.execution() as temporary:
            config, workspace, readonly, _ = self._roots(context, write=False, temporary=temporary)
            # Metadata queries are not covered by Landlock, so the argv boundary is
            # enforced here; `sort -o` etc. still cannot write (kernel readonly mount).
            validate_shell_arguments(argv, workspace=workspace, roots=readonly)
            code, out, err = await complete_owned(self.executor.run(
                [self.commands[argv[0]], *argv[1:]], assistant_id=context.assistant_id,
                principal_key=context.principal.storage_key(), workspace=workspace,
                readonly_roots=readonly, writable_roots=[],
                allowed_executables=list(self.commands.values()), quota=config_limits(config),
                reserve_quota=False, workspace_writable=False,
            ))
            return {"exit_code": code, "stdout": out.decode(errors="replace")[:32000],
                    "stderr": err.decode(errors="replace")[:4000]}

    async def http_get(self, context: RequestContext, args: dict[str, Any]) -> Any:
        self._state(context)
        async with ControlledHttpClient(
                network_mode=lambda: self.repository.get_network_mode()[0],
                max_response_bytes=32768) as client:
            status, headers, content = await client.request("GET", args["url"])
        return {"status": status, "content_type": headers.get("content-type", ""),
                "text": content.decode("utf-8", errors="replace")}

    async def memory_propose(self, context: RequestContext, args: dict[str, Any]) -> Any:
        self._state(context)
        store = AssistantMemoryStore(self.data_dir, context.assistant_id)
        proposal = await asyncio.to_thread(
            store.propose_memory, principal=context.principal, actor_id=context.actor.storage_key(),
            request_id=context.request_id, content=args["content"],
        )
        return {"proposal_id": proposal, "state": "pending", "searchable": False}

    async def memory_export(self, context: RequestContext, args: dict[str, Any]) -> Any:
        self._state(context)
        return await asyncio.to_thread(
            AssistantMemoryStore(self.data_dir, context.assistant_id).export_own_memory,
            context.principal, context.actor.storage_key(), cursor=args.get("cursor", ""),
        )

    async def memory_forget(self, context: RequestContext, args: dict[str, Any]) -> str:
        self._state(context)
        changed = await asyncio.to_thread(
            AssistantMemoryStore(self.data_dir, context.assistant_id).forget_own_memory,
            context.principal, context.actor.storage_key(), args["item_id"],
        )
        return "已遗忘该条长期记忆或待确认候选" if changed else "条目不存在或不可操作"

    async def render_docx(self, context: RequestContext, args: dict[str, Any]) -> Any:
        self._roots(context, write=True)
        store = FixedArtifactStore(self.data_dir, context.assistant_id,
                                   admin_check=self.repository.is_admin)
        task = await asyncio.to_thread(store.resolve, args["task_type"])
        identity = (task.task_type, task.rule.version_id,
                    task.template.version_id if task.template else None, task.revision)
        if context.fixed_task is not None and identity != context.fixed_task:
            raise PermissionError("document task or activated version changed during the request")
        values = {item["name"]: item["value"] for item in args["values"]}
        if len(values) != len(args["values"]):
            raise ValueError("duplicate template value")
        rendered = await asyncio.to_thread(store.render, task, values)
        path = f"document-{rendered.sha256[:16]}.docx"
        result = await self.file_operation(context, "write", path, rendered.content)
        return {**result, "sha256": rendered.sha256, "rule_version": task.rule.version_id,
                "template_version": task.template.version_id, "format_validated": True}

    def registry(self) -> ToolRegistry:
        def schema(properties, required):
            return {"type": "object", "properties": properties, "required": required,
                    "additionalProperties": False}
        string = {"type": "string"}
        registry = ToolRegistry()
        definitions = [
            ToolDefinition("file_read", "Read a UTF-8 file in the permitted roots (32 KiB maximum).",
                           schema({"path": string}, ["path"]),
                           lambda ctx, a: self.file_operation(ctx, "read", a["path"])),
            ToolDefinition("file_write", "Create a new file in the Principal workspace; no overwrite.",
                           schema({"path": string, "content": string}, ["path", "content"]),
                           lambda ctx, a: self.file_operation(ctx, "write", a["path"],
                                                             a["content"].encode())),
            ToolDefinition("file_delete", "Delete one file in the Principal workspace after owner approval.",
                           schema({"path": string}, ["path"]),
                           lambda ctx, a: self.file_operation(ctx, "delete", a["path"]), high_risk=True),
            ToolDefinition("shell", "Run one allowlisted command read-only; every file argument must "
                           "stay inside this Principal's permitted roots. Available: "
                           + ", ".join(sorted(self.commands)),
                           schema({"argv": {"type": "array", "items": string}}, ["argv"]),
                           self.shell, high_risk=True),
            # A GET query string is an outbound data channel: the model can place
            # file contents into the URL. Egress therefore needs owner approval.
            ToolDefinition("http_get", "Fetch a public HTTP/HTTPS URL through the SSRF-safe client "
                           "after owner approval.", schema({"url": string}, ["url"]),
                           self.http_get, network_access=True, high_risk=True),
            ToolDefinition("memory_propose", "Propose a memory; it stays private and unsearchable until admin approval.",
                           schema({"content": string}, ["content"]), self.memory_propose),
            ToolDefinition("memory_export", "Export this sender's memories from this Principal; "
                           "explicit chat command and owner approval required; private delivery only.",
                           schema({"cursor": string}, []), self.memory_export,
                           high_risk=True, chat_command_only=True),
            ToolDefinition("memory_forget", "Forget one of this sender's source memories; "
                           "explicit chat command and owner approval required.",
                           schema({"item_id": string}, ["item_id"]), self.memory_forget,
                           high_risk=True, chat_command_only=True),
            ToolDefinition("render_docx", "Render an activated fixed DOCX template into a new workspace file.",
                           schema({"task_type": string, "values": {"type": "array", "items": schema(
                               {"name": string, "value": string}, ["name", "value"]) }},
                                  ["task_type", "values"]), self.render_docx),
        ]
        for definition in definitions:
            registry.register(definition)
        return registry
