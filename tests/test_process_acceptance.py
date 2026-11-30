"""Repeatable acceptance through real CLI processes, HTTP and reverse WebSockets.

Only the model HTTP transport is deterministic; no real credentials, platform or
model endpoint are used. All state and logs belong to pytest's temporary directory.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import io
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import pytest
from docx import Document
from docx.shared import Pt
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed

from mimi.models.identity import PrincipalKey

ROOT = Path(__file__).resolve().parents[1]
BOT = "70001"
OWNER = "10001"
MEMBER = "10002"
OTHER = "10003"
PASSWORD = "temporary-acceptance-password"


def principal(scope="group", peer="80001"):
    return {"channel": "onebot", "bot_id": BOT, "scope": scope, "peer_id": peer}


def allocate_ports():
    sockets = [socket.socket(), socket.socket()]
    try:
        for item in sockets:
            item.bind(("127.0.0.1", 0))
        return tuple(item.getsockname()[1] for item in sockets)
    finally:
        for item in sockets:
            item.close()


async def eventually(read, predicate, description, *, timeout=10):
    deadline = asyncio.get_running_loop().time() + timeout
    last = None
    while asyncio.get_running_loop().time() < deadline:
        last = await read()
        if predicate(last):
            return last
        await asyncio.sleep(0.05)
    raise AssertionError(f"timed out waiting for {description}; last value: {last!r}")


class ServiceProcess:
    def __init__(self, root):
        self.root = root
        self.data = root / "runtime"
        self.port, self.bot_port = allocate_ports()
        self.url = f"http://127.0.0.1:{self.port}"
        self.bot_url = f"ws://127.0.0.1:{self.bot_port}"
        self.bot_token = secrets.token_urlsafe(32)
        self.env = {name: os.environ[name] for name in ("PATH", "LANG", "LC_ALL", "LD_LIBRARY_PATH")
                    if name in os.environ}
        self.env.update({"PYTHONPATH": str(ROOT / "src"), "PYTHONDONTWRITEBYTECODE": "1"})
        self.client = httpx.AsyncClient(base_url=self.url, trust_env=False, timeout=3)
        self.process = None
        self.log_file = None
        self.log_path = None
        self.starts = 0
        self.full = False

    def logs(self):
        return self.log_path.read_text(encoding="utf-8", errors="replace") if self.log_path else ""

    async def start(self, *, full=False):
        assert self.process is None
        self.starts += 1
        self.full = full
        self.log_path = self.root / f"service-{self.starts}.log"
        self.log_file = self.log_path.open("w", encoding="utf-8")
        command = ([sys.executable, str(ROOT / "tests/support/process_server.py")] if full
                   else [sys.executable, "-m", "mimi.cli"])
        command += ["--data-dir", str(self.data), "serve" if full else "serve-admin",
                    "--port", str(self.port)]
        env = self.env.copy()
        if full:
            command += ["--onebot-port", str(self.bot_port), "--bot-id", BOT]
            env.update({"MIMI_MODEL_ENDPOINT": "https://model.invalid/v1",
                        "MIMI_MODEL": "acceptance-model",
                        "MIMI_API_KEY": "acceptance-only-not-a-real-key",
                        "MIMI_ONEBOT_TOKEN": self.bot_token})
        self.process = subprocess.Popen(command, cwd=self.root, env=env,
                                        stdout=self.log_file, stderr=subprocess.STDOUT,
                                        start_new_session=True)

        async def ready():
            assert self.process.poll() is None, self.logs()
            try:
                response = await self.client.get("/api/status")
                return response.status_code == 200
            except httpx.TransportError:
                return False
        try:
            await eventually(ready, bool, "CLI readiness")
        except Exception as exc:
            await self.stop(check=False)
            raise AssertionError(self.logs()) from exc

    async def request(self, method, path, *, expected=200, **kwargs):
        response = await self.client.request(method, path, **kwargs)
        assert response.status_code == expected, (method, path, response.status_code, response.text,
                                                  self.logs())
        return response.json() if response.content else None

    async def confirmed(self, path, body):
        response = await self.request("PUT", path, expected=409, json=body)
        assert response["detail"] == "permission_expansion_requires_confirmation"
        assert response["diff"]
        return await self.request("PUT", path, json={**body, "challenge_id": response["challenge_id"]})

    async def initialize(self):
        await self.request("POST", "/api/setup", expected=201, json={"password": PASSWORD})
        await self.login()

    async def login(self):
        session = await self.request("POST", "/api/login", json={"password": PASSWORD})
        self.client.headers["Authorization"] = "Bearer " + session["token"]
        self.client.headers["Origin"] = self.url

    async def bind(self, target, identity):
        state = await self.request("GET", "/api/bindings/state", params=identity)
        return await self.confirmed("/api/bindings", {**identity, "assistant_id": target,
                                                     "expected_revision": state["revision"]})

    async def audit(self, identity):
        path = "/api/audit/" + "/".join(identity[key] for key in
                                       ("channel", "bot_id", "scope", "peer_id"))
        result = await self.request("GET", path)
        assert result["verified"] is True
        return [record["event"] for record in result["events"]]

    async def history(self, target, identity):
        return await self.request("GET", f"/api/sessions/{target}/main/export", params=identity)

    async def stop(self, *, check=True):
        process = self.process
        if process is None:
            return
        log_file = self.log_file
        try:
            try:
                if process.poll() is None:
                    process.terminate()
                code = await asyncio.to_thread(process.wait, 10)
            except BaseException as exc:
                # Cancellation must not forget a live child. Force cleanup synchronously
                # here so a second cancellation cannot interrupt reaping after SIGKILL.
                if process.poll() is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                process.wait(timeout=5)
                if isinstance(exc, subprocess.TimeoutExpired):
                    raise AssertionError("CLI failed to stop within 10 seconds\n" + self.logs()) from exc
                raise
        finally:
            if process.poll() is not None:
                if self.process is process:
                    self.process = None
                log_file.close()
        if check:
            # Uvicorn may re-raise the captured SIGTERM after successful lifespan cleanup.
            assert code in (0, -signal.SIGTERM), self.logs()
            assert "Application shutdown complete." in self.logs(), self.logs()
            if self.full:
                assert "acceptance:model_closed" in self.logs(), self.logs()
            for marker in ("Traceback", "Task was destroyed", "never awaited", "ERROR:"):
                assert marker not in self.logs(), self.logs()
            for port in (self.port, self.bot_port):
                with socket.socket() as listener:
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    listener.bind(("127.0.0.1", port))

    async def close(self):
        try:
            await self.stop(check=False)
        finally:
            await self.client.aclose()


@pytest.fixture
async def service(tmp_path):
    instance = ServiceProcess(tmp_path)
    try:
        yield instance
    finally:
        await instance.close()


class BotPeer:
    def __init__(self, websocket):
        self.websocket = websocket
        self.outgoing = asyncio.Queue()
        self.sequence = 0
        self.messages = []
        self.auto_echo = True
        self.reader = asyncio.create_task(self.receive())

    async def receive(self):
        try:
            async for raw in self.websocket:
                request = json.loads(raw)
                assert request["action"] in {"send_group_msg", "send_private_msg"}
                self.sequence += 1
                message_id = f"sent-{id(self)}-{self.sequence}"
                if self.auto_echo:
                    await self.websocket.send(json.dumps({"echo": request["echo"], "status": "ok",
                        "retcode": 0, "data": {"message_id": message_id}}))
                item = {**request, "message_id": message_id}
                self.messages.append(item)
                await self.outgoing.put(item)
        except ConnectionClosed:
            return

    async def send(self, text, *, scope="group", peer="80001", actor=MEMBER):
        event = {"self_id": BOT, "post_type": "message", "message_type": scope,
                 "user_id": actor if scope == "group" else peer,
                 "message_id": secrets.token_hex(12), "message": text}
        if scope == "group":
            event["group_id"] = peer
        await self.websocket.send(json.dumps(event))

    async def next(self, *, scope="group", peer="80001"):
        item = await asyncio.wait_for(self.outgoing.get(), 10)
        assert item["action"] == ("send_group_msg" if scope == "group" else "send_private_msg"), item
        assert str(item["params"]["group_id" if scope == "group" else "user_id"]) == peer, item
        return item

    async def turn(self, text, *, scope="group", peer="80001", actor=MEMBER):
        await self.send(text, scope=scope, peer=peer, actor=actor)
        return message_text(await self.next(scope=scope, peer=peer))

    async def close(self):
        try:
            await self.websocket.close()
        finally:
            await asyncio.wait_for(self.reader, 5)


def message_text(item):
    return "".join(part["data"]["text"] for part in item["params"]["message"])


@asynccontextmanager
async def bot_peer(service, *, token=None):
    kwargs = {"additional_headers": {"Authorization": "Bearer " + (token or service.bot_token),
              "X-Self-ID": BOT, "X-Client-Role": "Universal"}, "open_timeout": 5}
    # websockets 15 adds proxy discovery; earlier supported versions have no such option.
    if "proxy" in inspect.signature(connect).parameters:
        kwargs["proxy"] = None
    websocket = await connect(service.bot_url, **kwargs)
    peer = BotPeer(websocket)
    try:
        yield peer
    finally:
        await peer.close()


async def create_assistant(service, name, tools=()):
    result = await service.request("POST", "/api/assistants", expected=201,
        json={"name": name, "config": {"system_prompt": name, "tools": list(tools)}})
    return result["assistant_id"]


async def test_admin_cli_authentication_and_restart(service):
    await service.start()
    assert await service.request("GET", "/api/status") == {"configured": False}
    await service.request("GET", "/api/assistants", expected=401)
    await service.request("POST", "/api/setup", expected=403,
                          headers={"Origin": "https://untrusted.invalid"},
                          json={"password": PASSWORD})
    await service.initialize()
    await service.request("POST", "/api/setup", expected=409, json={"password": PASSWORD})
    target = await create_assistant(service, "persisted-admin")
    await service.stop()
    await service.start()
    assert await service.request("GET", "/api/status") == {"configured": True}
    await service.login()
    assert (await service.request("GET", f"/api/assistants/{target}"))["name"] == "persisted-admin"
    response = await service.client.get("/")
    assert response.status_code == 200 and "mimi" in response.text.lower()
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-frame-options"] == "DENY"
    await service.request("POST", "/api/logout", expected=204)
    await service.request("GET", "/api/assistants", expected=401)
    await service.stop()


async def test_full_cli_business_flow_reconnect_and_inflight_shutdown(service):
    await service.start()
    await service.initialize()
    first = await create_assistant(service, "persona-A", ("memory_propose", "shell", "render_docx"))
    second = await create_assistant(service, "persona-B")
    for target, identity in ((first, principal()), (first, principal(peer="80002")),
                              (first, principal("private", MEMBER)),
                              (second, principal(peer="80003"))):
        await service.bind(target, identity)
    await service.confirmed("/api/owners", {"principal": principal(),
        "actor": {"channel": "onebot", "actor_id": OWNER}, "enabled": True})

    # Fixed artifacts must be staged and explicitly activated through actual HTTP uploads.
    rule_path = f"/api/rules/{first}/report"
    rule = await service.request("POST", rule_path + "/rule", expected=201,
        json={"text": "固定验收规则", "source": "process acceptance", "required_headings": ["验收报告"]})
    template = Document()
    template.add_heading("验收报告", level=1)
    template.add_paragraph("{{title}}")
    template.add_table(1, 1).cell(0, 0).text = "{{body}}"
    template.styles["Normal"].font.size = Pt(11)
    content = io.BytesIO()
    template.save(content)
    staged = await service.request("POST", rule_path + "/template", expected=201,
                                    content=content.getvalue())
    activation = {"rule_id": rule["version_id"], "template_id": staged["version_id"],
                  "expected_revision": 0, "confirmed_hashes": {}}
    await service.request("POST", rule_path + "/activate", expected=409, json=activation)
    activation["confirmed_hashes"] = {rule["version_id"]: rule["sha256"],
                                      staged["version_id"]: staged["sha256"]}
    await service.request("POST", rule_path + "/activate", json=activation)
    await service.stop()
    await service.start(full=True)

    # Authentication is still enforced by the actual WebSocket server.
    async with bot_peer(service, token="invalid-test-token") as rejected:
        await asyncio.wait_for(rejected.reader, 5)
        assert rejected.websocket.close_code == 1008

    async with bot_peer(service) as bot:
        first_reply = json.loads(await bot.turn("group-one-marker"))
        assert first_reply["system"] == "persona-A"
        group_two = json.loads(await bot.turn("group-two-marker", peer="80002"))
        assert group_two["users"] == ["group-two-marker"]
        private = json.loads(await bot.turn("private-marker", scope="private", peer=MEMBER))
        assert private["users"] == ["private-marker"]
        different = json.loads(await bot.turn("assistant-b-marker", peer="80003"))
        assert different["system"] == "persona-B" and different["tools"] == []
        again = json.loads(await bot.turn("same-principal"))
        assert again["users"] == ["group-one-marker", "same-principal"]

        await bot.turn("smoke:propose:shared-memory-marker")
        proposals = await service.request("GET", f"/api/memory/{first}/proposals")
        assert len(proposals) == 1
        proposal_id = proposals[0]["proposal_id"]
        assert await service.request("GET", f"/api/memory/{first}") == []
        await service.request("POST", f"/api/memory/{first}/proposals/{proposal_id}/decision",
                              json={"accept": True})
        shared = json.loads(await bot.turn("shared-memory-marker", peer="80002"))
        assert shared["memories"][0][0]["content"] == "shared-memory-marker"
        shared_private = json.loads(await bot.turn("shared-memory-marker", scope="private", peer=MEMBER))
        assert shared_private["memories"][0][0]["content"] == "shared-memory-marker"
        assert shared_private["users"] == ["private-marker", "shared-memory-marker"]
        isolated = json.loads(await bot.turn("shared-memory-marker", peer="80003"))
        assert isolated["memories"] == []

        policy = await service.request("GET", "/api/policies/personal",
                                       params={"channel": "onebot", "actor_id": MEMBER})
        await service.request("PUT", "/api/policies/personal", json={"channel": "onebot",
            "actor_id": MEMBER, "denied_tools": ["shell"], "expected_revision": policy["revision"]})
        restricted = json.loads(await bot.turn("restricted-schema"))
        assert "shell" not in restricted["tools"]
        assert await bot.turn("smoke:shell") == "暂无权限"
        assert await service.request("GET", "/api/approvals") == []
        unaffected = json.loads(await bot.turn("unrestricted-schema", actor=OTHER))
        assert "shell" in unaffected["tools"]

        await bot.send("smoke:shell", actor=OTHER)
        card = await bot.next(scope="private", peer=OWNER)
        assert "shell" in message_text(card)
        assert "等待所有者审批" in message_text(await bot.next())
        pending = await service.request("GET", "/api/approvals", params={"state": "pending"})
        assert len(pending) == 1
        assert not any(event["action"] == "approved_tool_execution" and event.get("tool") == "shell"
                       for event in await service.audit(principal()))
        command = f"[CQ:reply,id={card['message_id']}] /同意"
        await bot.send(command, scope="private", peer=OWNER)
        executed = json.loads(message_text(await bot.next()))
        assert executed["exit_code"] == 0 and executed["stdout"].strip()
        await bot.next(scope="private", peer=OWNER)

        async def shell_executions():
            return [event for event in await service.audit(principal())
                    if event["action"] == "approved_tool_execution" and event.get("tool") == "shell"]
        await eventually(shell_executions, lambda events: len(events) == 1, "one shell execution")
        await bot.send(command, scope="private", peer=OWNER)
        await bot.next(scope="private", peer=OWNER)
        # A following round trip ensures the replay handler has finished; no timed negative assertion.
        assert json.loads(await bot.turn("after-approval-replay"))["system"] == "persona-A"
        assert len(await shell_executions()) == 1

        document_reply = await bot.turn("/文档 report smoke:document", actor=OTHER)
        assert document_reply.startswith("文档已生成并通过模板结构校验：document-")
        assert rule["version_id"] in document_reply and staged["version_id"] in document_reply
        filename = document_reply.splitlines()[0].split("：", 1)[1]
        assert Path(filename).name == filename
        digest = hashlib.sha256(PrincipalKey(**principal()).storage_key().encode()).hexdigest()
        artifact = service.data / "workspaces" / first / digest / "workspace" / filename
        assert list(service.data.glob("workspaces/*/*/workspace/document-*.docx")) == [artifact]
        content_hash = hashlib.sha256(artifact.read_bytes()).hexdigest()
        assert filename == f"document-{content_hash[:16]}.docx"
        rendered = Document(artifact)
        assert [item.text for item in rendered.paragraphs] == ["验收报告", "进程验收"]
        assert rendered.tables[0].cell(0, 0).text == "独立进程生成的正文"
        assert rendered.styles["Normal"].font.size.pt == 11
        active = await service.request("GET", rule_path + "/active")
        assert active["rule"]["sha256"] == rule["sha256"]
        assert active["template"]["sha256"] == staged["sha256"]

    # Reconnect with a new physical socket while keeping the same Principal's history.
    async with bot_peer(service) as bot:
        reconnected = json.loads(await bot.turn("after-reconnect"))
        assert "group-one-marker" in reconnected["users"]
        await eventually(lambda: service.history(first, principal()),
                         lambda history: "after-reconnect" in json.dumps(history), "history commit")
        await bot.send("smoke:block")
        async def log_snapshot():
            return service.logs()
        await eventually(log_snapshot, lambda log: "acceptance:model_blocked" in log,
                         "in-flight model request")
        await service.stop()
        await asyncio.wait_for(bot.reader, 5)
        assert bot.websocket.close_code in (1000, 1001)

    await service.start(full=True)
    await service.login()
    active = await service.request("GET", rule_path + "/active")
    assert active["rule"]["version_id"] == rule["version_id"]
    history = await service.history(first, principal())
    assert "after-reconnect" in json.dumps(history) and "smoke:block" not in json.dumps(history)
    async with bot_peer(service) as bot:
        restarted = json.loads(await bot.turn("after-service-restart"))
        assert "after-reconnect" in restarted["users"] and "smoke:block" not in restarted["users"]
    quota = await service.request("GET", f"/api/quota/{first}", params=principal())
    assert quota["concurrent_active"] == 0
    assert all(not list(path.iterdir()) for path in service.data.rglob("tmp"))
    assert any(event["action"] == "document_rendered" for event in await service.audit(principal()))
    await service.stop()


async def test_cli_shutdown_while_delivery_echo_is_pending(service):
    await service.start()
    await service.initialize()
    target = await create_assistant(service, "echo-shutdown")
    await service.bind(target, principal())
    await service.stop()
    await service.start(full=True)
    async with bot_peer(service) as bot:
        bot.auto_echo = False
        reply = json.loads(await bot.turn("unacknowledged-message"))
        assert reply["system"] == "echo-shutdown"
        # The response exists on the wire, but history cannot commit without the API echo.
        assert "unacknowledged-message" not in json.dumps(await service.history(target, principal()))
        await service.stop()
        await asyncio.wait_for(bot.reader, 5)
        assert bot.websocket.close_code in (1000, 1001)
    await service.start(full=True)
    await service.login()
    assert "unacknowledged-message" not in json.dumps(await service.history(target, principal()))
    async with bot_peer(service) as bot:
        assert json.loads(await bot.turn("acknowledged-after-restart"))["system"] == "echo-shutdown"
        await eventually(lambda: service.history(target, principal()),
                         lambda history: "acknowledged-after-restart" in json.dumps(history),
                         "successful post-restart history commit")
    await service.stop()


async def test_process_cleanup_survives_cancellation(service, monkeypatch):
    service.log_path = service.root / "cancel-cleanup.log"
    service.log_file = service.log_path.open("w", encoding="utf-8")
    process = subprocess.Popen([sys.executable, "-c",
        "import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);"
        "print('cleanup-ready',flush=True);time.sleep(30)"],
        cwd=service.root, env=service.env, stdout=service.log_file,
        stderr=subprocess.STDOUT, start_new_session=True)
    service.process = process
    terminated = asyncio.Event()
    terminate = process.terminate

    def marked_terminate():
        terminate()
        terminated.set()
    monkeypatch.setattr(process, "terminate", marked_terminate)
    stopping = None
    try:
        async def log_snapshot():
            return service.logs()
        await eventually(log_snapshot, lambda log: "cleanup-ready" in log, "signal handler readiness")
        stopping = asyncio.create_task(service.stop())
        await asyncio.wait_for(terminated.wait(), 5)
        stopping.cancel()
        with pytest.raises(asyncio.CancelledError):
            await stopping
        assert process.poll() is not None, "cancelled stop leaked its child process"
        assert service.process is None
        assert service.log_file.closed
    finally:
        # Keep the regression itself leak-free even when run against the broken helper.
        if stopping is not None and not stopping.done():
            stopping.cancel()
            try:
                await stopping
            except asyncio.CancelledError:
                pass
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        await asyncio.to_thread(process.wait, 5)


async def test_cli_process_rejects_missing_credentials_before_creating_data(tmp_path):
    data = tmp_path / "must-not-exist"
    env = {"PATH": os.environ["PATH"], "PYTHONPATH": str(ROOT / "src"),
           "PYTHONDONTWRITEBYTECODE": "1"}
    process = await asyncio.create_subprocess_exec(sys.executable, "-m", "mimi.cli",
        "--data-dir", str(data), "serve", "--bot-id", BOT, cwd=tmp_path, env=env,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(), 5)
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
    assert process.returncode == 2, (stdout, stderr)
    assert b"MIMI_MODEL_ENDPOINT" in stderr
    assert not data.exists()
