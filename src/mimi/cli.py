"""Explicit local administration and service entry points; help never starts a bot."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from mimi.admin import CONSOLE_ACTOR, ConsoleAuth, create_admin_app
from mimi.assistant.repository import AssistantRepository
from mimi.audit.trail import AuditTrail
from mimi.sandbox.capabilities import probe_capabilities
from mimi.tools.approvals import ApprovalStore


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(prog="mimi", description="多主体 AI 助手：显式启动、本地管理")
    result.add_argument("--data-dir", type=Path, default=Path("data"), help="运行数据目录（默认 data/）")
    sub = result.add_subparsers(dest="command")
    sub.add_parser("init", help="交互初始化管理员密码，无默认密码，不启动服务")
    sub.add_parser("check", help="只读探测主机沙箱能力，不创建运行数据")
    for name, help_text in (("serve-admin", "只启动本地管理后台"),
                            ("serve", "启动本地管理后台与经认证的 OneBot 反向 WS")):
        service = sub.add_parser(name, help=help_text)
        service.add_argument("--port", type=int, default=8080)
        service.add_argument("--allow-console-origin", action="append", default=None,
                             help="显式允许的额外控制台来源，可重复。取值只能是 null "
                                  "或完整 http(s)://host:port；允许 null 会削弱 CSRF 来源校验，"
                                  "仅用于确认过的本地浏览器环境")
        if name == "serve":
            service.add_argument("--onebot-port", type=int, default=8765)
            service.add_argument("--bot-id", action="append", required=True,
                                 help="允许接入的 Bot ID，可重复")
    return result


def _admin_components(root: Path):
    repository = AssistantRepository(root / "registry.sqlite3")
    audit = AuditTrail(root)
    approvals = ApprovalStore(root / "approvals.sqlite3")
    auth = ConsoleAuth(root / "console.sqlite3")
    return repository, audit, approvals, auth


def _onebot_credentials(bot_ids: list[str]) -> tuple[str | None, dict[str, str] | None]:
    from mimi.onebot.server import OneBotReverseWebSocketServer

    token = os.environ.get("MIMI_ONEBOT_TOKEN")
    raw_tokens = os.environ.get("MIMI_ONEBOT_TOKENS")
    tokens = None
    if raw_tokens is not None:
        if token is not None:
            raise ValueError("MIMI_ONEBOT_TOKEN 与 MIMI_ONEBOT_TOKENS 不能同时设置")

        def unique_keys(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate bot ID")
                result[key] = value
            return result

        try:
            tokens = json.loads(raw_tokens, object_pairs_hook=unique_keys)
        except (ValueError, RecursionError) as exc:
            raise ValueError("MIMI_ONEBOT_TOKENS 必须是无重复键的 JSON 对象") from exc
        if not isinstance(tokens, dict):
            raise ValueError("MIMI_ONEBOT_TOKENS 必须是 bot_id 到独立令牌的 JSON 对象")
    else:
        if not token:
            raise ValueError("必须显式设置环境变量 MIMI_ONEBOT_TOKEN 或 MIMI_ONEBOT_TOKENS")
        if len(token) < 24:
            raise ValueError("MIMI_ONEBOT_TOKEN 至少 24 字符")
        if len(set(bot_ids)) > 1:
            raise ValueError("多个 --bot-id 必须使用 MIMI_ONEBOT_TOKENS 配置独立令牌")
    try:
        # Centralized validation performs no IO and never opens a listener.
        OneBotReverseWebSocketServer(access_token=token, access_tokens=tokens,
                                     allowed_bot_ids=frozenset(bot_ids))
    except ValueError as exc:
        raise ValueError(f"OneBot 环境配置无效 (MIMI_ONEBOT_TOKEN/MIMI_ONEBOT_TOKENS): {exc}") from exc
    return token, tokens


def _console_origins(values: list[str] | None) -> tuple[str, ...]:
    """Validate the explicit extra console origins; the default stays loopback-only.

    `null` is only accepted when the operator names it, because opaque browser origins
    cannot be attributed to a page and therefore weaken CSRF protection.
    """
    allowed: list[str] = []
    for value in values or ():
        if value == "null":
            allowed.append(value)
            continue
        try:
            parsed = urlsplit(value)
            port = parsed.port
        except ValueError as exc:
            raise ValueError(f"无效的控制台来源: {value}") from exc
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username or parsed.password
                or parsed.path or parsed.query or parsed.fragment
                or (port is not None and not 1 <= port <= 65535)):
            raise ValueError(f"控制台来源必须是 null 或完整 http(s)://host:port: {value}")
        allowed.append(f"{parsed.scheme}://{parsed.netloc}")
    return tuple(dict.fromkeys(allowed))


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command is None:
        parser().print_help()
        return 0
    if args.command == "check":
        from dataclasses import asdict
        print(json.dumps(asdict(probe_capabilities()), ensure_ascii=False, indent=2))
        return 0
    try:
        if args.command == "init":
            password = getpass.getpass("管理员密码（12–256 字符）：")
            repeated = getpass.getpass("再次输入：")
            if password != repeated:
                raise ValueError("两次密码不一致")
            repository, audit, _, auth = _admin_components(args.data_dir)
            auth.setup(password)
            repository.set_admin(CONSOLE_ACTOR, enabled=True)
            audit.append_sync(__import__("mimi.models.identity", fromlist=["PrincipalKey"]).PrincipalKey(
                "admin", "console", "private", "console"),
                {"action": "console_initialized", "status": "success", "source": "cli"})
            print("管理员已初始化；服务尚未启动。")
            return 0
        if not 1 <= args.port <= 65535:
            raise ValueError("端口必须在 1–65535 之间")
        # Validate runtime secrets before creating data files or opening listeners.
        if args.command == "serve":
            for name in ("MIMI_MODEL_ENDPOINT", "MIMI_MODEL", "MIMI_API_KEY"):
                if not os.environ.get(name):
                    raise ValueError(f"必须显式设置环境变量 {name}")
            onebot_token, onebot_tokens = _onebot_credentials(args.bot_id)
            if not 1 <= args.onebot_port <= 65535 or args.onebot_port == args.port:
                raise ValueError("OneBot 端口必须有效且不同于管理端口")
        repository, audit, approvals, auth = _admin_components(args.data_dir)
        if args.command == "serve" and not auth.is_configured():
            raise ValueError("请先运行 mimi --data-dir <目录> init 或 serve-admin 初始化管理员")
        application = create_admin_app(repository=repository, audit=audit, approvals=approvals,
                                       auth=auth, data_dir=str(args.data_dir),
                                       allowed_origins=_console_origins(args.allow_console_origin))
        if args.command == "serve":
            from mimi.app import AssistantRuntime
            from mimi.responder import CompatibleResponder

            # The admin app owns approval-maintenance startup; compose it with the bot
            # lifespan instead of replacing it, so maintenance never silently stops.
            admin_lifespan = getattr(application.router, "lifespan_context", None)

            @asynccontextmanager
            async def bot_lifespan(app):
                responder = CompatibleResponder(endpoint=os.environ["MIMI_MODEL_ENDPOINT"],
                                                model=os.environ["MIMI_MODEL"],
                                                api_key=os.environ["MIMI_API_KEY"],
                                                network_mode=lambda: repository.get_network_mode()[0])
                runtime = AssistantRuntime(args.data_dir, responder=responder,
                                           onebot_access_token=onebot_token,
                                           onebot_access_tokens=onebot_tokens,
                                           allowed_bot_ids=frozenset(args.bot_id))
                try:
                    await runtime.onebot.start("127.0.0.1", args.onebot_port)
                    yield
                finally:
                    await runtime.close()
                    await responder.aclose()

            @asynccontextmanager
            async def lifespan(app):
                if admin_lifespan is None:
                    async with bot_lifespan(app):
                        yield
                    return
                async with admin_lifespan(app), bot_lifespan(app):
                    yield
            application.router.lifespan_context = lifespan
        import uvicorn
        # Loopback only; proxies and remote deployment require separate configuration/review.
        uvicorn.run(application, host="127.0.0.1", port=args.port, proxy_headers=False)
        return 0
    except (ValueError, PermissionError, RuntimeError, OSError) as exc:
        print(f"mimi: {exc}", file=sys.stderr)
        return 2
    except (KeyboardInterrupt, asyncio.CancelledError):
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
