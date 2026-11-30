"""Loopback admin API. Every permission expansion needs the same admin's confirmation."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
from contextlib import asynccontextmanager, suppress
from dataclasses import asdict, fields
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from mimi.admin.auth import AuthError, ConsoleAuth
from mimi.assistant.models import AssistantConfig
from mimi.assistant.repository import AssistantRepository
from mimi.audit.trail import AuditTrail
from mimi.memory.store import AssistantMemoryStore, SessionSnapshot
from mimi.models.identity import Actor, PrincipalKey
from mimi.policy.models import GroupPolicy, PersonalPolicy
from mimi.rules import FixedArtifactStore
from mimi.sandbox.quota import QuotaManager, config_limits
from mimi.tools.approvals import ApprovalStore

CONSOLE_ACTOR = Actor("admin", "console")


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _assistant_payload(assistant) -> dict[str, Any]:
    return {"assistant_id": assistant.assistant_id, "name": assistant.name,
            "revision": assistant.revision, "active": assistant.active,
            "config": asdict(assistant.config)}


def _config_diff(before: AssistantConfig, after: AssistantConfig) -> list[str]:
    changes = []
    for field in fields(AssistantConfig):
        old, new = getattr(before, field.name), getattr(after, field.name)
        if old != new:
            changes.append(field.name)
    return changes


def _expands_tools(old: tuple[str, ...] | None, new: tuple[str, ...] | None) -> bool:
    return not set(new or ()) <= set(old or ())


def _quota_expands(old: int | None, new: int | None) -> bool:
    return new is not None and (old is None or new > old)


def _assistant_expands(before: AssistantConfig, after: AssistantConfig) -> bool:
    if before.parent_id != after.parent_id:
        return True
    if _expands_tools(before.tools, after.tools):
        return True
    for name in ("readable_roots", "writable_roots"):
        if not set(getattr(after, name) or ()) <= set(getattr(before, name) or ()):
            return True
    rank = {"read-only": 0, "workspace-write": 1, "danger-full-access": 2}
    if rank[after.sandbox_mode or "workspace-write"] > rank[before.sandbox_mode or "workspace-write"]:
        return True
    old_limits, new_limits = config_limits(before), config_limits(after)
    return any(getattr(new_limits, name) > getattr(old_limits, name)
               for name in ("max_runtime_seconds", "max_memory_bytes", "max_concurrent", "daily_calls"))


def _group_expands(before: GroupPolicy, after: GroupPolicy) -> bool:
    old_tools = None if before.allowed_tools is None else set(before.allowed_tools)
    new_tools = None if after.allowed_tools is None else set(after.allowed_tools)
    if new_tools is None and old_tools is not None:
        return True
    if new_tools is not None and old_tools is not None and not new_tools <= old_tools:
        return True
    return (not before.chat_enabled and after.chat_enabled) or (before.muted and not after.muted)


def _personal_expands(before: PersonalPolicy, after: PersonalPolicy) -> bool:
    # A blanket tool ban cannot widen the tool surface: only relaxing it can.
    if after.tools_banned:
        return before.chat_banned and not after.chat_banned
    return (bool(before.denied_tools - set(after.denied_tools))
            or (before.chat_banned and not after.chat_banned)
            or (before.tools_banned and not after.tools_banned))


def _principal(body: Any) -> PrincipalKey:
    if not isinstance(body, dict):
        raise HTTPException(422, "principal must be an object")
    try:
        return PrincipalKey(body["channel"], body["bot_id"], body["scope"], body["peer_id"])
    except (KeyError, ValueError, TypeError) as exc:
        raise HTTPException(422, "invalid principal identity") from exc


def _actor(body: Any) -> Actor:
    if not isinstance(body, dict):
        raise HTTPException(422, "actor must be an object")
    try:
        return Actor(body["channel"], body["actor_id"])
    except (KeyError, ValueError, TypeError) as exc:
        raise HTTPException(422, "invalid actor identity") from exc


def _config(body: Any) -> AssistantConfig:
    if not isinstance(body, dict):
        raise HTTPException(422, "config must be an object")
    normalized = dict(body)
    for name in ("tools", "readable_roots", "writable_roots"):
        if normalized.get(name) is not None:
            if not isinstance(normalized[name], list):
                raise HTTPException(422, f"{name} must be an array")
            normalized[name] = tuple(normalized[name])
    try:
        return AssistantConfig(**normalized)
    except (TypeError, ValueError) as exc:
        raise HTTPException(422, f"invalid assistant config: {exc}") from exc


def create_admin_app(*, repository: AssistantRepository, audit: AuditTrail,
                     approvals: ApprovalStore, auth: ConsoleAuth,
                     data_dir: str, allowed_origins: tuple[str, ...] = ()) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app):
        await approvals.maintain(audit)
        maintenance = asyncio.create_task(approvals.maintenance_loop(audit),
                                          name="approval-maintenance")
        try:
            yield
        finally:
            maintenance.cancel()
            with suppress(asyncio.CancelledError):
                await maintenance

    app = FastAPI(title="mimi admin", docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=lifespan)
    app.add_middleware(TrustedHostMiddleware,
                       allowed_hosts=["127.0.0.1", "localhost", "[::1]", "testserver"])

    def trusted_origin(origin: str, request: Request) -> bool:
        if origin in allowed_origins:
            return True
        try:
            parsed = urlsplit(origin)
            target = urlsplit(str(request.url))
            if (parsed.scheme not in {"http", "https"} or parsed.username or parsed.password
                    or parsed.path or parsed.query or parsed.fragment):
                return False
            local = parsed.hostname == "localhost" or ipaddress.ip_address(parsed.hostname).is_loopback
            def authority(url):
                return url.scheme, url.hostname, url.port or (443 if url.scheme == "https" else 80)
            return local and authority(parsed) == authority(target)
        except (ValueError, TypeError):
            return False

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        origin = request.headers.get("origin")
        if origin is not None and not trusted_origin(origin, request):
            return JSONResponse(status_code=403, content={"detail": "untrusted console origin"})
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        return response

    @app.exception_handler(PermissionError)
    async def permission_error(request: Request, exc: PermissionError):
        return JSONResponse(status_code=409, content={"detail": "operation is no longer authorized"})

    @app.exception_handler(ValueError)
    async def invalid_value(request: Request, exc: ValueError):
        return JSONResponse(status_code=422, content={"detail": "invalid request value"})

    @app.exception_handler(KeyError)
    async def missing_value(request: Request, exc: KeyError):
        return JSONResponse(status_code=404, content={"detail": "requested item not found"})

    @app.exception_handler(TypeError)
    async def invalid_types(request: Request, exc: TypeError):
        return JSONResponse(status_code=422, content={"detail": "invalid request value type"})

    @app.exception_handler(RuntimeError)
    @app.exception_handler(TimeoutError)
    async def state_conflict(request: Request, exc: Exception):
        return JSONResponse(status_code=409, content={"detail": "request expired or state changed"})

    @app.get("/", response_class=HTMLResponse)
    def console_page():
        return HTMLResponse(Path(__file__).with_name("console.html").read_text(encoding="utf-8"))

    def principal_from_token(request: Request) -> str:
        header = request.headers.get("authorization", "")
        token = header[7:].strip() if header.lower().startswith("bearer ") else None
        if not auth.authenticate(token):
            raise HTTPException(401, "console authentication required")
        return token  # type: ignore[return-value]

    def require(token: str = Depends(principal_from_token)) -> str:
        return token

    def append(action: str, status: str, **extra: Any) -> None:
        event = {"action": action, "actor": CONSOLE_ACTOR.storage_key(), "status": status,
                 "source": "admin_api", **extra}
        audit.append_sync(PrincipalKey("admin", "console", "private", "console"), event)

    def append_target(principal: PrincipalKey, action: str, **extra: Any) -> None:
        # The affected Principal's own chain must show who changed its authority.
        event = {"action": action, "actor": CONSOLE_ACTOR.storage_key(), "status": "success",
                 "source": "admin_api", "target_principal": principal.storage_key(), **extra}
        audit.append_sync(principal, event)

    @app.get("/api/status")
    def status() -> dict[str, Any]:
        return {"configured": auth.is_configured()}

    @app.post("/api/setup", status_code=201)
    def setup(body: dict[str, Any]) -> dict[str, Any]:
        try:
            auth.setup(str(body.get("password", "")))
        except AuthError as exc:
            raise HTTPException(409, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        repository.set_admin(CONSOLE_ACTOR, enabled=True)
        append("console_initialized", "success")
        return {"configured": True}

    @app.post("/api/login")
    def login(request: Request, body: dict[str, Any]) -> dict[str, Any]:
        client = request.client.host if request.client else "local"
        try:
            session = auth.login(str(body.get("password", "")), client=client)
        except AuthError as exc:
            raise HTTPException(401, str(exc)) from exc
        append("console_login", "success")
        return {"token": session.token, "expires_at": session.expires_at}

    @app.post("/api/logout", status_code=204)
    def logout(token: str = Depends(require)) -> None:
        auth.revoke(token)
        append("console_logout", "success")

    @app.post("/api/password", status_code=204)
    def change_password(body: dict[str, Any], token: str = Depends(require)) -> None:
        if not isinstance(body.get("current"), str) or not isinstance(body.get("new"), str):
            raise HTTPException(422, "current and new passwords must be text")
        try:
            auth.change_password(token, body["current"], body["new"])
        except AuthError as exc:
            raise HTTPException(401, "current password is incorrect") from exc
        append("console_password_changed", "success")

    @app.get("/api/assistants")
    def list_assistants(_: str = Depends(require)) -> list[dict[str, Any]]:
        return [_assistant_payload(item) for item in repository.list_assistants()]

    @app.post("/api/assistants", status_code=201)
    def create_assistant(body: dict[str, Any], _: str = Depends(require)) -> dict[str, Any]:
        try:
            assistant = repository.create_assistant(body.get("name", ""),
                                                    _config(body.get("config", {})))
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(422, "parent assistant is unavailable") from exc
        append("assistant_created", "success", assistant_id=assistant.assistant_id)
        return _assistant_payload(assistant)

    def _challenge(kind: str, change: dict[str, Any], before: Any,
                   diff: dict[str, Any]) -> JSONResponse:
        before_hash = _digest(before)
        challenge_id = repository.create_permission_challenge(
            CONSOLE_ACTOR, {"kind": kind, "before_hash": before_hash, "change_hash": _digest(change)},
            before_hash=before_hash,
        )
        append("permission_expansion_challenge_created", "pending", result_code=kind)
        return JSONResponse(status_code=409, content={
            "detail": "permission_expansion_requires_confirmation",
            "challenge_id": challenge_id, "diff": diff,
        })

    def _consume(kind: str, change: dict[str, Any], before: Any,
                 challenge_id: Any) -> None:
        if not isinstance(challenge_id, str) or not challenge_id:
            raise HTTPException(422, "challenge_id is required for a permission expansion")
        payload = repository.consume_permission_challenge(CONSOLE_ACTOR, challenge_id)
        # JSON round-trips tuples to lists; compare canonical encodings, not Python types.
        if (payload.get("kind") != kind or payload.get("change_hash") != _digest(change)
                or payload.get("before_hash") != _digest(before)):
            raise HTTPException(409, "permission challenge does not match the current change")

    @app.get("/api/assistants/{assistant_id}")
    def get_assistant(assistant_id: str, _: str = Depends(require)) -> dict[str, Any]:
        try:
            return _assistant_payload(repository.get_active_assistant(assistant_id))
        except KeyError as exc:
            raise HTTPException(404, "assistant not found") from exc

    @app.put("/api/assistants/{assistant_id}")
    def update_assistant(assistant_id: str, body: dict[str, Any],
                         _: str = Depends(require)) -> dict[str, Any]:
        try:
            current = repository.get_active_assistant(assistant_id)
        except KeyError as exc:
            raise HTTPException(404, "assistant not found") from exc
        if "config" not in body:
            raise HTTPException(422, "config is required for an assistant replacement")
        name = body.get("name")
        if not isinstance(name, str) or not name.strip():
            raise HTTPException(422, "name must be non-empty text")
        config = _config(body["config"])
        change = {"assistant_id": assistant_id, "name": name,
                  "config": asdict(config), "expected_revision": body.get("expected_revision")}
        fingerprint = repository.configuration_fingerprint()
        try:
            affected = []
            # Clearing an override can widen a child; parent changes can widen descendants.
            affected_ids = {assistant_id, *repository.active_descendants(assistant_id)}
            for item in repository.list_assistants():
                if item.assistant_id not in affected_ids:
                    continue
                before = repository.resolve_config(item.assistant_id)
                after = repository.resolve_config(item.assistant_id, proposed=(assistant_id, config))
                if _assistant_expands(before, after):
                    affected.append({"assistant_id": item.assistant_id,
                                     "before": asdict(before), "after": asdict(after)})
        except (KeyError, ValueError) as exc:
            raise HTTPException(422, "invalid assistant inheritance") from exc
        before_state = {"config": asdict(current.config), "fingerprint": fingerprint}
        if affected:
            if body.get("challenge_id") is None:
                return _challenge("assistant_update", change, before_state,
                                  {"kind": "assistant_update", "affected": affected})
            _consume("assistant_update", change, before_state, body.get("challenge_id"))
        try:
            assistant = repository.update_assistant(
                assistant_id, name=change["name"], config=config,
                expected_revision=body.get("expected_revision"),
                expected_configuration_fingerprint=fingerprint,
            )
        except (RuntimeError, ValueError, KeyError) as exc:
            raise HTTPException(409, str(exc)) from exc
        append("assistant_updated", "success", assistant_id=assistant_id)
        return _assistant_payload(assistant)

    @app.delete("/api/assistants/{assistant_id}", status_code=204)
    def deactivate_assistant(assistant_id: str, body: dict[str, Any],
                             _: str = Depends(require)) -> None:
        try:
            repository.deactivate_assistant(assistant_id, expected_revision=body.get("expected_revision"))
        except (RuntimeError, ValueError, KeyError) as exc:
            raise HTTPException(409, str(exc)) from exc
        append("assistant_deactivated", "success", assistant_id=assistant_id)

    @app.get("/api/bindings")
    def list_bindings(assistant_id: str | None = None, _: str = Depends(require)) -> list[dict[str, Any]]:
        return [{"principal": [item.principal.channel, item.principal.bot_id,
                               item.principal.scope, item.principal.peer_id],
                 "assistant_id": item.assistant_id, "revision": item.revision}
                for item in repository.list_bindings(assistant_id=assistant_id)]

    @app.get("/api/bindings/state")
    def get_binding_state(channel: str, bot_id: str, scope: str, peer_id: str,
                          _: str = Depends(require)) -> dict[str, Any]:
        principal = _principal({"channel": channel, "bot_id": bot_id, "scope": scope, "peer_id": peer_id})
        current, revision = repository.get_binding_state(principal)
        return {"assistant_id": current.assistant_id if current else None, "revision": revision}

    @app.put("/api/bindings")
    def put_binding(body: dict[str, Any], _: str = Depends(require)) -> dict[str, Any]:
        principal = _principal(body)
        target = body.get("assistant_id")
        if not isinstance(target, str):
            raise HTTPException(422, "assistant_id must be text")
        current, revision = repository.get_binding_state(principal)
        if type(body.get("expected_revision")) is not int or body["expected_revision"] != revision:
            raise HTTPException(409, "binding revision conflict")
        fingerprint = repository.configuration_fingerprint()
        after = repository.resolve_config(target)
        # A new Assistant also grants access to a distinct shared-memory data domain.
        # Every new or changed route therefore needs the same explicit confirmation.
        change = {"principal": principal.storage_key(), "assistant_id": target,
                  "expected_revision": revision}
        before = {"assistant_id": current.assistant_id if current else None,
                  "revision": revision, "configuration_fingerprint": fingerprint}
        if current is None or current.assistant_id != target:
            old_config = asdict(repository.resolve_config(current.assistant_id)) if current else None
            if body.get("challenge_id") is None:
                return _challenge("binding_update", change, before,
                                  {"before": {**before, "config": old_config},
                                   "after": {"assistant_id": target, "config": asdict(after)}})
            _consume("binding_update", change, before, body["challenge_id"])
        binding = repository.bind(
            principal, target, expected_revision=revision,
            expected_configuration_fingerprint=fingerprint,
        )
        append("binding_updated", "success", assistant_id=binding.assistant_id)
        append_target(principal, "binding_updated", assistant_id=binding.assistant_id,
                      revision=binding.revision)
        return {"revision": binding.revision}

    @app.delete("/api/bindings", status_code=204)
    def delete_binding(body: dict[str, Any], _: str = Depends(require)) -> None:
        principal = _principal(body)
        try:
            repository.unbind(principal, expected_revision=body.get("expected_revision"))
        except (RuntimeError, ValueError, KeyError) as exc:
            raise HTTPException(409, str(exc)) from exc
        append("binding_removed", "success")
        append_target(principal, "binding_removed")

    @app.get("/api/owners")
    def get_owners(channel: str, bot_id: str, scope: str, peer_id: str,
                   _: str = Depends(require)) -> dict[str, Any]:
        principal = _principal({"channel": channel, "bot_id": bot_id, "scope": scope, "peer_id": peer_id})
        revision = repository.get_policy_snapshot(principal, Actor(channel, "console-probe")).global_revision
        return {"actors": [{"channel": actor.channel, "actor_id": actor.actor_id}
                           for actor in sorted(repository.owners_for(principal), key=lambda item: item.actor_id)],
                "revision": revision}

    @app.put("/api/owners")
    def put_owner(body: dict[str, Any], _: str = Depends(require)) -> dict[str, Any]:
        principal, actor = _principal(body.get("principal", {})), _actor(body.get("actor", {}))
        enabled = body.get("enabled")
        if type(enabled) is not bool:
            raise HTTPException(422, "enabled must be a boolean")
        revision = repository.get_policy_snapshot(principal, actor).global_revision
        current = sorted(item.storage_key() for item in repository.owners_for(principal))
        change = {"principal": principal.storage_key(), "actor": actor.storage_key(), "enabled": enabled}
        before = {"owners": current, "revision": revision}
        if enabled and actor.storage_key() not in current:
            if body.get("challenge_id") is None:
                return _challenge("principal_owner", change, before, {"before": current, "after": sorted([*current, actor.storage_key()])})
            _consume("principal_owner", change, before, body.get("challenge_id"))
        try:
            repository.set_principal_owner(principal, actor, enabled=enabled,
                                           expected_policy_revision=revision)
        except ValueError as exc:
            raise HTTPException(409, "global owner status must be changed globally") from exc
        append("principal_owner_updated", "success", result_code="added" if enabled else "removed")
        append_target(principal, "principal_owner_updated",
                      result_code="added" if enabled else "removed")
        return {"enabled": enabled}

    @app.get("/api/global-owners")
    def get_global_owners(_: str = Depends(require)) -> dict[str, Any]:
        revision = repository.global_policy_revision()
        return {"actors": [{"channel": actor.channel, "actor_id": actor.actor_id}
                           for actor in sorted(repository.global_owners(),
                                               key=lambda item: item.actor_id)],
                "revision": revision}

    @app.put("/api/global-owners")
    def put_global_owner(body: dict[str, Any], _: str = Depends(require)) -> dict[str, Any]:
        actor = _actor(body.get("actor", body))
        enabled = body.get("enabled")
        if type(enabled) is not bool:
            raise HTTPException(422, "enabled must be a boolean")
        revision = repository.global_policy_revision()
        current = sorted(item.storage_key() for item in repository.global_owners())
        change = {"actor": actor.storage_key(), "enabled": enabled}
        before = {"owners": current, "revision": revision}
        # Platform-owner creation widens authority for every Principal; removal only
        # tightens it and therefore applies immediately.
        if enabled and actor.storage_key() not in current:
            if body.get("challenge_id") is None:
                return _challenge("global_owner", change, before, {
                    "before": current,
                    "after": sorted([*current, actor.storage_key()]),
                })
            _consume("global_owner", change, before, body.get("challenge_id"))
        try:
            repository.set_owner(actor, enabled=enabled, expected_policy_revision=revision)
        except RuntimeError as exc:
            raise HTTPException(409, str(exc)) from exc
        append("global_owner_updated", "success",
               result_code="added" if enabled else "removed")
        return {"enabled": enabled}

    @app.get("/api/policies/group")
    def get_group_policy(channel: str, bot_id: str, scope: str, peer_id: str,
                         _: str = Depends(require)) -> dict[str, Any]:
        principal = _principal({"channel": channel, "bot_id": bot_id, "scope": scope, "peer_id": peer_id})
        revision = repository.policy_revision_for_group(principal)
        policy = repository.get_policy_snapshot(principal, Actor(channel, "console-probe")).group
        return {"allowed_tools": None if policy.allowed_tools is None else sorted(policy.allowed_tools),
                "chat_enabled": policy.chat_enabled, "muted": policy.muted, "revision": revision}

    @app.put("/api/policies/group")
    def put_group_policy(body: dict[str, Any], _: str = Depends(require)) -> dict[str, Any]:
        principal = _principal(body)
        allowed = body.get("allowed_tools")
        if allowed is not None and (not isinstance(allowed, list)
                                    or any(not isinstance(item, str) for item in allowed)):
            raise HTTPException(422, "allowed_tools must be a list or null")
        revision = repository.policy_revision_for_group(principal)
        current = repository.get_policy_snapshot(principal, Actor(principal.channel, "console-probe")).group
        if type(body.get("expected_revision")) is not int or body["expected_revision"] != revision:
            raise HTTPException(409, "group policy revision conflict")
        if any(type(body.get(name, default)) is not bool
               for name, default in (("chat_enabled", True), ("muted", False))):
            raise HTTPException(422, "chat_enabled and muted must be booleans")
        after = GroupPolicy(None if allowed is None else frozenset(allowed),
                            bool(body.get("chat_enabled", True)), bool(body.get("muted", False)),
                            current.revision)
        change = {"principal": [principal.channel, principal.bot_id, principal.scope, principal.peer_id],
                  "allowed_tools": allowed, "chat_enabled": after.chat_enabled,
                  "muted": after.muted, "expected_revision": body.get("expected_revision")}
        if _group_expands(current, after):
            if body.get("challenge_id") is None:
                return _challenge("group_policy", change, {
                    "allowed_tools": None if current.allowed_tools is None else sorted(current.allowed_tools),
                    "chat_enabled": current.chat_enabled, "muted": current.muted, "revision": revision,
                }, {"kind": "group_policy", "before": {"allowed_tools": None if current.allowed_tools is None else sorted(current.allowed_tools), "chat_enabled": current.chat_enabled, "muted": current.muted}, "after": change})
            _consume("group_policy", change, {
                "allowed_tools": None if current.allowed_tools is None else sorted(current.allowed_tools),
                "chat_enabled": current.chat_enabled, "muted": current.muted, "revision": revision,
            }, body.get("challenge_id"))
        try:
            policy = repository.set_group_policy(
                principal, allowed_tools=after.allowed_tools, chat_enabled=after.chat_enabled,
                muted=after.muted, expected_revision=revision,
            )
        except (RuntimeError, ValueError, KeyError) as exc:
            raise HTTPException(409, str(exc)) from exc
        append("group_policy_updated", "success", revision=policy.revision)
        append_target(principal, "group_policy_updated", revision=policy.revision)
        return {"allowed_tools": None if policy.allowed_tools is None else sorted(policy.allowed_tools),
                "chat_enabled": policy.chat_enabled, "muted": policy.muted,
                "revision": policy.revision}

    @app.get("/api/policies/personal")
    def get_personal_policy(channel: str, actor_id: str, _: str = Depends(require)) -> dict[str, Any]:
        actor = _actor({"channel": channel, "actor_id": actor_id})
        revision = repository.policy_revision_for_actor(actor)
        snapshot = repository.get_policy_snapshot(
            PrincipalKey(actor.channel, "console", "private", "console"), actor)
        policy = snapshot.personal
        return {"denied_tools": sorted(policy.denied_tools), "chat_banned": policy.chat_banned,
                "tools_banned": policy.tools_banned, "revision": revision}

    @app.put("/api/policies/personal")
    def put_personal_policy(body: dict[str, Any], _: str = Depends(require)) -> dict[str, Any]:
        actor = _actor(body)
        denied = body.get("denied_tools", [])
        if not isinstance(denied, list) or any(not isinstance(item, str) for item in denied):
            raise HTTPException(422, "denied_tools must be a list")
        revision = repository.policy_revision_for_actor(actor)
        current = repository.get_policy_snapshot(
            PrincipalKey(actor.channel, "console", "private", "console"), actor).personal
        if type(body.get("expected_revision")) is not int or body["expected_revision"] != revision:
            raise HTTPException(409, "personal policy revision conflict")
        tools_banned = body.get("tools_banned", current.tools_banned)
        if type(body.get("chat_banned", False)) is not bool or type(tools_banned) is not bool:
            raise HTTPException(422, "personal policy flags must be booleans")
        after = PersonalPolicy(frozenset(denied), body.get("chat_banned", False), current.revision,
                               tools_banned=tools_banned)
        change = {"actor": [actor.channel, actor.actor_id], "denied_tools": sorted(after.denied_tools),
                  "chat_banned": after.chat_banned, "tools_banned": after.tools_banned,
                  "expected_revision": body.get("expected_revision")}
        before = {"denied_tools": sorted(current.denied_tools), "chat_banned": current.chat_banned,
                  "tools_banned": current.tools_banned, "revision": revision}
        if _personal_expands(current, after):
            if body.get("challenge_id") is None:
                return _challenge("personal_policy", change, before,
                                  {"kind": "personal_policy", "before": before, "after": change})
            _consume("personal_policy", change, before, body.get("challenge_id"))
        try:
            policy = repository.set_personal_policy(
                actor, denied_tools=after.denied_tools, chat_banned=after.chat_banned,
                tools_banned=after.tools_banned, expected_revision=revision,
            )
        except (RuntimeError, ValueError) as exc:
            raise HTTPException(409, str(exc)) from exc
        append("personal_policy_updated", "success")
        return {"denied_tools": sorted(policy.denied_tools), "chat_banned": policy.chat_banned,
                "tools_banned": policy.tools_banned, "revision": policy.revision}

    @app.get("/api/network")
    def get_network(_: str = Depends(require)) -> dict[str, Any]:
        mode, revision = repository.get_network_mode()
        return {"mode": mode, "revision": revision}

    @app.put("/api/network")
    def put_network(body: dict[str, Any], _: str = Depends(require)) -> dict[str, Any]:
        mode = body.get("mode")
        if mode not in {"disabled", "controlled", "direct_isolated"}:
            raise HTTPException(422, "unknown network mode")
        current, revision = repository.get_network_mode()
        if type(body.get("expected_revision")) is not int or body["expected_revision"] != revision:
            raise HTTPException(409, "network mode revision conflict")
        change = {"mode": mode, "expected_revision": body.get("expected_revision")}
        rank = {"disabled": 0, "controlled": 1, "direct_isolated": 2}
        expands = rank[mode] > rank[current]
        if expands:
            if body.get("challenge_id") is None:
                return _challenge("network_mode", change,
                                  {"mode": current, "revision": revision},
                                  {"kind": "network_mode", "before": current, "after": mode})
            _consume("network_mode", change, {"mode": current, "revision": revision},
                     body.get("challenge_id"))
        try:
            new_revision = repository.set_network_mode(
                mode, can_direct_isolate=False, expected_revision=revision)
        except RuntimeError as exc:
            raise HTTPException(409, str(exc)) from exc
        append("network_mode_updated", "success", result_code=mode)
        return {"mode": mode, "revision": new_revision}

    @app.get("/api/approvals")
    async def list_approvals(state: str = "pending", _: str = Depends(require)) -> list[dict[str, Any]]:
        if state not in {"pending", "approved", "rejected", "expired", "executing", "consumed", "invalidated"}:
            raise HTTPException(422, "unknown approval state")
        # Maintenance must never make a read-only listing unavailable.
        try:
            await approvals.maintain(audit)
        except Exception:
            pass
        return await asyncio.to_thread(approvals.list_by_state, state)

    @app.get("/api/audit/retention")
    def get_retention(_: str = Depends(require)) -> dict[str, Any]:
        return {"days": audit.retention_days()}

    @app.put("/api/audit/retention")
    def set_retention(body: dict[str, Any], _: str = Depends(require)) -> dict[str, Any]:
        audit.set_retention_days(body.get("days"))
        append("audit_retention_updated", "success")
        return {"days": audit.retention_days()}

    @app.post("/api/audit/prune")
    def prune_audit(body: dict[str, Any], _: str = Depends(require)) -> dict[str, Any]:
        if body.get("confirm") is not True:
            raise HTTPException(422, "explicit cleanup confirmation required")
        result = audit.prune()
        append("audit_retention_pruned", "success")
        return result

    @app.get("/api/quota/{assistant_id}")
    def quota_status(assistant_id: str, channel: str, bot_id: str, scope: str, peer_id: str,
                     _: str = Depends(require)) -> dict[str, Any]:
        from datetime import datetime, timezone
        principal = _principal({"channel": channel, "bot_id": bot_id, "scope": scope, "peer_id": peer_id})
        config = repository.resolve_config(assistant_id)
        used, active = QuotaManager(Path(data_dir) / "quotas.sqlite3").usage(
            assistant_id, principal.storage_key())
        return {"assistant_id": assistant_id, "principal": [channel, bot_id, scope, peer_id],
                "utc_day": datetime.now(timezone.utc).date().isoformat(),
                "daily_calls_used": used, "concurrent_active": active, "limits": asdict(config_limits(config))}

    @app.get("/api/audit/{channel}/{bot_id}/{scope}/{peer_id}")
    def query_audit(channel: str, bot_id: str, scope: str, peer_id: str,
                    tool: str | None = None, since: float | None = None, until: float | None = None,
                    limit: int = 200, _: str = Depends(require)) -> dict[str, Any]:
        try:
            principal = PrincipalKey(channel, bot_id, scope, peer_id)
        except ValueError as exc:
            raise HTTPException(422, "invalid principal") from exc
        return {"verified": audit.verify(principal),
                "events": audit.read(principal, limit=limit, tool=tool, since=since, until=until)}

    def memory_store(assistant_id: str) -> AssistantMemoryStore:
        repository.get_active_assistant(assistant_id)
        return AssistantMemoryStore(data_dir, assistant_id)

    def session_principal(channel: str, bot_id: str, scope: str, peer_id: str) -> PrincipalKey:
        return _principal({"channel": channel, "bot_id": bot_id, "scope": scope, "peer_id": peer_id})

    @app.get("/api/sessions/{assistant_id}")
    def list_sessions(assistant_id: str, principal: PrincipalKey = Depends(session_principal),
                      _: str = Depends(require)) -> list[dict[str, Any]]:
        return [asdict(item) for item in memory_store(assistant_id).list_sessions(principal)]

    @app.post("/api/sessions/{assistant_id}")
    def manage_session(assistant_id: str, body: dict[str, Any],
                       _: str = Depends(require)) -> dict[str, Any]:
        principal = _principal(body)
        if "expected_generation" not in body:
            raise HTTPException(409, "reload sessions and provide expected_generation")
        generation = body["expected_generation"]
        if generation is not None and (not isinstance(generation, str) or len(generation) != 32):
            raise HTTPException(422, "invalid session generation")
        store, operation = memory_store(assistant_id), body.get("operation")
        session_id = body.get("session_id")
        if operation != "create" and (not isinstance(session_id, str) or not 1 <= len(session_id) <= 64):
            raise HTTPException(422, "session_id is required")
        if operation == "create":
            if principal.scope != "private":
                raise HTTPException(422, "group Principals have only the main session")
            snapshot = store.create_session(principal, expected_generation=generation)
        elif operation == "switch":
            snapshot = store.switch_session(principal, session_id, expected_generation=generation)
        elif operation == "clear":
            if generation is None:
                raise HTTPException(409, "no active session to clear")
            snapshot = store.clear(SessionSnapshot(assistant_id, principal, session_id, generation))
        elif operation == "delete":
            store.delete_session(principal, session_id, expected_generation=generation)
            snapshot = None
        else:
            raise HTTPException(422, "unknown session operation")
        append("session_" + operation, "success", assistant_id=assistant_id)
        return {"session_id": snapshot.session_id if snapshot else None,
                "generation": snapshot.generation if snapshot else None}

    @app.get("/api/sessions/{assistant_id}/{session_id}/export")
    def export_session(assistant_id: str, session_id: str,
                       principal: PrincipalKey = Depends(session_principal),
                       _: str = Depends(require)) -> JSONResponse:
        exported = memory_store(assistant_id).export_session(principal, session_id)
        append("session_exported", "success", assistant_id=assistant_id)
        return JSONResponse(exported, headers={
            "Content-Disposition": 'attachment; filename="session-history.json"'})

    @app.get("/api/memory/{assistant_id}/export")
    def export_memory(assistant_id: str, _: str = Depends(require)):
        store = memory_store(assistant_id)
        append("memory_exported", "success", assistant_id=assistant_id)

        def encode():
            yield '{"format_version":1,"assistant_id":' + json.dumps(assistant_id) + ',"records":['
            separator = ""
            for record in store.iter_memory():
                yield separator + json.dumps(record, ensure_ascii=False)
                separator = ","
            yield "]}"
        return StreamingResponse(encode(), media_type="application/json",
                                 headers={"Content-Disposition": f'attachment; filename="memory-{assistant_id}.json"'})

    @app.get("/api/memory/{assistant_id}/proposals")
    def memory_proposals(assistant_id: str, _: str = Depends(require)) -> list[dict[str, Any]]:
        return memory_store(assistant_id).list_proposals()

    @app.post("/api/memory/{assistant_id}/proposals/{proposal_id}/decision")
    def decide_memory(assistant_id: str, proposal_id: str, body: dict[str, Any],
                      _: str = Depends(require)) -> dict[str, Any]:
        if type(body.get("accept")) is not bool:
            raise HTTPException(422, "accept must be a boolean")
        store = memory_store(assistant_id)
        memory_id = store.decide_memory_proposal(
            proposal_id, approver_actor=CONSOLE_ACTOR.storage_key(),
            allowed_approvers=frozenset({CONSOLE_ACTOR.storage_key()}), accept=body["accept"])
        append("memory_proposal_decided", "success", assistant_id=assistant_id,
               result_code="accepted" if memory_id else "not_accepted")
        return {"memory_id": memory_id, "accepted": memory_id is not None,
                "state": store.proposal_state(proposal_id)}

    @app.get("/api/memory/{assistant_id}")
    def search_memory(assistant_id: str, query: str = "", _: str = Depends(require)) -> list[dict[str, Any]]:
        store = memory_store(assistant_id)
        return store.search_memory(query) if query else store.list_memory()

    @app.delete("/api/memory/{assistant_id}/{memory_id}", status_code=204)
    def delete_memory(assistant_id: str, memory_id: str, _: str = Depends(require)) -> None:
        store = memory_store(assistant_id)
        if not store.delete_memory(memory_id):
            raise HTTPException(404, "memory not found")
        append("memory_deleted", "success", assistant_id=assistant_id)

    def artifact_store(assistant_id: str) -> FixedArtifactStore:
        repository.get_active_assistant(assistant_id)
        return FixedArtifactStore(data_dir, assistant_id, admin_check=repository.is_admin)

    @app.get("/api/rules/{assistant_id}/{task_type}/active")
    def active_rule(assistant_id: str, task_type: str, _: str = Depends(require)) -> dict[str, Any]:
        repository.get_active_assistant(assistant_id)
        task = FixedArtifactStore(data_dir, assistant_id, admin_check=repository.is_admin).resolve(task_type)
        return {"task_type": task.task_type, "revision": task.revision, "rule": asdict(task.rule),
                "template": None if task.template is None else asdict(task.template),
                "required_headings": list(task.required_headings)}

    @app.get("/api/rules/{assistant_id}/{task_type}")
    def list_rule_versions(assistant_id: str, task_type: str,
                           _: str = Depends(require)) -> list[dict[str, Any]]:
        store = artifact_store(assistant_id)
        return [asdict(item) for item in store.list_versions(CONSOLE_ACTOR, task_type)]

    @app.post("/api/rules/{assistant_id}/{task_type}/rule", status_code=201)
    def stage_rule(assistant_id: str, task_type: str, body: dict[str, Any],
                   _: str = Depends(require)) -> dict[str, Any]:
        store = artifact_store(assistant_id)
        headings = body.get("required_headings", [])
        if (not isinstance(headings, list) or any(not isinstance(item, str) for item in headings)
                or not isinstance(body.get("text"), str) or not isinstance(body.get("source", ""), str)):
            raise HTTPException(422, "text/source must be text and required_headings an array of text")
        try:
            version = store.stage_rule(
                CONSOLE_ACTOR, task_type, body["text"], source=body.get("source", ""),
                required_headings=tuple(headings),
            )
        except (ValueError, PermissionError) as exc:
            raise HTTPException(422, str(exc)) from exc
        append("fixed_rule_staged", "success", assistant_id=assistant_id, version=version.version_id)
        return asdict(version)

    @app.post("/api/rules/{assistant_id}/{task_type}/template", status_code=201)
    async def stage_template(assistant_id: str, task_type: str, request: Request,
                             source: str = "console upload", _: str = Depends(require)) -> dict[str, Any]:
        store = artifact_store(assistant_id)
        maximum = 8 * 1024 * 1024
        length = request.headers.get("content-length")
        if length is not None and (not length.isdecimal() or int(length) > maximum):
            raise HTTPException(413, "DOCX exceeds the 8 MiB upload limit")
        chunks = bytearray()
        async for chunk in request.stream():
            if len(chunks) + len(chunk) > maximum:
                raise HTTPException(413, "DOCX exceeds the 8 MiB upload limit")
            chunks.extend(chunk)
        body = bytes(chunks)
        try:
            version = store.stage_template(CONSOLE_ACTOR, task_type, body, source=source)
        except (ValueError, PermissionError) as exc:
            raise HTTPException(422, str(exc)) from exc
        append("fixed_template_staged", "success", assistant_id=assistant_id, version=version.version_id)
        return asdict(version)

    @app.post("/api/rules/{assistant_id}/{task_type}/activate")
    def activate_rule(assistant_id: str, task_type: str, body: dict[str, Any],
                      _: str = Depends(require)) -> dict[str, Any]:
        store = artifact_store(assistant_id)
        template_id = body.get("template_id")
        if template_id is not None and not isinstance(template_id, str):
            raise HTTPException(422, "template_id must be text or null")
        hashes = body.get("confirmed_hashes")
        if not isinstance(hashes, dict) or any(not isinstance(k, str) or not isinstance(v, str)
                                               for k, v in hashes.items()):
            raise HTTPException(422, "confirmed_hashes must map version ids to hashes")
        try:
            task = store.activate(CONSOLE_ACTOR, task_type, rule_id=str(body.get("rule_id", "")),
                                  template_id=template_id,
                                  expected_revision=body.get("expected_revision"),
                                  confirmed_hashes=hashes)
        except (ValueError, PermissionError, RuntimeError, KeyError) as exc:
            raise HTTPException(409, str(exc)) from exc
        append("fixed_task_activated", "success", assistant_id=assistant_id,
               rule_version=task.rule.version_id)
        return {"task_type": task.task_type, "revision": task.revision,
                "rule": asdict(task.rule),
                "template": None if task.template is None else asdict(task.template),
                "required_headings": list(task.required_headings)}

    @app.post("/api/migrations/botconfig/preview")
    def preview_migration(body: dict[str, Any], _: str = Depends(require)) -> dict[str, Any]:
        """Preview only: this endpoint never writes bindings, principals or memories."""
        from mimi.migration import preview_botconfig
        try:
            return preview_botconfig(body)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    return app
