"""OneBot v11 event values and message command parsing."""

from __future__ import annotations

import html
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal

from mimi.models.identity import Actor, PrincipalKey

_ID = re.compile(r"^[A-Za-z0-9_.:@+-]{1,128}$")
_CQ_CODE = re.compile(r"\[CQ:([a-z][a-z0-9_-]*)(?:,([^\]]*))?\]")
_APPROVAL = re.compile(r"^/审批\s+([A-Za-z0-9_.:@+-]{1,128})\s+(允许|拒绝)$")
_QUOTED_DECISION = re.compile(r"^/(同意|拒绝)$")
_MAX_EVENT_BYTES = 1024 * 1024


class OneBotProtocolError(ValueError):
    """An inbound frame or trusted identity header is malformed."""


class ApprovalDecision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"


@dataclass(frozen=True, slots=True)
class ApprovalCommand:
    approval_id: str | None
    decision: ApprovalDecision
    source: Literal["explicit", "quoted"]
    reply_message_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.decision, ApprovalDecision):
            raise ValueError("invalid approval decision")
        if self.source == "explicit":
            if (
                not isinstance(self.approval_id, str)
                or not _ID.fullmatch(self.approval_id)
            ):
                raise ValueError("explicit approval command requires an approval id")
            if self.reply_message_id is not None:
                raise ValueError("explicit approval command cannot carry a reply id")
        elif self.source == "quoted":
            if self.approval_id is not None:
                raise ValueError("quoted approval command cannot carry an approval id")
            if (
                not isinstance(self.reply_message_id, str)
                or not _ID.fullmatch(self.reply_message_id)
            ):
                raise ValueError("quoted approval command requires a reply message id")
        else:
            raise ValueError("invalid approval command source")


@dataclass(frozen=True, slots=True)
class OneBotMessageEvent:
    bot_id: str
    principal: PrincipalKey
    actor: Actor
    message_type: Literal["group", "private"]
    message_id: str | None
    text: str
    raw_message: str
    at_bot: bool
    approval_command: ApprovalCommand | None


@dataclass(frozen=True, slots=True)
class OneBotRequestEvent:
    bot_id: str
    principal: PrincipalKey
    actor: Actor
    request_type: Literal["friend", "group"]
    sub_type: str | None
    flag: str | None
    comment: str


@dataclass(frozen=True, slots=True)
class OneBotApprovalSignal:
    principal: PrincipalKey
    actor: Actor
    command: ApprovalCommand
    message_id: str | None


OneBotEvent = OneBotMessageEvent | OneBotRequestEvent


def _decode_object(payload: str | bytes | bytearray | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(payload, Mapping):
        value = dict(payload)
    else:
        if not isinstance(payload, (str, bytes, bytearray)):
            raise OneBotProtocolError("OneBot event must be a JSON object")
        try:
            size = len(payload.encode("utf-8") if isinstance(payload, str) else payload)
            if size > _MAX_EVENT_BYTES:
                raise OneBotProtocolError("OneBot event exceeds the size limit")
            value = json.loads(payload)
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError) as exc:
            raise OneBotProtocolError("OneBot event is not valid JSON") from exc
    if not isinstance(value, dict):
        raise OneBotProtocolError("OneBot event must be a JSON object")
    return value


def _id(value: Any, field: str, *, signed: bool = False) -> str:
    # Signed message IDs must normalize identically to their string forms.
    # Identities (Bot, sender, group) stay non-negative; booleans are always invalid.
    if type(value) is int:
        if value < 0 and not signed:
            raise OneBotProtocolError(f"invalid or missing {field}")
        value = str(value)
    if isinstance(value, str) and not signed and value.startswith("-"):
        raise OneBotProtocolError(f"invalid or missing {field}")
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise OneBotProtocolError(f"invalid or missing {field}")
    return value


def _optional_text(value: Any, field: str, *, limit: int = 1024) -> str | None:
    if value is None:
        return None
    if type(value) is int and value >= 0:
        value = str(value)
    if not isinstance(value, str) or not value or len(value) > limit:
        raise OneBotProtocolError(f"invalid {field}")
    return value


def _principal(bot_id: str, scope: str, peer_id: str) -> PrincipalKey:
    try:
        return PrincipalKey("onebot", bot_id, scope, peer_id)
    except ValueError as exc:
        raise OneBotProtocolError("invalid OneBot principal identity") from exc


def _actor(sender_id: str) -> Actor:
    try:
        return Actor("onebot", sender_id)
    except ValueError as exc:
        raise OneBotProtocolError("invalid OneBot sender identity") from exc


def _cq_parameters(value: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in value.split(","):
        key, separator, raw_value = item.partition("=")
        if separator:
            result[key] = html.unescape(raw_value)
    return result


def _message_content(
    message: Any, raw_message: Any, bot_id: str,
) -> tuple[str, str, bool, str | None]:
    at_bot = False
    reply_id: str | None = None
    if isinstance(message, str):
        for match in _CQ_CODE.finditer(message):
            kind = match.group(1)
            params = _cq_parameters(match.group(2) or "")
            if kind == "at" and params.get("qq", params.get("id")) == bot_id:
                at_bot = True
            elif kind == "reply" and reply_id is None:
                reply_id = _id(params.get("id"), "reply message id", signed=True)
        text = html.unescape(_CQ_CODE.sub(" ", message))
        raw = raw_message if isinstance(raw_message, str) else message
    elif isinstance(message, list):
        parts: list[str] = []
        for segment in message:
            if not isinstance(segment, dict) or not isinstance(segment.get("type"), str):
                raise OneBotProtocolError("malformed OneBot message segment")
            data = segment.get("data", {})
            if not isinstance(data, dict):
                raise OneBotProtocolError("malformed OneBot message segment data")
            if segment["type"] == "text":
                piece = data.get("text", "")
                if not isinstance(piece, str):
                    raise OneBotProtocolError("malformed OneBot text segment")
                parts.append(piece)
            elif segment["type"] == "at":
                target = data.get("qq", data.get("id"))
                if isinstance(target, (str, int)) and str(target) == bot_id:
                    at_bot = True
            elif segment["type"] == "reply" and reply_id is None:
                reply_id = _id(data.get("id"), "reply message id", signed=True)
        text = "".join(parts)
        raw = raw_message if isinstance(raw_message, str) else text
    else:
        raise OneBotProtocolError("OneBot message must be text or segment array")

    return text, raw, at_bot, reply_id


def _approval_command(text: str, reply_id: str | None) -> ApprovalCommand | None:
    normalized = " ".join(text.split())
    explicit = _APPROVAL.fullmatch(normalized)
    if explicit:
        decision = ApprovalDecision.ALLOW if explicit.group(2) == "允许" else ApprovalDecision.DENY
        return ApprovalCommand(explicit.group(1), decision, "explicit")
    quoted = _QUOTED_DECISION.fullmatch(normalized)
    if quoted and reply_id is not None:
        decision = ApprovalDecision.ALLOW if quoted.group(1) == "同意" else ApprovalDecision.DENY
        return ApprovalCommand(None, decision, "quoted", reply_id)
    return None


def parse_onebot_event(
    payload: str | bytes | bytearray | Mapping[str, Any], *, bot_id: str,
) -> OneBotEvent | None:
    """Parse an event using the trusted X-Self-ID, never model-supplied identity."""
    trusted_bot_id = _id(bot_id, "X-Self-ID")
    _principal(trusted_bot_id, "private", "identity-check")
    value = _decode_object(payload)
    if "self_id" in value and _id(value["self_id"], "self_id") != trusted_bot_id:
        raise OneBotProtocolError("event self_id does not match X-Self-ID")

    post_type = value.get("post_type")
    if not isinstance(post_type, str):
        raise OneBotProtocolError("missing OneBot post_type")
    if post_type == "message":
        message_type = value.get("message_type")
        if message_type not in {"group", "private"}:
            raise OneBotProtocolError("unsupported OneBot message_type")
        sender_id = _id(value.get("user_id"), "sender user_id")
        actor = _actor(sender_id)
        if message_type == "group":
            peer_id = _id(value.get("group_id"), "group_id")
            scope: Literal["group", "private"] = "group"
        else:
            peer_id = sender_id
            scope = "private"
        text, raw, at_bot, reply_id = _message_content(
            value.get("message"), value.get("raw_message"), trusted_bot_id,
        )
        message_id_value = value.get("message_id")
        message_id = None if message_id_value is None else _id(message_id_value, "message_id", signed=True)
        return OneBotMessageEvent(
            bot_id=trusted_bot_id,
            principal=_principal(trusted_bot_id, scope, peer_id),
            actor=actor,
            message_type=message_type,
            message_id=message_id,
            text=text,
            raw_message=raw,
            at_bot=at_bot,
            approval_command=_approval_command(text, reply_id),
        )
    if post_type == "request":
        request_type = value.get("request_type")
        if request_type not in {"friend", "group"}:
            return None
        sender_id = _id(value.get("user_id"), "sender user_id")
        actor = _actor(sender_id)
        if request_type == "friend":
            peer_id = sender_id
            scope = "private"
        else:
            peer_id = _id(value.get("group_id"), "group_id")
            scope = "group"
        sub_type = _optional_text(value.get("sub_type"), "request sub_type", limit=64)
        flag = _optional_text(value.get("flag"), "request flag")
        comment = value.get("comment", "")
        if not isinstance(comment, str):
            raise OneBotProtocolError("invalid request comment")
        return OneBotRequestEvent(
            bot_id=trusted_bot_id,
            principal=_principal(trusted_bot_id, scope, peer_id),
            actor=actor,
            request_type=request_type,
            sub_type=sub_type,
            flag=flag,
            comment=comment[:1024],
        )
    return None
