"""Read-only preview of legacy BotConfig data; execution requires separate authorization."""

from __future__ import annotations

import re
from typing import Any

_ID = re.compile(r"^[A-Za-z0-9_.:@+-]{1,128}$")


def preview_botconfig(payload: Any) -> dict[str, Any]:
    """Map legacy presets to Assistant/Principal/Binding candidates without writing anything.

    Group members never become Principals, and ordinary memories never become fixed rules.
    """
    if not isinstance(payload, dict):
        raise ValueError("migration preview requires an object")
    bots = payload.get("bots", [])
    if not isinstance(bots, list) or len(bots) > 1000:
        raise ValueError("invalid bots list")
    assistants: dict[str, dict[str, Any]] = {}
    principals: list[dict[str, Any]] = []
    bindings: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for bot in bots:
        if not isinstance(bot, dict):
            skipped.append({"reason": "bot_not_object"})
            continue
        bot_id = str(bot.get("bot_id", ""))
        channel = str(bot.get("channel", "onebot"))
        if not _ID.fullmatch(bot_id) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,39}", channel):
            skipped.append({"reason": "invalid_bot_identity", "bot_id": bot_id[:64]})
            continue
        preset = bot.get("preset") or bot.get("persona") or {}
        preset_id = str(bot.get("preset_id", "default"))
        if not _ID.fullmatch(preset_id):
            skipped.append({"reason": "invalid_preset_id", "bot_id": bot_id})
            continue
        assistants.setdefault(preset_id, {
            "legacy_preset_id": preset_id,
            "name": str(preset.get("name", preset_id))[:160] or preset_id,
            "system_prompt": preset.get("persona") if isinstance(preset.get("persona"), str) else None,
            "tools": preset.get("tools") if isinstance(preset.get("tools"), list) else None,
            "needs_manual_review": True,
        })
        for scope_key, scope in (("groups", "group"), ("privates", "private")):
            peers = bot.get(scope_key, [])
            if not isinstance(peers, list):
                skipped.append({"reason": "invalid_peer_list", "bot_id": bot_id, "scope": scope})
                continue
            for peer in peers:
                peer_id = str(peer.get("peer_id", peer.get("id", ""))) if isinstance(peer, dict) else str(peer)
                if not _ID.fullmatch(peer_id):
                    skipped.append({"reason": "invalid_peer_id", "bot_id": bot_id, "scope": scope,
                                    "peer_id": peer_id[:64]})
                    continue
                key = [channel, bot_id, scope, peer_id]
                principals.append({"principal": key, "needs_manual_review": True})
                bindings.append({"principal": key, "assistant_legacy_id": preset_id})
                # Per-member rules are policy subjects, never Principals or bindings.
                members = peer.get("members", []) if isinstance(peer, dict) else []
                if not isinstance(members, list):
                    skipped.append({"reason": "invalid_member_list", "principal": key})
                    continue
                for member in members:
                    member_id = str(member.get("id", "")) if isinstance(member, dict) else str(member)
                    if not _ID.fullmatch(member_id):
                        skipped.append({"reason": "invalid_member_id", "principal": key})
                        continue
                    if isinstance(member, dict) and member.get("tools_denied"):
                        principals.append({
                            "policy_subject_only": {"channel": channel, "actor_id": member_id},
                            "case_denied_tools": member["tools_denied"],
                        })
    return {
        "mode": "preview_only",
        "writes_performed": False,
        "assistants": list(assistants.values()),
        "principals": principals,
        "bindings": bindings,
        "skipped": skipped,
        "notes": [
            "Group members are policy subjects, not Principals or bindings.",
            "Ordinary memories are not converted into immutable rules or templates.",
            "Execution requires a separately authorized migration with backup and report.",
        ],
    }
