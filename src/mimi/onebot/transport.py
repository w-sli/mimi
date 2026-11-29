"""Text-segment replies over the existing reverse-WebSocket API connection."""

from mimi.models.identity import PrincipalKey
from mimi.onebot.events import _id
from mimi.onebot.server import OneBotReverseWebSocketServer


class OneBotChatTransport:
    def __init__(self, server: OneBotReverseWebSocketServer) -> None:
        self.server = server

    async def send_text(self, principal: PrincipalKey, text: str) -> str:
        if principal.channel != "onebot" or not isinstance(text, str) or len(text) > 100_000:
            raise ValueError("invalid OneBot destination or text")
        action = "send_group_msg" if principal.scope == "group" else "send_private_msg"
        target = "group_id" if principal.scope == "group" else "user_id"
        response = await self.server.call_api(principal.bot_id, action, {
            target: principal.peer_id,
            # Text segments prevent model output from being interpreted as CQ commands.
            "message": [{"type": "text", "data": {"text": text}}],
        })
        if response.status != "ok" or response.retcode != 0 or not isinstance(response.data, dict):
            raise ConnectionError("OneBot message delivery failed")
        return _id(response.data.get("message_id"), "outbound message id", signed=True)
