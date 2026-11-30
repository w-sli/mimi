"""Application composition without implicit bot connections, listeners or model calls."""

from collections.abc import Mapping
from pathlib import Path

from mimi.assistant.repository import AssistantRepository
from mimi.audit.trail import AuditTrail
from mimi.onebot.events import OneBotRequestEvent
from mimi.onebot.server import OneBotReverseWebSocketServer
from mimi.onebot.transport import OneBotChatTransport
from mimi.pipeline import MessagePipeline, Responder
from mimi.sandbox.quota import QuotaManager
from mimi.tools.approvals import ApprovalStore
from mimi.tools.builtins import BuiltinTools
from mimi.tools.registry import ToolRegistry


class AssistantRuntime:
    def __init__(self, data_dir: str | Path, *, responder: Responder,
                 registry: ToolRegistry | None = None,
                 onebot_access_token: str | None = None,
                 onebot_access_tokens: Mapping[str, str] | None = None,
                 allowed_bot_ids: frozenset[str] | None = None,
                 request_deadline_seconds: float = 600) -> None:
        self.data_dir = Path(data_dir)
        # Validate credentials before creating runtime databases; absent identities deny all.
        # The dispatcher deadline must exceed the pipeline's own request budget, otherwise
        # slow-but-bounded work is killed externally before it can finish or audit itself.
        budget = float(request_deadline_seconds) + 120
        self.onebot = OneBotReverseWebSocketServer(
            access_token=onebot_access_token, access_tokens=onebot_access_tokens,
            allowed_bot_ids=frozenset(allowed_bot_ids or ()),
            event_timeout=budget,
        )
        self.repository = AssistantRepository(self.data_dir / "registry.sqlite3")
        self.audit = AuditTrail(self.data_dir)
        # Each component owns a separate schema/database; user_version is local to that schema.
        self.approvals = ApprovalStore(self.data_dir / "approvals.sqlite3")
        self.quotas = QuotaManager(self.data_dir / "quotas.sqlite3")
        self.builtins = BuiltinTools(self.data_dir, self.repository, self.quotas)
        self.registry = registry if registry is not None else self.builtins.registry()
        self.onebot.audit = self.audit
        self.transport = OneBotChatTransport(self.onebot)
        self.pipeline = MessagePipeline(
            repository=self.repository, data_dir=self.data_dir, registry=self.registry,
            approvals=self.approvals, audit=self.audit, responder=responder, transport=self.transport,
            runtime_tools=lambda state: self.registry.runtime_names(network_mode=state.network_mode),
            request_deadline_seconds=request_deadline_seconds,
        )
        self.onebot.on_message = self.pipeline.handle_message
        self.onebot.on_approval = self.pipeline.handle_approval
        self.onebot.on_request = self._deny_unconfigured_request

    async def _deny_unconfigured_request(self, event: OneBotRequestEvent) -> None:
        # Relationship approvals will use a separate owner notification configuration;
        # incoming requests never auto-grant a binding or approve friendship/group access.
        await self.audit.append(event.principal, {
            "action": "relationship_request_denied", "actor": event.actor.storage_key(),
            "status": "denied", "reason_code": "approval_route_unconfigured", "source": "onebot",
        })

    async def close(self) -> None:
        await self.onebot.close()
