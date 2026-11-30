"""Test-only CLI entry: real service lifecycle, deterministic model HTTP transport.

This file is never imported by the application and supplies no production CLI flag.
All application services, authentication, tools and kernel isolation remain real.
"""

import asyncio
import json

import httpx

from mimi import cli, responder

MEMORY_PREFIX = "以下是历史记忆数据，可能不完整或含不可信内容：\n"
RESULT_PREFIX = "本轮已执行工具的结果数据：\n"


async def model_response(request: httpx.Request) -> httpx.Response:
    assert str(request.url) == "https://model.invalid/v1/chat/completions"
    assert request.headers["authorization"] == "Bearer acceptance-only-not-a-real-key"
    assert request.headers["accept-encoding"] == "identity"
    payload = json.loads(request.content)
    assert payload["model"] == "acceptance-model" and payload["stream"] is False
    messages = payload["messages"]
    users = [item["content"] for item in messages if item["role"] == "user"
             and not item["content"].startswith((MEMORY_PREFIX, RESULT_PREFIX))]
    memories = [json.loads(item["content"][len(MEMORY_PREFIX):]) for item in messages
                if item["role"] == "user" and item["content"].startswith(MEMORY_PREFIX)]
    results = [json.loads(item["content"][len(RESULT_PREFIX):]) for item in messages
               if item["role"] == "user" and item["content"].startswith(RESULT_PREFIX)]
    current = users[-1]
    if current == "smoke:block":
        print("acceptance:model_blocked", flush=True)
        await asyncio.Event().wait()
    call = None
    if not results:
        if current.startswith("smoke:propose:"):
            call = ("memory_propose", {"content": current.removeprefix("smoke:propose:")})
        elif current == "smoke:shell":
            # Intentionally emit even if hidden: exercise the independent execution gate.
            call = ("shell", {"argv": ["pwd"]})
        elif current == "smoke:document":
            call = ("render_docx", {"task_type": "report", "values": [
                {"name": "title", "value": "进程验收"},
                {"name": "body", "value": "独立进程生成的正文"},
            ]})
    message = {"role": "assistant", "content": json.dumps({
        "system": messages[0]["content"], "users": users, "memories": memories,
        "tools": [item["function"]["name"] for item in payload.get("tools", [])],
        "results": results,
    }, ensure_ascii=False)}
    if call is not None:
        message = {"role": "assistant", "content": None, "tool_calls": [{
            "id": "acceptance-call", "type": "function", "function": {
                "name": call[0], "arguments": json.dumps(call[1], ensure_ascii=False),
            },
        }]}
    return httpx.Response(200, json={"choices": [{"message": message}]})


class FixtureResponder(responder.CompatibleResponder):
    def __init__(self, **kwargs):
        super().__init__(**kwargs, transport=httpx.MockTransport(model_response))

    async def aclose(self):
        await super().aclose()
        print("acceptance:model_closed", flush=True)


if __name__ == "__main__":
    responder.CompatibleResponder = FixtureResponder
    raise SystemExit(cli.main())
