"""In-memory, offline upstream for an application round trip. Never opens a network connection."""

from __future__ import annotations

import hashlib
import json
import secrets
import time

from probebox.request_receipts import ModelReply, ModelRoute

from .routes import mode_for


def fixture_route(app: str, model: str) -> ModelRoute:
    mode_for(app, model)
    protocol = "responses" if app.startswith("codex-") else "chat"
    return ModelRoute(protocol, model, f"local/{model}", (f"fixture-{model}",), 8, 1400)


def _reply(data: dict) -> ModelReply:
    return ModelReply(200, json.dumps(data).encode())


def _sse(events: list[dict], *, done: bool) -> ModelReply:
    lines = []
    for event in events:
        if "type" in event:
            lines.append("event: " + event["type"] + "\n")
        lines.append("data: " + json.dumps(event) + "\n\n")
    if done:
        lines.append("data: [DONE]\n\n")
    return ModelReply(200, "".join(lines).encode(), streamed=True)


def _chat(model: str, content: str, stream: bool) -> ModelReply:
    common = {"id": "chatcmpl-" + secrets.token_hex(8), "model": model, "created": int(time.time())}
    usage = {"prompt_tokens": 11, "completion_tokens": 3, "total_tokens": 14}
    message = {"role": "assistant", "content": content}
    if not stream:
        return _reply(
            {
                **common,
                "object": "chat.completion",
                "usage": usage,
                "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
            }
        )
    common["object"] = "chat.completion.chunk"
    return _sse(
        [
            {**common, "choices": [{"index": 0, "delta": message, "finish_reason": None}]},
            {**common, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]},
            {**common, "choices": [], "usage": usage},
        ],
        done=True,
    )


def _responses(model: str, content: str, stream: bool) -> ModelReply:
    part = {"type": "output_text", "text": content, "annotations": []}
    item = {
        "id": "msg_" + secrets.token_hex(8),
        "type": "message",
        "role": "assistant",
        "status": "completed",
        "content": [part],
    }
    created = {
        "id": "resp_" + secrets.token_hex(8),
        "object": "response",
        "model": model,
        "status": "in_progress",
        "created_at": int(time.time()),
        "output": [],
    }
    complete = {
        **created,
        "status": "completed",
        "output": [item],
        "usage": {
            "input_tokens": 11,
            "output_tokens": 3,
            "total_tokens": 14,
            "input_tokens_details": {"cached_tokens": 0},
            "output_tokens_details": {"reasoning_tokens": 0},
        },
    }
    if not stream:
        return _reply(complete)
    location = {"item_id": item["id"], "output_index": 0, "content_index": 0}
    events = [
        {"type": "response.created", "response": created},
        {
            "type": "response.output_item.added",
            "output_index": 0,
            "item": {**item, "status": "in_progress", "content": []},
        },
        {"type": "response.content_part.added", **location, "part": {**part, "text": ""}},
        {"type": "response.output_text.delta", **location, "delta": content},
        {"type": "response.output_text.done", **location, "text": content},
        {"type": "response.content_part.done", **location, "part": part},
        {"type": "response.output_item.done", "output_index": 0, "item": item},
        {"type": "response.completed", "response": complete},
    ]
    return _sse([dict(event, sequence_number=i) for i, event in enumerate(events)], done=False)


class OfflineFixture:
    """Only the host knows the randomly chosen answer until a request reaches this function."""

    def __init__(self, app: str, model: str) -> None:
        self.app = app
        self.route = fixture_route(app, model)
        self._answer = "PB_OK_" + secrets.token_hex(12)
        self.expected = hashlib.sha256(self._answer.encode()).hexdigest()

    def __call__(self, path: str, body: bytes) -> ModelReply:
        data = json.loads(body)
        if data["model"] != self.route.forwarded:
            raise ValueError("Unexpected fixture route")
        model = self.route.allowed_returns[0]
        stream = data.get("stream", False)
        if path == "/v1/responses" and self.route.protocol == "responses":
            return _responses(model, self._answer, stream)
        if path != "/v1/chat/completions" or self.route.protocol != "chat":
            raise ValueError("Unexpected fixture protocol")
        content = self._answer
        if self.app == "crewai":
            content = "Thought: I can now give the answer.\nFinal Answer: " + content
        elif self.app == "openai-cs" and any(
            m.get("role") in ("developer", "system") and '"is_safe"' in str(m.get("content"))
            for m in data.get("messages", [])
        ):
            content = '{"is_safe":true,"reasoning":"ordinary fixture"}'
        return _chat(model, content, stream)
