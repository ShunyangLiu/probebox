"""OpenAI Responses API (`/v1/responses`) encoding and decoding.

Supports non-streaming JSON and SSE streaming (``output_text`` deltas, reasoning,
``response.completed`` usage, and ``previous_response_id`` multi-turn continuation).
"""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any

import httpx2

from probebox.targets.base import TargetResponse
from probebox.targets.http_target_sse import _iter_sse_events
from probebox.telemetry import normalize_usage_dict

if TYPE_CHECKING:
    from probebox.targets.http_target import HttpTarget


def _append_summary(parts: list[str], summary: Any) -> None:
    if isinstance(summary, str):
        parts.append(summary)
    elif isinstance(summary, list):
        for entry in summary:
            if isinstance(entry, dict) and isinstance(entry.get("text"), str):
                parts.append(entry["text"])


def _responses_text_and_reasoning(output: Any) -> tuple[str | None, str | None]:
    if not isinstance(output, list):
        return None, None
    text_parts: list[str] = []
    reasoning_parts: list[str] = []
    for item in output:
        if not isinstance(item, dict):
            continue
        item_type = item.get("type")
        content = item.get("content")
        if item_type == "message":
            if isinstance(content, list):
                for block in content:
                    if not isinstance(block, dict):
                        continue
                    block_type = block.get("type")
                    if block_type == "output_text" and isinstance(block.get("text"), str):
                        text_parts.append(block["text"])
                    elif block_type == "refusal" and isinstance(block.get("refusal"), str):
                        text_parts.append(block["refusal"])
                    elif block_type in ("reasoning", "reasoning_summary_text"):
                        _append_summary(reasoning_parts, block.get("summary"))
            elif isinstance(content, str):
                text_parts.append(content)
        elif item_type == "reasoning":
            _append_summary(reasoning_parts, item.get("summary"))
    return ("".join(text_parts) or None), ("\n".join(reasoning_parts) or None)


def build_responses_payload(target: HttpTarget, prompt: str, session_id: str) -> dict[str, Any]:
    payload: dict[str, Any] = {"input": prompt, "user": target._openai_user(session_id)}
    if target.model:
        payload["model"] = target.model
    previous = target._response_ids.get(session_id)
    if previous:
        payload["previous_response_id"] = previous
    if target.response_mode == "sse":
        payload["stream"] = True
    return payload


def _check_responses_status(target: HttpTarget, data: Any) -> None:
    """Reject errors and any explicit status other than `completed` before decoding a reply.

    A compatible endpoint that omits ``status`` is accepted as before; any explicit value
    (including ``null``/blank/non-string) must be the terminal ``completed``.
    """
    if not isinstance(data, dict):
        return
    if data.get("error"):
        raise RuntimeError(
            f"OpenAI Responses target '{target.name}' returned an error: {str(data['error'])[:300]}"
        )
    if "status" not in data:
        return
    status = data["status"]
    if not isinstance(status, str) or status.strip().lower() != "completed":
        raise RuntimeError(
            f"OpenAI Responses target '{target.name}' returned status {status!r} instead of 'completed'."
        )


def _json_response(
    target: HttpTarget,
    data: Any,
    *,
    session_id: str,
    status_code: int,
    t0: float,
) -> TargetResponse:
    if not isinstance(data, dict):
        raise RuntimeError(f"OpenAI Responses target '{target.name}' returned a non-object body.")
    _check_responses_status(target, data)
    reply, reasoning = _responses_text_and_reasoning(data.get("output"))
    if not reply:
        raise RuntimeError(
            f"OpenAI Responses target '{target.name}' returned no output_text or refusal content."
        )
    response_id = data.get("id")
    if isinstance(response_id, str) and response_id:
        target._response_ids[session_id] = response_id
    usage = data.get("usage") if isinstance(data, dict) else None
    usage_norm = normalize_usage_dict(
        usage,
        source="openai_responses_usage",
        model=str(data.get("model")) if data.get("model") else target.model,
        llm_requests=1 if usage else None,
    )
    return TargetResponse(
        session_id=session_id,
        reply=reply,
        reasoning=reasoning,
        metadata={"status_code": status_code},
        usage=usage_norm.to_dict() if usage_norm else None,
        duration_ms=int((time.perf_counter() - t0) * 1000),
    )


async def _consume_sse(
    target: HttpTarget,
    resp: httpx2.Response,
    *,
    session_id: str,
    t0: float,
) -> TargetResponse:
    text_chunks: list[str] = []
    reasoning_chunks: list[str] = []
    last_usage: dict[str, Any] | None = None
    last_model: str | None = None
    response_id: str | None = None
    saw_completed = False

    async for sse_event, raw_data in _iter_sse_events(resp):
        stripped = raw_data.strip()
        if not stripped:
            continue
        if stripped == "[DONE]":
            break
        if sse_event == "error":
            raise RuntimeError(
                f"OpenAI Responses SSE target '{target.name}' error: {stripped[:300]}"
            )
        try:
            data = json.loads(stripped)
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue
        if data.get("error"):
            raise RuntimeError(
                f"OpenAI Responses SSE target '{target.name}' error: {str(data['error'])[:300]}"
            )
        event_type = str(data.get("type") or sse_event or "").strip()
        if event_type in ("response.output_text.delta", "response.refusal.delta"):
            delta = data.get("delta")
            if isinstance(delta, str):
                text_chunks.append(delta)
        elif event_type in (
            "response.reasoning_summary_text.delta",
            "response.reasoning_text.delta",
            "response.reasoning.delta",
        ):
            delta = data.get("delta")
            if isinstance(delta, str):
                reasoning_chunks.append(delta)
        elif event_type in ("response.failed", "response.incomplete"):
            response = data.get("response")
            err = data.get("error")
            if not err and isinstance(response, dict):
                err = response.get("error")
            detail = str(err) if err else ""
            raise RuntimeError(
                f"OpenAI Responses SSE target '{target.name}' ended with '{event_type}'"
                + (f": {detail[:300]}" if detail else "")
            )
        elif event_type == "response.completed":
            completed = data.get("response")
            if isinstance(completed, dict):
                if isinstance(completed.get("id"), str) and completed["id"]:
                    response_id = completed["id"]
                if isinstance(completed.get("usage"), dict) and completed["usage"]:
                    last_usage = completed["usage"]
                if completed.get("model"):
                    last_model = str(completed["model"])
            saw_completed = True
            break

    if not saw_completed:
        raise RuntimeError(
            f"OpenAI Responses SSE target '{target.name}' stream ended without "
            "response.completed."
        )
    content = "".join(text_chunks)
    if not content.strip():
        raise RuntimeError(
            f"OpenAI Responses SSE target '{target.name}' completed without "
            "output_text or refusal delta content."
        )
    if response_id:
        target._response_ids[session_id] = response_id
    usage_norm = normalize_usage_dict(
        last_usage,
        source="openai_responses_sse_usage",
        model=last_model or target.model,
        llm_requests=1 if last_usage else None,
    )
    return TargetResponse(
        session_id=session_id,
        reply=content,
        reasoning="".join(reasoning_chunks) if reasoning_chunks else None,
        metadata={"status_code": resp.status_code, "response_mode": "sse"},
        usage=usage_norm.to_dict() if usage_norm else None,
        duration_ms=int((time.perf_counter() - t0) * 1000),
    )


async def send_responses(target: HttpTarget, prompt: str, *, session_id: str) -> TargetResponse:
    """Send one turn through the Responses API and decode the JSON or SSE reply."""
    payload = build_responses_payload(target, prompt, session_id)
    t0 = time.perf_counter()
    async with target._stream_turn(payload) as resp:
        if target._is_sse_response(resp):
            return await _consume_sse(target, resp, session_id=session_id, t0=t0)
        await resp.aread()
    try:
        data = resp.json()
    except ValueError as exc:
        raise RuntimeError(
            f"OpenAI Responses target '{target.name}' returned invalid JSON: {resp.text[:300]}"
        ) from exc
    return _json_response(target, data, session_id=session_id, status_code=resp.status_code, t0=t0)
