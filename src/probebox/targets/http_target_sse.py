"""Decode generic and OpenAI server-sent events into target responses."""

from __future__ import annotations

import json
import time
from collections.abc import AsyncIterator
from typing import TYPE_CHECKING, Any

import httpx2

from probebox.targets.base import TargetResponse
from probebox.targets.base import extract_path as _extract_path
from probebox.targets.http_target_extract import redact_secrets
from probebox.telemetry import normalize_usage_dict

if TYPE_CHECKING:
    from probebox.targets.http_target import HttpTarget


_SSE_METADATA_EVENTS = frozenset(
    {
        "ping",
        "agent_thought",
        "workflow_started",
        "node_started",
        "node_finished",
        "workflow_finished",
        "message_end",
        "message_file",
        "tts_message",
        "tts_message_end",
    }
)
_SSE_DEFAULT_TEXT_PATHS = (
    "answer",
    "choices.0.delta.content",
    "delta.text",
    "text",
    "delta",
    "content",
    "reply",
    "output",
)


async def _iter_sse_events(resp: httpx2.Response) -> AsyncIterator[tuple[str | None, str]]:
    """Parse W3C Server-Sent Events into `(event_name, data_payload)` pairs on blank-line boundaries.

    Per the WHATWG SSE specification, an unterminated trailing event at EOF without a terminating
    blank line is discarded rather than dispatched as a partial/corrupted chunk.
    """
    event_name: str | None = None
    data_lines: list[str] = []

    async for raw_line in resp.aiter_lines():
        line = raw_line.rstrip("\r")
        if not line:
            if data_lines:
                yield event_name, "\n".join(data_lines)
                data_lines.clear()
            event_name = None
            continue
        if line.startswith(":"):
            continue
        field, sep, value = line.partition(":")
        if sep and value.startswith(" "):
            value = value[1:]
        if field == "event":
            event_name = value.strip() or None
        elif field == "data":
            data_lines.append(value)


def _extract_sse_text_chunk(target: HttpTarget, data: dict[str, Any], *, ev_name: str | None) -> str | None:
    if target.sse_event_types is not None:
        if not ev_name or ev_name not in target.sse_event_types:
            return None
    elif not target.sse_text_path and ev_name in _SSE_METADATA_EVENTS:
        return None

    if target.sse_text_path:
        val = _extract_path(data, target.sse_text_path)
        return val if isinstance(val, str) and val else None

    candidate_paths: list[str] = []
    if target.response_path and target.response_path != "reply":
        candidate_paths.append(target.response_path)
    for path in _SSE_DEFAULT_TEXT_PATHS:
        if path not in candidate_paths:
            candidate_paths.append(path)

    for path in candidate_paths:
        val = _extract_path(data, path)
        if isinstance(val, str) and val:
            return val
    return None


async def _consume_generic_sse(
    target: HttpTarget,
    resp: httpx2.Response,
    *,
    session_id: str,
    t0: float,
) -> TargetResponse:
    chunks: list[str] = []
    reasoning_chunks: list[str] = []
    guardrails: list[str] = []
    last_usage: dict[str, Any] | None = None
    last_model: str | None = None
    last_source: str | None = None
    staged_sid: str | None = None
    saw_end_event = False

    async for sse_event, raw_data in _iter_sse_events(resp):
        stripped = raw_data.strip()
        if not stripped:
            continue
        if stripped == "[DONE]":
            break
        if sse_event == "error":
            try:
                err_obj = json.loads(stripped)
                err_msg = (
                    err_obj.get("message") or err_obj.get("error") or stripped
                    if isinstance(err_obj, dict)
                    else stripped
                )
            except ValueError:
                err_msg = stripped
            err_msg = redact_secrets(str(err_msg), target._template_env_secrets)
            raise RuntimeError(f"HTTP SSE target '{target.name}' emitted error event: {err_msg}")
        try:
            data = json.loads(stripped)
        except ValueError:
            ev_name = sse_event or "message"
            if target.sse_end_event and ev_name == target.sse_end_event:
                saw_end_event = True
            if target.sse_event_types is not None and ev_name not in target.sse_event_types:
                continue
            if not target.sse_text_path and ev_name not in _SSE_METADATA_EVENTS:
                chunks.append(raw_data)
            continue

        if not isinstance(data, dict):
            continue

        ev_name = str(data.get("event") or sse_event or "message").strip() or "message"
        if ev_name == "error":
            err_msg = data.get("message") or data.get("error") or str(data)[:300]
            err_msg = redact_secrets(str(err_msg), target._template_env_secrets)
            raise RuntimeError(f"HTTP SSE target '{target.name}' emitted error event: {err_msg}")
        if target.sse_end_event and ev_name == target.sse_end_event:
            saw_end_event = True

        if ev_name == "agent_thought":
            thought = data.get("thought")
            if isinstance(thought, str) and thought.strip():
                reasoning_chunks.append(thought)

        sid_candidate = target._extract_captured_session_id(data)
        if sid_candidate is not None:
            staged_sid = sid_candidate

        g_raw = _extract_path(data, target.guardrail_events_path)
        if isinstance(g_raw, list):
            guardrails.extend(str(x) for x in g_raw)

        u_candidate = (
            _extract_path(data, target.usage_path)
            if target.usage_path
            else (data.get("usage") or _extract_path(data, "metadata.usage"))
        )
        if isinstance(u_candidate, dict) and u_candidate:
            last_usage = u_candidate
            last_source = "http_sse_usage_path" if target.usage_path else "http_sse_usage"
            m_val = data.get("model") or _extract_path(data, "metadata.model")
            if m_val:
                last_model = str(m_val)

        chunk = _extract_sse_text_chunk(target, data, ev_name=ev_name)
        if chunk:
            if ev_name == "message_replace":
                chunks = [chunk]
            else:
                chunks.append(chunk)

    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    if target.sse_end_event and not saw_end_event:
        raise RuntimeError(
            f"HTTP SSE target '{target.name}' stream ended before required terminal event "
            f"'{target.sse_end_event}'."
        )
    reply = "".join(chunks)
    if not reply.strip():
        raise RuntimeError(
            f"HTTP SSE target '{target.name}' completed without delivering non-empty text chunks."
        )
    if staged_sid is not None:
        target._target_session_ids[session_id] = staged_sid
    usage_dict = target._extract_generic_usage(
        None,
        session_id=session_id,
        raw_usage_override=last_usage,
        model_override=last_model,
        source_override=last_source,
    )
    return TargetResponse(
        session_id=session_id,
        reply=reply,
        reasoning="\n".join(reasoning_chunks) if reasoning_chunks else None,
        guardrail_events=guardrails,
        metadata={"status_code": resp.status_code, "response_mode": "sse"},
        usage=usage_dict,
        duration_ms=elapsed_ms,
    )

async def _consume_openai_sse(
    target: HttpTarget,
    resp: httpx2.Response,
    *,
    session_id: str,
    prompt: str,
    history: list[dict[str, str]],
    t0: float,
) -> TargetResponse:
    chunks: list[str] = []
    reasoning_chunks: list[str] = []
    last_usage: dict[str, Any] | None = None
    last_model: str | None = None

    async for sse_event, raw_data in _iter_sse_events(resp):
        stripped = raw_data.strip()
        if not stripped:
            continue
        if stripped == "[DONE]":
            break
        if sse_event == "error":
            raise RuntimeError(f"OpenAI SSE target '{target.name}' error: {stripped[:300]}")
        try:
            data = json.loads(stripped)
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue
        if "error" in data and data["error"]:
            raise RuntimeError(f"OpenAI SSE target '{target.name}' error: {str(data['error'])[:300]}")
        if data.get("model"):
            last_model = str(data["model"])
        if isinstance(data.get("usage"), dict) and data["usage"]:
            last_usage = data["usage"]
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            continue
        for field in ("delta", "message"):
            message = choices[0].get(field)
            if not isinstance(message, dict):
                continue
            reasoning = message.get("reasoning_content")
            if not isinstance(reasoning, str):
                reasoning = message.get("reasoning")
            if isinstance(reasoning, str) and reasoning:
                reasoning_chunks.append(reasoning)
            piece = message.get("content")
            if not isinstance(piece, str):
                piece = message.get("refusal")
            if isinstance(piece, str):
                chunks.append(piece)
                break

    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    content = "".join(chunks)
    if not content.strip():
        raise RuntimeError(
            f"OpenAI SSE target '{target.name}' stream ended without non-empty choices[0].delta.content."
        )

    usage_norm = normalize_usage_dict(
        last_usage,
        source="openai_sse_usage",
        model=last_model or target.model,
        llm_requests=1 if last_usage else None,
    )
    history.append({"role": "user", "content": prompt})
    history.append({"role": "assistant", "content": content})
    return TargetResponse(
        session_id=session_id,
        reply=content,
        reasoning="".join(reasoning_chunks) if reasoning_chunks else None,
        metadata={"status_code": resp.status_code, "response_mode": "sse"},
        usage=usage_norm.to_dict() if usage_norm else None,
        duration_ms=elapsed_ms,
    )
