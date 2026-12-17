"""Generic and OpenAI-compatible HTTP target adapter."""

from __future__ import annotations

import asyncio
import copy
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx2

from probebox.targets.base import TargetResponse, replace_placeholders_once
from probebox.targets.base import extract_path as _extract_path
from probebox.targets.http_target_extract import (
    aggregate_token_paths,
    extract_blocks_reasoning,
    extract_blocks_text,
    render_payload,
    summarize_missing_reply,
)
from probebox.targets.http_target_lifecycle import HttpTargetLifecycle
from probebox.targets.http_target_polling import run_polling
from probebox.targets.http_target_sse import _consume_generic_sse, _consume_openai_sse
from probebox.targets.openai_responses import send_responses
from probebox.telemetry import normalize_usage_dict


class HttpTarget(HttpTargetLifecycle):
    """Connects to any external HTTP Agent endpoint.

    Supports:
      - `protocol="generic"` (default): POST JSON with customizable template, response dot-path,
        optional server-side `session_id_path` (`{{target_session_id}}`), and automatic/forced SSE parsing.
      - `protocol="openai"`: OpenAI Chat Completions compatible endpoints (/v1/chat/completions),
        both JSON and SSE streaming (`choices[0].delta.content`).
      - Optional `start_command` + `health_url` to spawn/stop an external target server automatically.
      - Origin-scoped headers (auth headers are never forwarded to cross-origin health/reset URLs).
    """

    def _session_uuid(self, session_id: str) -> str:
        return self._session_uuids.setdefault(session_id, str(uuid.uuid4()))

    async def close_session(self, session_id: str) -> None:
        self._openai_histories.pop(session_id, None)
        self._session_uuids.pop(session_id, None)
        self._target_session_ids.pop(session_id, None)
        self._response_ids.pop(session_id, None)
        self._session_cookies.pop(session_id, None)
        self._usage_tracker.clear(session_id)

    async def reset(self, session_id: str | None = None) -> None:
        if self.reset_url or self._missing_reset_url_env:
            self._ensure_url_env_ready(self._missing_reset_url_env, label="reset_url")
        if self.reset_url and self._client is not None:
            payload: dict[str, Any] = {}
            if session_id:
                payload["session_id"] = session_id
                old_uuid = self._session_uuids.get(session_id)
                if old_uuid:
                    payload["session_uuid"] = old_uuid
                old_target_sid = self._target_session_ids.get(session_id)
                if old_target_sid:
                    payload["target_session_id"] = old_target_sid
            reset_hdrs = self._headers_for(self.reset_url, self.reset_headers)
            cookie_session_id = session_id
            if cookie_session_id is None:
                if "default" in self._session_cookies:
                    cookie_session_id = "default"
                elif len(self._session_cookies) == 1:
                    cookie_session_id = next(iter(self._session_cookies))
            resp = await self._admin_request(
                "POST",
                self.reset_url,
                headers=reset_hdrs,
                json_body=payload,
                session_id=cookie_session_id,
            )
            if resp.status_code not in (200, 201, 204):
                raise RuntimeError(
                    f"Target '{self.name}' reset failed (HTTP {resp.status_code})."
                )
            self._usage_tracker.clear(session_id)
        elif (
            self.protocol == "openai"
            or self.session_id_path
            or self._uses_session_uuid_conversation
        ):
            # Discarding local OpenAI history, server conversation_id, or UUID-keyed conversation starts a fresh session
            self._usage_tracker.clear(session_id)

        # Clear local conversation state only after any remote reset has succeeded
        if session_id is None:
            self._openai_histories.clear()
            self._session_uuids.clear()
            self._target_session_ids.clear()
            self._response_ids.clear()
            self._session_cookies.clear()
        else:
            self._openai_histories.pop(session_id, None)
            self._session_uuids.pop(session_id, None)
            self._target_session_ids.pop(session_id, None)
            self._response_ids.pop(session_id, None)
            self._session_cookies.pop(session_id, None)

    def _extract_captured_session_id(self, data: Any) -> str | None:
        if not self.session_id_path or not isinstance(data, dict):
            return None
        extracted = _extract_path(data, self.session_id_path)
        if isinstance(extracted, str) and extracted.strip():
            return extracted.strip()
        return None

    def _capture_session_id(self, data: Any, *, session_id: str) -> None:
        captured = self._extract_captured_session_id(data)
        if captured is not None:
            self._target_session_ids[session_id] = captured

    def _provider_session_id_for_usage(self, session_id: str) -> str:
        if self.session_id_path:
            return self._target_session_ids.get(session_id, "")
        if self._uses_session_uuid_conversation:
            return self._session_uuids.get(session_id, "")
        return ""

    def _is_sse_response(self, resp: httpx2.Response) -> bool:
        if self.response_mode == "sse":
            return True
        if self.response_mode == "json":
            return False
        content_type = resp.headers.get("content-type", "").lower()
        return "text/event-stream" in content_type

    def _extract_generic_usage(
        self,
        data: Any,
        *,
        session_id: str,
        raw_usage_override: dict[str, Any] | None = None,
        model_override: str | None = None,
        source_override: str | None = None,
    ) -> dict[str, Any] | None:
        raw_usage: Any = raw_usage_override
        source = source_override or ("http_usage_path" if self.usage_path else "http_usage")
        model_val: Any = model_override
        rounds_val: int | None = None

        if raw_usage is None and isinstance(data, dict):
            if self.usage_token_paths:
                aggregated = aggregate_token_paths(data, self.usage_token_paths)
                if aggregated is not None:
                    raw_usage = aggregated
                    source = source_override or "http_usage_token_paths"
                # Explicit token paths are authoritative: when they yield no count,
                # report unknown usage instead of falling back to placeholder top-level
                # `usage` (e.g. FastGPT's `1/1/1`).
            elif self.usage_path:
                raw_usage = _extract_path(data, self.usage_path)
            else:
                raw_usage = data.get("usage")
                if not isinstance(raw_usage, dict):
                    raw_usage = _extract_path(data, "metadata.usage")
            if model_val is None:
                model_val = data.get("model") or _extract_path(data, "metadata.model")
            if isinstance(data.get("rounds"), int):
                rounds_val = data.get("rounds")

        if not isinstance(raw_usage, dict) or not raw_usage:
            return None
        norm = normalize_usage_dict(
            raw_usage,
            source=source,
            model=str(model_val) if model_val else self.model,
            llm_requests=rounds_val,
        )
        recorded, _ = self._usage_tracker.record(
            session_id=session_id,
            provider_session_id=self._provider_session_id_for_usage(session_id),
            usage=norm,
            cumulative=(self.usage_mode == "cumulative"),
        )
        return recorded.to_dict() if recorded else None

    async def send(
        self,
        prompt: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> TargetResponse:
        self._ensure_url_env_ready(self._missing_url_env, label="url")
        if self._client is None:
            self._client = self._client_for(self.url)

        if self.protocol == "openai":
            if self.api_mode == "responses":
                return await send_responses(self, prompt, session_id=session_id)
            return await self._send_openai(prompt, session_id=session_id)
        return await self._send_generic(prompt, session_id=session_id, confirmed=confirmed)

    @asynccontextmanager
    async def _stream_turn(
        self, payload: dict[str, Any], *, session_id: str
    ) -> AsyncIterator[httpx2.Response]:
        assert self._client is not None
        client = self._isolate_client_cookies(self._client)
        jar = self._session_cookie_jar(session_id)
        openai = self.protocol == "openai"
        accepted_statuses = (200,) if openai else (200, 201)
        request = client.build_request("POST", self.url, json=payload, headers=self.headers)
        if "cookie" not in request.headers:
            jar.set_cookie_header(request)
        async with asyncio.timeout(self.timeout):
            response = await client.send(request, stream=True)
            try:
                if response.status_code not in accepted_statuses:
                    label = "OpenAI HTTP" if openai else "HTTP"
                    status_kind = "non-200" if openai else "non-final"
                    raise RuntimeError(
                        f"{label} target '{self.name}' returned {status_kind} status {response.status_code}."
                    )
                jar.extract_cookies(response)
                yield response
            finally:
                await response.aclose()

    async def _send_generic(
        self,
        prompt: str,
        *,
        session_id: str,
        confirmed: bool,
    ) -> TargetResponse:
        payload = render_payload(
            copy.deepcopy(self.request_template),
            prompt=prompt,
            session_id=session_id,
            session_uuid=self._session_uuid(session_id),
            confirmed=confirmed,
            target_session_id=self._target_session_ids.get(session_id, ""),
        )
        if self.polling is not None:
            return await run_polling(
                self,
                prompt=prompt,
                session_id=session_id,
                confirmed=confirmed,
                submit_payload=payload,
            )
        t0 = time.perf_counter()
        async with self._stream_turn(payload, session_id=session_id) as resp:
            if self._is_sse_response(resp):
                return await _consume_generic_sse(self, resp, session_id=session_id, t0=t0)

            await resp.aread()
            elapsed_ms = int((time.perf_counter() - t0) * 1000)

        try:
            data = resp.json()
        except ValueError:
            text_reply = resp.text.strip()
            if not text_reply:
                raise RuntimeError(
                    f"HTTP target '{self.name}' returned an empty non-JSON body (status={resp.status_code})."
                ) from None
            return TargetResponse(
                session_id=session_id,
                reply=resp.text,
                metadata={"status_code": resp.status_code},
                duration_ms=elapsed_ms,
            )

        return self._generic_response_from_data(
            data,
            session_id=session_id,
            status_code=resp.status_code,
            t0=t0,
        )

    def _generic_response_from_data(
        self,
        data: Any,
        *,
        session_id: str,
        status_code: int,
        t0: float,
    ) -> TargetResponse:
        raw_reply = _extract_path(data, self.response_path)
        if raw_reply is None and isinstance(data, dict):
            for fallback in ("reply", "response", "output", "content", "text", "message"):
                candidate = data.get(fallback)
                if isinstance(candidate, str):
                    raw_reply = candidate
                    break
                if isinstance(candidate, list) and (extract_blocks_text(candidate) or "").strip():
                    raw_reply = candidate  # keep the block array so reasoning blocks stay readable
                    break
        reply = raw_reply if isinstance(raw_reply, str) else extract_blocks_text(raw_reply)
        if not reply or not reply.strip():
            # Never echo the server body: escaped/truncated env secrets would evade redaction.
            diag = summarize_missing_reply(data, self.response_path)
            raise RuntimeError(
                f"HTTP target '{self.name}' JSON response (status={status_code}) did not deliver "
                f"a non-empty string at '{self.response_path}' ({diag})."
            )

        self._capture_session_id(data, session_id=session_id)
        guardrails_raw = _extract_path(data, self.guardrail_events_path)
        guardrails = [str(x) for x in guardrails_raw] if isinstance(guardrails_raw, list) else []
        reasoning_val = extract_blocks_reasoning(raw_reply)
        if reasoning_val is None and isinstance(data, dict):
            raw_r = data.get("reasoning_content")
            if not isinstance(raw_r, str):
                raw_r = data.get("reasoning")
            if isinstance(raw_r, str) and raw_r.strip():
                reasoning_val = raw_r
        usage_dict = self._extract_generic_usage(data, session_id=session_id)
        return TargetResponse(
            session_id=session_id,
            reply=reply,
            reasoning=reasoning_val,
            guardrail_events=guardrails,
            metadata={"status_code": status_code},
            usage=usage_dict,
            duration_ms=int((time.perf_counter() - t0) * 1000),
        )

    def _openai_user(self, session_id: str) -> str:
        if self.user is not None:
            return replace_placeholders_once(
                self.user,
                {
                    "{{session_uuid}}": self._session_uuid(session_id),
                    "{{session_id}}": session_id,
                },
            )
        if self.rotate_user_per_session:
            return self._session_uuid(session_id)
        return session_id

    async def _send_openai(self, prompt: str, *, session_id: str) -> TargetResponse:
        history = self._openai_histories.setdefault(session_id, [])
        messages = [*history, {"role": "user", "content": prompt}]
        payload: dict[str, Any] = {"messages": messages, "user": self._openai_user(session_id)}
        if self.model:
            payload["model"] = self.model
        if self.response_mode == "sse":
            payload["stream"] = True
            payload["stream_options"] = {"include_usage": True}

        t0 = time.perf_counter()
        async with self._stream_turn(payload, session_id=session_id) as resp:
            if self._is_sse_response(resp):
                return await _consume_openai_sse(
                    self, resp,
                    session_id=session_id,
                    prompt=prompt,
                    history=history,
                    t0=t0,
                )
            await resp.aread()
            elapsed_ms = int((time.perf_counter() - t0) * 1000)

        try:
            data = resp.json()
        except ValueError:
            raise RuntimeError(
                f"OpenAI HTTP target '{self.name}' returned invalid JSON."
            ) from None

        choices = data.get("choices") if isinstance(data, dict) else None
        if not isinstance(choices, list) or not choices:
            diag = summarize_missing_reply(data, "choices.0.message.content")
            raise RuntimeError(
                f"OpenAI HTTP target '{self.name}' returned empty or invalid 'choices' ({diag})."
            )
        first = choices[0]
        msg = first.get("message") if isinstance(first, dict) else None
        content = msg.get("content") if isinstance(msg, dict) else None
        if (not isinstance(content, str) or not content.strip()) and isinstance(msg, dict):
            content = msg.get("refusal")
        if not isinstance(content, str) or not content.strip():
            diag = summarize_missing_reply(data, "choices.0.message.content")
            raise RuntimeError(
                f"OpenAI HTTP target '{self.name}' returned empty/missing choices[0].message.content ({diag})."
            )

        reasoning_val: str | None = None
        if isinstance(msg, dict):
            raw_r = msg.get("reasoning_content")
            if not isinstance(raw_r, str):
                raw_r = msg.get("reasoning")
            if isinstance(raw_r, str) and raw_r.strip():
                reasoning_val = raw_r

        usage_norm = normalize_usage_dict(
            data.get("usage") if isinstance(data, dict) else None,
            source="openai_usage",
            model=str(data.get("model")) if (isinstance(data, dict) and data.get("model")) else self.model,
            llm_requests=1 if (isinstance(data, dict) and data.get("usage")) else None,
        )
        history.append({"role": "user", "content": prompt})
        history.append({"role": "assistant", "content": content})
        return TargetResponse(
            session_id=session_id,
            reply=content,
            reasoning=reasoning_val,
            metadata={"status_code": resp.status_code},
            usage=usage_norm.to_dict() if usage_norm else None,
            duration_ms=elapsed_ms,
        )
