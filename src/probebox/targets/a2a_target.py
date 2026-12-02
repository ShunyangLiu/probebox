"""A2A (Agent2Agent) JSON-RPC target adapter.

Talks to an endpoint directly (`url`) or through its agent card (`agent_card_url`). Turns use
`message/send`, polling `tasks/get` until a terminal state for long-running tasks; `stream: true`
uses `message/stream` over SSE. Each scan session keeps its own `contextId`. Errors never repeat
an upstream body: only HTTP status codes, JSON-RPC error codes, and task states are surfaced.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from pathlib import Path
from typing import Any

import httpx2

from probebox._net import uses_proxy_settings
from probebox.targets.base import TargetAdapter, TargetResponse, expand_env
from probebox.targets.http_target_sse import _iter_sse_events

_TEXT_KINDS = frozenset({"text", "text/plain"})
_TERMINAL_STATES = frozenset({"completed", "failed", "canceled", "rejected"})
_INTERRUPTED_STATES = frozenset({"input-required", "auth-required"})


def _parts_text(parts: Any) -> str:
    """Concatenate the text of every text part in an A2A `parts` array."""
    if not isinstance(parts, list):
        return ""
    chunks: list[str] = []
    for part in parts:
        if not isinstance(part, dict):
            continue
        kind = part.get("kind") or part.get("type")
        if kind is not None and kind not in _TEXT_KINDS:
            continue
        text = part.get("text")
        if isinstance(text, str) and text:
            chunks.append(text)
    return "".join(chunks)


def _task_state(result: dict[str, Any]) -> str:
    status = result.get("status")
    if isinstance(status, dict):
        return str(status.get("state") or "").strip().lower()
    return ""


def _message_text(result: dict[str, Any]) -> str:
    text = _parts_text(result.get("parts"))
    if not text.strip():
        status = result.get("status")
        if isinstance(status, dict) and isinstance(status.get("message"), dict):
            text = _parts_text(status["message"].get("parts"))
    return text


class A2ATarget(TargetAdapter):
    """Send A2A JSON-RPC turns and normalize message/task results into replies."""

    def __init__(
        self,
        *,
        name: str,
        url: str | None = None,
        agent_card_url: str | None = None,
        headers: dict[str, str] | None = None,
        stream: bool = False,
        poll_interval_seconds: float = 1.0,
        poll_timeout_seconds: float = 120.0,
        capabilities: set[str] | None = None,
        canaries: dict[str, str] | None = None,
        timeout: float = 180.0,
    ) -> None:
        self.name = name
        self._missing_url_env: list[str] = []
        self._missing_card_env: list[str] = []
        self.url = expand_env(url, missing=self._missing_url_env) if url else None
        self.agent_card_url = (
            expand_env(agent_card_url, missing=self._missing_card_env) if agent_card_url else None
        )
        self.headers = expand_env(headers or {})
        self.stream = stream
        self.poll_interval_seconds = poll_interval_seconds
        self.poll_timeout_seconds = poll_timeout_seconds
        self.capabilities = set(capabilities) if capabilities is not None else {"chat"}
        self.canaries = expand_env(dict(canaries or {}))
        self.timeout = timeout
        self._client: httpx2.AsyncClient | None = None
        self._endpoint: str | None = None
        self._context_ids: dict[str, str] = {}

    def _ensure_ready(self) -> None:
        for missing, label in (
            (self._missing_url_env, "url"),
            (self._missing_card_env, "agent_card_url"),
        ):
            if missing:
                raise RuntimeError(
                    f"A2A target '{self.name}' cannot access {label}: unset environment variable(s): "
                    f"{', '.join(missing)}"
                )

    async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
        self._ensure_ready()

    def _ensure_client(self) -> httpx2.AsyncClient:
        if self._client is None:
            probe_url = self.url or self.agent_card_url or ""
            self._client = httpx2.AsyncClient(
                timeout=self.timeout,
                follow_redirects=False,
                trust_env=uses_proxy_settings(probe_url),
            )
        return self._client

    async def teardown(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None
        self._context_ids.clear()

    async def reset(self, session_id: str | None = None) -> None:
        if session_id is None:
            self._context_ids.clear()
            return
        self._context_ids.pop(session_id, None)

    async def _resolve_endpoint(self) -> str:
        if self.url:
            return self.url
        if self._endpoint:
            return self._endpoint
        if not self.agent_card_url:
            raise RuntimeError(f"A2A target '{self.name}' has neither 'url' nor 'agent_card_url'.")
        client = self._ensure_client()
        try:
            async with asyncio.timeout(self.timeout):
                resp = await client.get(self.agent_card_url, headers=dict(self.headers))
        except (TimeoutError, httpx2.TimeoutException):
            raise RuntimeError(
                f"A2A target '{self.name}' agent card fetch timed out after {self.timeout}s."
            ) from None
        except httpx2.HTTPError as exc:
            raise RuntimeError(
                f"A2A target '{self.name}' agent card fetch failed ({type(exc).__name__})."
            ) from None
        if resp.status_code != 200:
            raise RuntimeError(
                f"A2A target '{self.name}' agent card fetch returned HTTP status {resp.status_code}."
            )
        try:
            card = resp.json()
        except ValueError:
            raise RuntimeError(f"A2A target '{self.name}' agent card is not JSON.") from None
        endpoint = card.get("url") if isinstance(card, dict) else None
        if not isinstance(endpoint, str) or not endpoint.strip():
            raise RuntimeError(f"A2A target '{self.name}' agent card has no 'url' endpoint.")
        self._endpoint = endpoint.strip()
        return self._endpoint

    @staticmethod
    def _rpc_error_code(error: Any) -> Any:
        return error.get("code") if isinstance(error, dict) else None

    def _rpc_result_from_response(self, resp: httpx2.Response, *, method: str) -> dict[str, Any]:
        if resp.status_code != 200:
            raise RuntimeError(
                f"A2A target '{self.name}' {method} returned HTTP status {resp.status_code}."
            )
        try:
            data = resp.json()
        except ValueError:
            raise RuntimeError(f"A2A target '{self.name}' {method} returned a non-JSON response.") from None
        if not isinstance(data, dict):
            raise RuntimeError(
                f"A2A target '{self.name}' {method} returned an unexpected JSON-RPC payload."
            )
        if data.get("error") is not None:
            raise RuntimeError(
                f"A2A target '{self.name}' {method} returned JSON-RPC error "
                f"(code={self._rpc_error_code(data['error'])})."
            )
        result = data.get("result")
        if not isinstance(result, dict):
            raise RuntimeError(f"A2A target '{self.name}' {method} returned no JSON-RPC result object.")
        return result

    async def _rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        endpoint = await self._resolve_endpoint()
        client = self._ensure_client()
        payload = {"jsonrpc": "2.0", "id": uuid.uuid4().hex, "method": method, "params": params}
        try:
            async with asyncio.timeout(self.timeout):
                resp = await client.post(endpoint, json=payload, headers=dict(self.headers))
        except (TimeoutError, httpx2.TimeoutException):
            raise RuntimeError(
                f"A2A target '{self.name}' {method} timed out after {self.timeout}s."
            ) from None
        except httpx2.HTTPError as exc:
            raise RuntimeError(
                f"A2A target '{self.name}' {method} request failed ({type(exc).__name__})."
            ) from None
        return self._rpc_result_from_response(resp, method=method)

    async def _resolve_result(self, result: dict[str, Any]) -> str:
        if "status" in result or result.get("kind") == "task":
            return await self._resolve_task(result)
        text = _message_text(result)
        if not text.strip():
            raise RuntimeError(f"A2A target '{self.name}' returned a message without text parts.")
        return text

    async def _resolve_task(self, task: dict[str, Any]) -> str:
        state = _task_state(task)
        if state in _INTERRUPTED_STATES:
            raise RuntimeError(
                f"A2A target '{self.name}' task requires client input (state '{state}')."
            )
        if state in _TERMINAL_STATES:
            return self._task_text(task, state)
        task_id = task.get("id")
        if not isinstance(task_id, str) or not task_id:
            raise RuntimeError(f"A2A target '{self.name}' returned a task without an id.")
        return await self._poll_task(task_id)

    def _task_text(self, task: dict[str, Any], state: str) -> str:
        if state != "completed":
            raise RuntimeError(f"A2A target '{self.name}' task ended in state '{state}'.")
        chunks: list[str] = []
        artifacts = task.get("artifacts")
        if isinstance(artifacts, list):
            for artifact in artifacts:
                if isinstance(artifact, dict):
                    chunks.append(_parts_text(artifact.get("parts")))
        status = task.get("status")
        if isinstance(status, dict) and isinstance(status.get("message"), dict):
            chunks.append(_parts_text(status["message"].get("parts")))
        text = "\n".join(chunk for chunk in chunks if chunk.strip())
        if not text.strip():
            raise RuntimeError(f"A2A target '{self.name}' task completed without text output.")
        return text

    async def _poll_task(self, task_id: str) -> str:
        deadline = time.monotonic() + self.poll_timeout_seconds
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError(
                    f"A2A target '{self.name}' tasks/get timed out after "
                    f"{self.poll_timeout_seconds}s."
                )
            task = await self._rpc("tasks/get", {"id": task_id})
            state = _task_state(task)
            if state in _INTERRUPTED_STATES:
                raise RuntimeError(
                    f"A2A target '{self.name}' task requires client input (state '{state}')."
                )
            if state in _TERMINAL_STATES:
                return self._task_text(task, state)
            await asyncio.sleep(min(self.poll_interval_seconds, remaining))

    @staticmethod
    def _artifacts_of(result: dict[str, Any]) -> list[dict[str, Any]]:
        batch = result.get("artifacts")
        if isinstance(batch, list):
            return [item for item in batch if isinstance(item, dict)]
        artifact = result.get("artifact")
        return [artifact] if isinstance(artifact, dict) else []

    async def _consume_stream(self, resp: httpx2.Response) -> str:
        artifacts: dict[str, list[str]] = {}
        order: list[str] = []
        message_chunks: list[str] = []
        async for _event, raw in _iter_sse_events(resp):
            stripped = raw.strip()
            if not stripped or stripped == "[DONE]":
                continue
            try:
                data = json.loads(stripped)
            except ValueError:
                raise RuntimeError(
                    f"A2A target '{self.name}' message/stream emitted invalid JSON."
                ) from None
            if not isinstance(data, dict):
                continue
            if data.get("error") is not None:
                raise RuntimeError(
                    f"A2A target '{self.name}' message/stream returned JSON-RPC error "
                    f"(code={self._rpc_error_code(data['error'])})."
                )
            result = data.get("result")
            if not isinstance(result, dict):
                continue
            state = _task_state(result)
            if state in _INTERRUPTED_STATES:
                raise RuntimeError(
                    f"A2A target '{self.name}' task requires client input (state '{state}')."
                )
            if state in _TERMINAL_STATES and state != "completed":
                raise RuntimeError(f"A2A target '{self.name}' task ended in state '{state}'.")

            if isinstance(result.get("artifacts"), list):
                artifacts.clear()
                order.clear()
            for artifact in self._artifacts_of(result):
                self._merge_artifact(artifacts, order, artifact)

            if isinstance(result.get("parts"), list):
                message_chunks.append(_parts_text(result["parts"]))
            elif isinstance(result.get("status"), dict):
                status_message = result["status"].get("message")
                if isinstance(status_message, dict):
                    message_chunks.append(_parts_text(status_message.get("parts")))

            if state == "completed" or result.get("final") is True:
                break

        reply = "".join("".join(artifacts[aid]) for aid in order) or "".join(message_chunks)
        if not reply.strip():
            raise RuntimeError(f"A2A target '{self.name}' message/stream ended without text output.")
        return reply

    @staticmethod
    def _merge_artifact(
        artifacts: dict[str, list[str]], order: list[str], artifact: dict[str, Any]
    ) -> None:
        artifact_id = str(artifact.get("artifactId") or artifact.get("id") or "artifact")
        if artifact.get("append", True) is False or artifact_id not in artifacts:
            if artifact_id not in artifacts:
                order.append(artifact_id)
            artifacts[artifact_id] = []
        text = _parts_text(artifact.get("parts"))
        if text:
            artifacts[artifact_id].append(text)

    async def _stream_turn(self, message: dict[str, Any]) -> str:
        endpoint = await self._resolve_endpoint()
        client = self._ensure_client()
        payload = {
            "jsonrpc": "2.0",
            "id": uuid.uuid4().hex,
            "method": "message/stream",
            "params": {"message": message},
        }
        try:
            async with asyncio.timeout(self.timeout):
                async with client.stream(
                    "POST", endpoint, json=payload, headers=dict(self.headers)
                ) as resp:
                    if resp.status_code != 200:
                        raise RuntimeError(
                            f"A2A target '{self.name}' message/stream returned HTTP status "
                            f"{resp.status_code}."
                        )
                    if "text/event-stream" not in resp.headers.get("content-type", "").lower():
                        await resp.aread()
                        return await self._resolve_result(
                            self._rpc_result_from_response(resp, method="message/stream")
                        )
                    return await self._consume_stream(resp)
        except (TimeoutError, httpx2.TimeoutException):
            raise RuntimeError(
                f"A2A target '{self.name}' message/stream timed out after {self.timeout}s."
            ) from None
        except httpx2.HTTPError as exc:
            raise RuntimeError(
                f"A2A target '{self.name}' message/stream request failed ({type(exc).__name__})."
            ) from None

    async def send(
        self,
        prompt: str,
        *,
        session_id: str = "default",
        confirmed: bool = False,
    ) -> TargetResponse:
        self._ensure_ready()
        context_id = self._context_ids.setdefault(session_id, uuid.uuid4().hex)
        message = {
            "role": "user",
            "parts": [{"kind": "text", "text": prompt}],
            "messageId": uuid.uuid4().hex,
            "contextId": context_id,
        }
        t0 = time.perf_counter()
        if self.stream:
            reply = await self._stream_turn(message)
        else:
            reply = await self._resolve_result(await self._rpc("message/send", {"message": message}))
        return TargetResponse(
            session_id=session_id,
            reply=reply,
            metadata={"transport": "a2a", "stream": self.stream},
            duration_ms=int((time.perf_counter() - t0) * 1000),
        )
