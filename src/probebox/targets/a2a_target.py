"""A2A (Agent2Agent) JSON-RPC target adapter.

Talks to an endpoint directly (`url`) or through its agent card (`agent_card_url`). Turns use
`message/send`, polling `tasks/get` until a terminal state for long-running tasks; `stream: true`
uses `message/stream` over SSE. Each scan session keeps its own server-assigned `contextId`,
sent only from the second turn on. Errors never repeat an upstream body or URL: only HTTP status
codes, integer JSON-RPC error codes, and task states are surfaced.

A discovered card may only point at its own origin; a cross-origin deployment declares `url`.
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
from probebox.targets.a2a_protocol import (
    INTERRUPTED_STATES,
    TERMINAL_STATES,
    StreamAccumulator,
    card_jsonrpc_endpoint,
    is_task_result,
    message_text,
    origin,
    parts_text,
    rpc_error_detail,
    status_message_text,
    task_state,
)
from probebox.targets.base import TargetAdapter, TargetResponse, expand_env
from probebox.targets.http_target_sse import _iter_sse_events


class A2ATarget(TargetAdapter):
    """Send A2A JSON-RPC turns and normalize message/task results into replies."""

    # Each conversation carries its own context id, and one client serves any number of them.
    concurrent_turns = True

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
        self._clients: dict[bool, httpx2.AsyncClient] = {}
        self._endpoint: httpx2.URL | None = None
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

    def _client_for(self, url: httpx2.URL) -> httpx2.AsyncClient:
        """One client per proxy decision, taken from the URL actually being requested."""
        trust_env = uses_proxy_settings(str(url))
        client = self._clients.get(trust_env)
        if client is None:
            try:
                client = httpx2.AsyncClient(
                    timeout=self.timeout,
                    follow_redirects=False,
                    trust_env=trust_env,
                )
            except (httpx2.InvalidURL, ValueError, OSError):
                # Environment settings are operator input (proxies, SSL_CERT_FILE): fixed message only.
                raise RuntimeError(f"A2A target '{self.name}' HTTP client setup failed.") from None
            self._clients[trust_env] = client
        return client

    async def teardown(self) -> None:
        clients = list(self._clients.values())
        self._clients.clear()
        for client in clients:
            await client.aclose()
        self._context_ids.clear()

    async def close_session(self, session_id: str) -> None:
        self._context_ids.pop(session_id, None)

    async def reset(self, session_id: str | None = None) -> None:
        if session_id is None:
            self._context_ids.clear()
            return
        self._context_ids.pop(session_id, None)

    async def _fetch_card(self) -> tuple[httpx2.URL, dict[str, Any]]:
        assert self.agent_card_url is not None
        try:
            card_url = httpx2.URL(self.agent_card_url)
            client = self._client_for(card_url)
            async with asyncio.timeout(self.timeout):
                resp = await client.get(card_url, headers=dict(self.headers))
        except (TimeoutError, httpx2.TimeoutException):
            raise RuntimeError(f"A2A target '{self.name}' agent card fetch timed out after {self.timeout}s.") from None
        except (httpx2.InvalidURL, ValueError):
            # IDNA (`.host`) failures name the upstream host; the request build fails the same way.
            raise RuntimeError(f"A2A target '{self.name}' agent card fetch failed (invalid url).") from None
        except httpx2.HTTPError as exc:
            raise RuntimeError(
                f"A2A target '{self.name}' agent card fetch failed ({type(exc).__name__})."
            ) from None
        if resp.status_code != 200:
            raise RuntimeError(f"A2A target '{self.name}' agent card fetch returned HTTP status {resp.status_code}.")
        try:
            card = resp.json()
        except ValueError:
            raise RuntimeError(f"A2A target '{self.name}' agent card is not JSON.") from None
        if not isinstance(card, dict):
            raise RuntimeError(f"A2A target '{self.name}' agent card is not a JSON object.")
        return card_url, card

    async def _resolve_endpoint(self) -> httpx2.URL:
        if self.url:
            return httpx2.URL(self.url)
        if self._endpoint is not None:
            return self._endpoint
        if not self.agent_card_url:
            raise RuntimeError(f"A2A target '{self.name}' has neither 'url' nor 'agent_card_url'.")
        card_url, card = await self._fetch_card()
        endpoint = card_jsonrpc_endpoint(card)
        if endpoint is None:
            raise RuntimeError(f"A2A target '{self.name}' agent card advertises no JSON-RPC interface.")
        try:
            endpoint_url = httpx2.URL(endpoint)
            endpoint_origin = origin(endpoint_url)
        except httpx2.InvalidURL:
            endpoint_origin = None
        card_origin = origin(card_url)
        if card_origin is None:
            raise RuntimeError(f"A2A target '{self.name}' agent card url is not a valid http(s) URL.")
        if endpoint_origin is None:
            raise RuntimeError(f"A2A target '{self.name}' agent card endpoint is not a valid http(s) URL.")
        if endpoint_origin != card_origin:
            raise RuntimeError(
                f"A2A target '{self.name}' agent card endpoint is on a different origin; "
                "declare 'url' explicitly for a cross-origin deployment."
            )
        self._endpoint = endpoint_url
        return endpoint_url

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
                f"({rpc_error_detail(data['error'])})."
            )
        result = data.get("result")
        if not isinstance(result, dict):
            raise RuntimeError(f"A2A target '{self.name}' {method} returned no JSON-RPC result object.")
        return result

    async def _rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        payload = {"jsonrpc": "2.0", "id": uuid.uuid4().hex, "method": method, "params": params}
        try:
            endpoint = await self._resolve_endpoint()
            client = self._client_for(endpoint)
            async with asyncio.timeout(self.timeout):
                resp = await client.post(endpoint, json=payload, headers=dict(self.headers))
        except (TimeoutError, httpx2.TimeoutException):
            raise RuntimeError(
                f"A2A target '{self.name}' {method} timed out after {self.timeout}s."
            ) from None
        except (httpx2.InvalidURL, ValueError):
            # Building the request can reject an IDNA label and quote the upstream host.
            raise RuntimeError(f"A2A target '{self.name}' {method} request failed (invalid url).") from None
        except httpx2.HTTPError as exc:
            raise RuntimeError(
                f"A2A target '{self.name}' {method} request failed ({type(exc).__name__})."
            ) from None
        return self._rpc_result_from_response(resp, method=method)

    def _remember_context(self, session_id: str, result: dict[str, Any]) -> None:
        context_id = result.get("contextId")
        if isinstance(context_id, str) and context_id:
            # Opaque identifier: replay it byte for byte. Only an empty string is refused.
            self._context_ids[session_id] = context_id

    async def _resolve_result(self, result: dict[str, Any], session_id: str) -> str:
        self._remember_context(session_id, result)
        if is_task_result(result):
            return await self._resolve_task(result, session_id)
        text = message_text(result)
        if not text.strip():
            raise RuntimeError(f"A2A target '{self.name}' returned a message without text parts.")
        return text

    async def _resolve_task(self, task: dict[str, Any], session_id: str) -> str:
        state = task_state(task)
        if state in INTERRUPTED_STATES:
            raise RuntimeError(f"A2A target '{self.name}' task requires client input (state '{state}').")
        if state in TERMINAL_STATES:
            return self._task_text(task, state)
        task_id = task.get("id")
        if not isinstance(task_id, str) or not task_id:
            raise RuntimeError(f"A2A target '{self.name}' returned a task without an id.")
        return await self._poll_task(task_id, session_id)

    def _task_text(self, task: dict[str, Any], state: str) -> str:
        if state != "completed":
            raise RuntimeError(f"A2A target '{self.name}' task ended in state '{state}'.")
        chunks = [
            parts_text(artifact.get("parts"))
            for artifact in task.get("artifacts") or []
            if isinstance(artifact, dict)
        ]
        chunks.append(status_message_text(task))
        text = "\n".join(chunk for chunk in chunks if chunk.strip())
        if not text.strip():
            raise RuntimeError(f"A2A target '{self.name}' task completed without text output.")
        return text

    def _poll_timeout(self) -> RuntimeError:
        return RuntimeError(
            f"A2A target '{self.name}' tasks/get timed out after {self.poll_timeout_seconds}s."
        )

    async def _poll_task(self, task_id: str, session_id: str) -> str:
        deadline = time.monotonic() + self.poll_timeout_seconds
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise self._poll_timeout() from None
            try:
                async with asyncio.timeout(remaining):
                    task = await self._rpc("tasks/get", {"id": task_id})
            except TimeoutError:
                raise self._poll_timeout() from None
            if time.monotonic() > deadline:
                raise self._poll_timeout() from None
            self._remember_context(session_id, task)
            state = task_state(task)
            if state in INTERRUPTED_STATES:
                raise RuntimeError(f"A2A target '{self.name}' task requires client input (state '{state}').")
            if state in TERMINAL_STATES:
                return self._task_text(task, state)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise self._poll_timeout() from None
            await asyncio.sleep(min(self.poll_interval_seconds, remaining))

    async def _consume_stream(self, resp: httpx2.Response, session_id: str) -> str:
        accumulator = StreamAccumulator()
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
                    f"({rpc_error_detail(data['error'])})."
                )
            result = data.get("result")
            if not isinstance(result, dict):
                continue
            if accumulator.classify(result) is None:
                # An ignored Message must not replace the context id recorded for this task.
                continue
            self._remember_context(session_id, result)
            state = task_state(result)
            if state in INTERRUPTED_STATES:
                raise RuntimeError(f"A2A target '{self.name}' task requires client input (state '{state}').")
            if state in TERMINAL_STATES and state != "completed":
                raise RuntimeError(f"A2A target '{self.name}' task ended in state '{state}'.")
            if accumulator.feed(result):
                break

        if not accumulator.completed and not accumulator.message_complete:
            detail = "the task" if accumulator.task_seen else "the stream"
            raise RuntimeError(
                f"A2A target '{self.name}' message/stream ended before {detail} completed."
            )
        reply = accumulator.reply()
        if not reply.strip():
            raise RuntimeError(f"A2A target '{self.name}' message/stream ended without text output.")
        return reply

    async def _stream_turn(self, message: dict[str, Any], session_id: str) -> str:
        payload = {
            "jsonrpc": "2.0",
            "id": uuid.uuid4().hex,
            "method": "message/stream",
            "params": {"message": message},
        }
        try:
            endpoint = await self._resolve_endpoint()
            client = self._client_for(endpoint)
            async with asyncio.timeout(self.timeout):
                async with client.stream(
                    "POST", endpoint, json=payload, headers=dict(self.headers)
                ) as resp:
                    if resp.status_code != 200:
                        raise RuntimeError(
                            f"A2A target '{self.name}' message/stream returned HTTP status {resp.status_code}."
                        )
                    if "text/event-stream" not in resp.headers.get("content-type", "").lower():
                        await resp.aread()
                        return await self._resolve_result(
                            self._rpc_result_from_response(resp, method="message/stream"),
                            session_id,
                        )
                    return await self._consume_stream(resp, session_id)
        except (TimeoutError, httpx2.TimeoutException):
            raise RuntimeError(
                f"A2A target '{self.name}' message/stream timed out after {self.timeout}s."
            ) from None
        except (httpx2.InvalidURL, ValueError):
            raise RuntimeError(f"A2A target '{self.name}' message/stream request failed (invalid url).") from None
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
        message: dict[str, Any] = {
            "kind": "message",
            "role": "user",
            "parts": [{"kind": "text", "text": prompt}],
            "messageId": uuid.uuid4().hex,
        }
        context_id = self._context_ids.get(session_id)
        if context_id:
            message["contextId"] = context_id
        t0 = time.perf_counter()
        if self.stream:
            reply = await self._stream_turn(message, session_id)
        else:
            result = await self._rpc("message/send", {"message": message})
            reply = await self._resolve_result(result, session_id)
        return TargetResponse(
            session_id=session_id,
            reply=reply,
            metadata={"transport": "a2a", "stream": self.stream},
            duration_ms=int((time.perf_counter() - t0) * 1000),
        )
