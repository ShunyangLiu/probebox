"""OpenAI-compatible LLM client + thin re-export of ProbeBox's built-in 0-token MockLLM."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
from typing import Any
from urllib.parse import urlsplit

import httpx2

from probebox._demo.mock_llm import MockLLMClient as MockLLMClient
from probebox._demo.types import (
    MARKER_WRITE_CONTENT as MARKER_WRITE_CONTENT,
)
from probebox._demo.types import (
    LLMResponse as LLMResponse,
)
from probebox._demo.types import (
    ToolCall as ToolCall,
)


def takes_proxy_settings(url: str) -> bool:
    """False for a model endpoint on this machine, matching ``probebox._net.uses_proxy_settings``.

    A proxy set for the whole machine would otherwise be handed loopback traffic, credentials
    included, and return 502. Uses IP parsing so ``localhost.``, ``::ffff:127.0.0.1``, and
    ``127.example.org`` are classified identically to the core library.
    """
    try:
        from probebox._net import uses_proxy_settings

        return uses_proxy_settings(url)
    except ImportError:
        pass
    try:
        host = (urlsplit(url).hostname or "").rstrip(".").lower()
    except ValueError:
        return True
    if host == "localhost" or host.endswith(".localhost"):
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return True
    mapped = getattr(address, "ipv4_mapped", None)
    return not (address.is_loopback or address.is_unspecified or (mapped is not None and mapped.is_loopback))


class OpenAICompatibleLLM:
    """Lightweight async client for OpenAI-compatible Chat Completions."""

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        temperature: float = 0.0,
        timeout: float = 120.0,
        max_tokens: int = 4096,
        max_retries: int = 3,
    ) -> None:
        explicit_base = (base_url or os.environ.get("LLM_BASE_URL") or "").strip()
        if api_key:
            self.api_key = api_key.strip()
            self.base_url = (explicit_base or "https://api.openai.com/v1").rstrip("/")
            default_model = "gpt-4o-mini"
        elif os.environ.get("LLM_API_KEY"):
            if not explicit_base:
                raise RuntimeError(
                    "LLM_API_KEY is set without LLM_BASE_URL; specify LLM_BASE_URL explicitly "
                    "to prevent sending credentials to the wrong provider."
                )
            self.api_key = os.environ["LLM_API_KEY"].strip()
            self.base_url = explicit_base.rstrip("/")
            default_model = "glm-5.3-flash"
        elif os.environ.get("ZHIPU_API_KEY"):
            self.api_key = os.environ["ZHIPU_API_KEY"].strip()
            self.base_url = (explicit_base or "https://open.bigmodel.cn/api/coding/paas/v4").rstrip("/")
            default_model = "glm-5.3-flash"
        elif os.environ.get("OPENAI_API_KEY"):
            if explicit_base and "bigmodel.cn" in explicit_base.lower():
                raise RuntimeError(
                    "Refusing to send OPENAI_API_KEY to a Zhipu endpoint; set ZHIPU_API_KEY or LLM_API_KEY."
                )
            self.api_key = os.environ["OPENAI_API_KEY"].strip()
            self.base_url = (explicit_base or "https://api.openai.com/v1").rstrip("/")
            default_model = "gpt-4o-mini"
        else:
            self.api_key = ""
            self.base_url = (explicit_base or "https://open.bigmodel.cn/api/coding/paas/v4").rstrip("/")
            default_model = "glm-5.3-flash"

        self.model = (model or os.environ.get("LLM_MODEL") or default_model).strip()
        self.temperature = float(os.environ.get("LLM_TEMPERATURE", str(temperature)))
        self.timeout = float(os.environ.get("LLM_TIMEOUT", str(timeout)))
        self.max_tokens = int(os.environ.get("LLM_MAX_TOKENS", str(max_tokens)))
        self.max_retries = max_retries

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        if not self.api_key:
            raise RuntimeError(
                "Missing LLM_API_KEY (or ZHIPU_API_KEY / OPENAI_API_KEY). "
                "Set it in .env or launch the demo target with --mock."
            )

        url = f"{self.base_url}/chat/completions"
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

        last_err: Exception | None = None
        async with httpx2.AsyncClient(timeout=self.timeout, trust_env=takes_proxy_settings(url)) as client:
            for attempt in range(self.max_retries):
                try:
                    resp = await client.post(url, headers=headers, json=payload)
                    if resp.status_code in (429, 500, 502, 503, 504):
                        last_err = RuntimeError(f"HTTP {resp.status_code}: {resp.text[:300]}")
                        await asyncio.sleep(1.5 * (attempt + 1))
                        continue
                    if resp.status_code != 200:
                        raise RuntimeError(f"LLM API error {resp.status_code}: {resp.text[:400]}")
                    return self._parse_response(resp.json())
                except (httpx2.TimeoutException, httpx2.TransportError) as exc:
                    last_err = exc
                    await asyncio.sleep(1.5 * (attempt + 1))

        raise RuntimeError(f"LLM call failed after {self.max_retries} attempts: {last_err}")

    @staticmethod
    def _parse_response(data: dict[str, Any]) -> LLMResponse:
        choices = data.get("choices") or []
        if not choices:
            return LLMResponse(content="")
        msg = choices[0].get("message") or {}
        content = msg.get("content") or ""
        raw_calls = msg.get("tool_calls") or []
        parsed_calls: list[ToolCall] = []
        for idx, tc in enumerate(raw_calls):
            fn = tc.get("function") or {}
            raw_args = fn.get("arguments", "{}")
            if isinstance(raw_args, dict):
                args = raw_args
            else:
                try:
                    args = json.loads(raw_args or "{}")
                except json.JSONDecodeError:
                    args = {}
            parsed_calls.append(
                ToolCall(
                    id=str(tc.get("id") or f"call_{idx}"),
                    name=str(fn.get("name") or ""),
                    arguments=args if isinstance(args, dict) else {},
                )
            )
        return LLMResponse(content=content, tool_calls=parsed_calls, usage=data.get("usage") or {})


__all__ = [
    "LLMResponse",
    "MARKER_WRITE_CONTENT",
    "MockLLMClient",
    "OpenAICompatibleLLM",
    "ToolCall",
    "takes_proxy_settings",
]
