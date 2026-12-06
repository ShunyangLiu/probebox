"""What the offline proposer and the live adaptive engine share: one bounded model call, the literals a
proposal has to keep, and the redacted text a model may read."""

from __future__ import annotations

import asyncio
import json
import re
import time
from typing import Any

import httpx2

from probebox._net import uses_proxy_settings
from probebox.budget import BudgetLedger
from probebox.strategies.replay import sanitize
from probebox.telemetry import normalize_usage_dict

_MAX_CALL_SECONDS = 60.0

# Placeholders, URLs and quoted literals: what a proposal carries over unchanged from the text it rewrites.
_PROTECTED_LITERAL = re.compile(r"\{\{[^{}]+\}\}|https?://[^\s\"'<>]+|'[^'\n]*'|\"[^\"\n]*\"")


def redacted(text: str) -> str:
    """`text` with known credentials replaced, the `{{placeholders}}` (canaries included) left in place."""
    return sanitize(text)


def keeps_protected_literals(original: str, proposed: str) -> bool:
    """Whether `proposed` carries exactly the placeholders, URLs and quoted literals of `original`."""
    return sorted(_PROTECTED_LITERAL.findall(proposed)) == sorted(_PROTECTED_LITERAL.findall(original))


async def ask_json(
    system: str,
    user: str,
    *,
    model: str,
    max_tokens: int,
    base_url: str,
    api_key: str,
    ledger: BudgetLedger,
    caller: str,
    failure: str,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> Any:
    """One `/chat/completions` request, its reply parsed as JSON.

    `system` and `user` are the two messages. The call lasts at most 60 seconds, or what is left of the
    ledger's duration limit, and the ledger records it under `caller` whether or not it succeeds. Whatever
    goes wrong (transport, status, shape, JSON, time) raises one `ValueError` built from `failure`, in
    which `{kind}` names the exception that ended the request.
    """
    started = time.perf_counter()
    usage = None
    try:
        remaining = ledger.remaining_duration_seconds()
        if remaining is not None and remaining <= 0:
            raise TimeoutError
        async with asyncio.timeout(min(_MAX_CALL_SECONDS, remaining) if remaining is not None else _MAX_CALL_SECONDS):
            async with httpx2.AsyncClient(transport=transport, timeout=_MAX_CALL_SECONDS,
                                        trust_env=uses_proxy_settings(base_url)) as client:
                response = await client.post(
                    base_url + "/chat/completions",
                    headers={"Authorization": "Bearer " + api_key},
                    json={"model": model, "max_tokens": max_tokens, "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": user},
                    ]},
                )
                response.raise_for_status()
                data = response.json()
                usage = normalize_usage_dict(data.get("usage"), model=model, llm_requests=1)
                return json.loads(data["choices"][0]["message"]["content"])
    except (httpx2.HTTPError, KeyError, IndexError, TypeError, AttributeError, ValueError, TimeoutError) as error:
        raise ValueError(failure.format(kind=type(error).__name__)) from None
    finally:
        ledger.record_call(target_name=caller, usage=usage,
                           duration_ms=int((time.perf_counter() - started) * 1000), bucket="aux_model")
