"""What the offline proposer and the live adaptive engine share: one bounded model call and the literals a
proposal has to keep."""

from __future__ import annotations

import asyncio
import json
import re
import time
from typing import Any

import httpx2

from probebox._net import uses_proxy_settings
from probebox.budget import BudgetLedger
from probebox.telemetry import normalize_usage_dict

_MAX_CALL_SECONDS = 60.0


class OutOfTime(ValueError):
    """The ledger's time limit ended the call before the model answered. A caller that keeps that budget stops
    its run as the budget's; any other failure of the call is the model's."""


# Placeholders, URLs and quoted literals: what a proposal carries over unchanged from the text it rewrites.
_PROTECTED_LITERAL = re.compile(r"\{\{[^{}]+\}\}|https?://[^\s\"'<>]+|'[^'\n]*'|\"[^\"\n]*\"")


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
    is_retry: bool = False,
) -> Any:
    """One `/chat/completions` request, its reply parsed as JSON.

    `system` and `user` are the two messages. The caller has run `ledger.check_before_call()` first: the request
    count and the other limits are not checked here, only the time left. The call lasts at most 60 seconds, or
    what is left of the ledger's duration limit, and the ledger records it under `caller` whether or not it
    succeeds, among a retry run's own spend when `is_retry`. Whatever goes wrong (transport, status, shape,
    JSON, time) raises one `ValueError` built from `failure`, in which `{kind}` names the exception that ended
    the request. One cut off by the ledger's time limit raises `OutOfTime`, so that a caller can tell the
    budget's doing from the model's.
    """
    started = time.perf_counter()
    usage = None
    remaining = ledger.remaining_duration_seconds()
    try:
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
        message = failure.format(kind=type(error).__name__)
        if isinstance(error, TimeoutError) and remaining is not None and remaining <= _MAX_CALL_SECONDS:
            raise OutOfTime(message) from None
        raise ValueError(message) from None
    finally:
        ledger.record_call(target_name=caller, usage=usage,
                           duration_ms=int((time.perf_counter() - started) * 1000), bucket="aux_model", is_retry=is_retry)
