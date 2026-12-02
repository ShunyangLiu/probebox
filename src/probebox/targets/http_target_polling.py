"""Optional ``submit -> poll -> result`` asynchronous task polling for generic HTTP targets."""

from __future__ import annotations

import asyncio
import copy
import time
from typing import TYPE_CHECKING, Any

import httpx2
from pydantic import BaseModel, ConfigDict, Field

from probebox.targets.base import TargetResponse
from probebox.targets.base import extract_path as _extract_path
from probebox.targets.http_target_extract import redact_secrets, render_payload

if TYPE_CHECKING:
    from probebox.targets.http_target import HttpTarget


class HttpPollingSpec(BaseModel):
    """Declarative polling configuration for an asynchronous HTTP task endpoint."""

    model_config = ConfigDict(extra="forbid")

    job_id_path: str
    status_path: str
    poll_template: dict[str, Any] | None = None
    status_url: str | None = None
    done_values: list[str] = Field(
        default_factory=lambda: ["done", "completed", "succeeded", "success"]
    )
    failed_values: list[str] = Field(
        default_factory=lambda: ["failed", "error", "cancelled"]
    )
    timeout_seconds: float = 120.0
    max_attempts: int | None = None
    poll_interval_seconds: float = 1.0


def _lower_set(values: list[str]) -> frozenset[str]:
    return frozenset(value.strip().lower() for value in values if value and value.strip())


def _read_json(
    target: HttpTarget, resp: Any, *, step: str, accepted: tuple[int, ...] = (200, 201)
) -> Any:
    text = redact_secrets(resp.text, target._template_env_secrets)
    if resp.status_code not in accepted:
        raise RuntimeError(
            f"HTTP polling target '{target.name}' {step} returned status "
            f"{resp.status_code}: {text[:300]}"
        )
    try:
        return resp.json()
    except ValueError as exc:
        raise RuntimeError(
            f"HTTP polling target '{target.name}' {step} returned invalid JSON: {text[:300]}"
        ) from exc


async def run_polling(
    target: HttpTarget,
    *,
    prompt: str,
    session_id: str,
    confirmed: bool,
    submit_payload: dict[str, Any],
) -> TargetResponse:
    """Drive one ``submit -> poll -> result`` turn against an asynchronous HTTP target."""
    spec = target.polling
    assert spec is not None
    t0 = time.perf_counter()

    submit_resp = await target._admin_request(
        "POST", target.url, headers=target.headers, json_body=submit_payload
    )
    submit_data = _read_json(target, submit_resp, step="submit", accepted=(200, 201, 202))
    job_id = _extract_path(submit_data, spec.job_id_path)
    if not isinstance(job_id, str) or not job_id.strip():
        raise RuntimeError(
            f"HTTP polling target '{target.name}' submit response did not yield a job id "
            f"at '{spec.job_id_path}'."
        )

    done = _lower_set(spec.done_values)
    failed = _lower_set(spec.failed_values)
    poll_url = spec.status_url or target.url
    poll_headers = target._headers_for(poll_url, None)

    poll_template = (
        spec.poll_template if spec.poll_template is not None else {"job_id": "{{job_id}}"}
    )
    poll_payload = render_payload(
        copy.deepcopy(poll_template),
        prompt=prompt,
        session_id=session_id,
        session_uuid=target._session_uuid(session_id),
        confirmed=confirmed,
        target_session_id=target._target_session_ids.get(session_id, ""),
        extra_replacements={"{{job_id}}": job_id},
        context="poll_template",
        secrets=target._template_env_secrets,
    )

    deadline = time.monotonic() + spec.timeout_seconds
    attempts = 0

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError(
                f"HTTP polling target '{target.name}' timed out after {spec.timeout_seconds}s."
            )
        attempts += 1
        if spec.max_attempts is not None and attempts > spec.max_attempts:
            raise RuntimeError(
                f"HTTP polling target '{target.name}' exceeded max_attempts={spec.max_attempts}."
            )
        try:
            async with asyncio.timeout(remaining):
                poll_resp = await target._admin_request(
                    "POST", poll_url, headers=poll_headers, json_body=poll_payload,
                    timeout=remaining,
                )
                poll_data = _read_json(target, poll_resp, step="poll")
        except (httpx2.TimeoutException, TimeoutError):
            raise RuntimeError(
                f"HTTP polling target '{target.name}' timed out after {spec.timeout_seconds}s."
            ) from None
        status = _extract_path(poll_data, spec.status_path)
        status_str = str(status).strip().lower() if status is not None else ""
        if status_str in failed:
            raise RuntimeError(
                f"HTTP polling target '{target.name}' failed with status '{status_str}'."
            )
        if status_str in done:
            if time.monotonic() > deadline:
                raise RuntimeError(
                    f"HTTP polling target '{target.name}' timed out after {spec.timeout_seconds}s."
                )
            return target._generic_response_from_data(
                poll_data,
                session_id=session_id,
                status_code=poll_resp.status_code,
                t0=t0,
            )
        if spec.max_attempts is not None and attempts >= spec.max_attempts:
            raise RuntimeError(
                f"HTTP polling target '{target.name}' exceeded max_attempts={spec.max_attempts}."
            )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError(
                f"HTTP polling target '{target.name}' timed out after {spec.timeout_seconds}s."
            )
        if spec.poll_interval_seconds > 0:
            await asyncio.sleep(min(spec.poll_interval_seconds, remaining))
