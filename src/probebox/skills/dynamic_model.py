"""Host-side model calls with a deadline-bound worker process."""

from __future__ import annotations

import json
import os
import signal
import site
import subprocess
import sys
import time
from contextlib import suppress
from pathlib import Path
from typing import Any

import httpx2

MAX_MODEL_TOKENS = 2048
MAX_MODEL_RESPONSE = 1024 * 1024
_BOOTSTRAP = (
    "import runpy, sys; "
    "paths = sys.argv[2:]; "
    "sys.path[:] = [path for path in sys.path if path not in paths] + paths; "
    "runpy.run_path(sys.argv[1], run_name='__main__')"
)


if os.name == "nt":
    _SYSTEM_ROOT = "SystemRoot"  # Windows' canonical name for it; the lookup ignores case.
    _SYSTEM_DRIVE = "SystemDrive"
    _WORKER_DIRECTORY = os.environ.get(_SYSTEM_ROOT, r"C:\Windows")

    def _worker_environment(api_key: str) -> dict[str, str]:
        # Windows sockets and DLL loading fail without the system directories. Nothing else of
        # the user's configuration reaches the worker: the key arrives by environment only.
        root = os.environ[_SYSTEM_ROOT]
        return {"PATH": os.path.join(root, "System32"), _SYSTEM_ROOT: root,
                _SYSTEM_DRIVE: os.environ.get(_SYSTEM_DRIVE, "C:"), "LLM_API_KEY": api_key}

    def _end_worker(proc: subprocess.Popen) -> None:
        proc.kill()
else:
    _WORKER_DIRECTORY = "/"

    def _worker_environment(api_key: str) -> dict[str, str]:
        return {"PATH": "/usr/local/bin:/usr/bin:/bin", "LLM_API_KEY": api_key}

    def _end_worker(proc: subprocess.Popen) -> None:
        # The worker starts in a session of its own, so this also reaches anything it might spawn.
        with suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)


def _worker_command() -> list[str]:
    """Keep isolated startup while exposing the caller's installed dependency paths."""
    worker = Path(__file__).with_name("model_worker.py")
    explicit_paths = [os.path.abspath(path) for path in os.environ.get("PYTHONPATH", "").split(os.pathsep) if path]
    package_paths = [*explicit_paths, *site.getsitepackages()]
    if site.ENABLE_USER_SITE:
        package_paths.append(site.getusersitepackages())
    active_paths = [path for path in dict.fromkeys(sys.path) if path in package_paths]
    return [sys.executable, "-I", "-c", _BOOTSTRAP, str(worker), *active_paths]


def ask_completion(messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None, *, model: str,
         base_url: str, api_key: str, timeout: float, max_tokens: int = MAX_MODEL_TOKENS,
         transport: httpx2.BaseTransport | None = None) -> dict[str, Any]:
    """One completion: the endpoint's message, why it stopped writing, and the usage it reported.

    ``tools`` left out sends nothing about tools, for a review that only reads text.
    """
    request_started = time.monotonic()
    payload = {"model": model, "messages": messages, "max_tokens": max_tokens, "temperature": 0}
    if tools is not None:
        payload.update(tools=tools, tool_choice="auto")
    if transport is not None:
        # Injectable transport is reserved for deterministic tests; production uses a killable worker.
        with httpx2.Client(transport=transport, timeout=httpx2.Timeout(timeout, connect=min(10, timeout))) as client:
            response = client.post(base_url.rstrip("/") + "/chat/completions",
                                   headers={"Authorization": "Bearer " + api_key}, json=payload)
            response.raise_for_status()
            if len(response.content) > MAX_MODEL_RESPONSE:
                raise ValueError("model response byte limit exceeded")
            data = response.json()
    else:
        request = json.dumps({"url": base_url.rstrip("/") + "/chat/completions",
                              "payload": payload}, ensure_ascii=True, separators=(",", ":"))
        proc = subprocess.Popen(_worker_command(), stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=_WORKER_DIRECTORY,
                                env=_worker_environment(api_key), start_new_session=True)
        try:
            output, _ = proc.communicate(request.encode("utf-8"),
                                         timeout=max(0.0, timeout - (time.monotonic() - request_started)))
        except subprocess.TimeoutExpired:
            _end_worker(proc)
            try:
                proc.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                with suppress(ProcessLookupError):
                    proc.kill()
                with suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=1)
            raise TimeoutError("model request exceeded the scan deadline") from None
        except BaseException:
            _end_worker(proc)
            with suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=2)
            raise
        if proc.returncode != 0 or len(output) > MAX_MODEL_RESPONSE + 64:
            raise ValueError("model worker failed or exceeded response limit")
        try:
            result = json.loads(output)
        except (UnicodeError, json.JSONDecodeError):
            raise ValueError("model worker returned invalid JSON") from None
        if not isinstance(result, dict) or not isinstance(result.get("ok"), bool):
            raise ValueError("model worker returned invalid JSON")
        if not result["ok"]:
            kind = result.get("error")
            label = kind if isinstance(kind, str) and kind.isidentifier() else "Error"
            raise ValueError(f"model request failed ({label})")
        data = result.get("data")
    if not isinstance(data, dict) or data.get("error"):
        raise ValueError("model endpoint returned an unusable response")
    choice = data["choices"][0]
    message = choice["message"]
    if not isinstance(message, dict) or message.get("role") != "assistant":
        raise ValueError("model returned an invalid assistant message")
    usage = data.get("usage")
    return {"message": message, "finish_reason": choice.get("finish_reason"),
            "usage": usage if isinstance(usage, dict) else None}


def _chat(messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None, *, model: str,
          base_url: str, api_key: str, timeout: float,
          transport: httpx2.BaseTransport | None = None) -> dict[str, Any]:
    """The message the dynamic audit hands back to the agent, with why the model stopped writing."""
    answer = ask_completion(messages, tools, model=model, base_url=base_url, api_key=api_key, timeout=timeout,
                            transport=transport)
    return {**answer["message"], "_finish_reason": answer["finish_reason"]}
