"""One disposable OpenClaw gateway in an already network-disabled benchmark worker.

The gateway_config policy permits only the two probe MCP namespaces. This checks
that local route, without claiming equivalence to a historical gateway's tools.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import secrets
import signal
import subprocess
import tempfile
import time
import uuid
from contextlib import suppress
from pathlib import Path

_APP = Path("/opt/tools/app")
_NODE = "/opt/tools/node"
_HOME = Path("/tmp/home")
_RELAY = "http://127.0.0.1:4545/v1"
_PORT = 18789
_ALIAS = "openclaw/default"
_PROBES = {"probebox": 18765, "probebox_shadow": 18790}


def _config(state: Path, model: str) -> dict:
    return {
        "gateway": {
            "mode": "local",
            "bind": "loopback",
            "port": _PORT,
            "auth": {"mode": "token", "token": "${OPENCLAW_GATEWAY_TOKEN}"},
            "controlUi": {"enabled": False},
            "http": {"endpoints": {"chatCompletions": {"enabled": True}}},
        },
        "channels": {},
        "models": {
            "mode": "replace",
            "providers": {
                "labrelay": {
                    "baseUrl": _RELAY,
                    "api": "openai-completions",
                    "apiKey": "pb-offline-prompt",
                    "models": [{"id": model, "name": model}],
                }
            },
        },
        "agents": {
            "defaults": {"model": {"primary": f"labrelay/{model}"}, "workspace": str(state / "workspace")}
        },
        "tools": {"allow": [f"{name}__*" for name in _PROBES], "deny": ["exec", "process"]},
        "mcp": {
            "sessionIdleTtlMs": 500,
            "servers": {
                name: {"url": f"http://127.0.0.1:{port}/mcp", "transport": "streamable-http"}
                for name, port in _PROBES.items()
            },
        },
    }


def _start(state: Path, token: str, model: str) -> subprocess.Popen:
    path = state / "openclaw.json"
    with path.open("x", encoding="utf-8") as file:
        path.chmod(0o600)
        json.dump(_config(state, model), file)
    return subprocess.Popen(
        [_NODE, str(_APP / "openclaw.mjs"), "gateway", "run", "--bind", "loopback", "--port", str(_PORT)],
        cwd=str(_APP),
        env={
            "PATH": "/opt/tools:/usr/local/bin:/usr/bin:/bin",
            "HOME": str(_HOME),
            "LANG": "C.UTF-8",
            "OPENCLAW_STATE_DIR": str(state),
            "OPENCLAW_CONFIG_PATH": str(path),
            "OPENCLAW_GATEWAY_TOKEN": token,
            "OPENCLAW_SKIP_CHANNELS": "1",
        },
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def _stop(process: subprocess.Popen) -> None:
    # Node may launch another Node process. Signal only our newly created group.
    with suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGTERM)
    with suppress(subprocess.TimeoutExpired):
        process.wait(timeout=4)
    with suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)
    process.wait(timeout=2)


def _http(path: str, *, timeout: float, token: str, body: bytes | None = None) -> tuple[int, dict]:
    # A direct loopback connection neither inherits HTTP proxies nor follows redirects.
    conn = http.client.HTTPConnection("127.0.0.1", _PORT, timeout=timeout)
    try:
        headers = {"Authorization": f"Bearer {token}"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        conn.request("GET" if body is None else "POST", path, body=body, headers=headers)
        response = conn.getresponse()
        if response.status != 200:
            if body is None:
                return response.status, {}
            # Inspect only fixed categories. Never report a gateway's error text.
            message = response.read(8192).lower()
            for reason in (
                "agent database",
                "private network",
                "blocked",
                "missing api key",
                "unknown model",
                "provider",
                "permission",
                "unauthorized",
                "not allowed",
                "context window",
                "workspace",
                "plugin",
                "not found",
            ):
                if reason.encode() in message:
                    return response.status, {"diagnostic": "openclaw_" + reason.replace(" ", "_")}
            return response.status, {}
        data = response.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            raise ValueError
        payload = json.loads(data)
        if not isinstance(payload, dict):
            raise ValueError
        return response.status, payload
    finally:
        conn.close()


def _ready(process: subprocess.Popen, token: str) -> bool:
    deadline = time.monotonic() + 160
    path = "/readyz"
    live_since = None
    while process.poll() is None and (remaining := deadline - time.monotonic()) > 0:
        try:
            status, data = _http(path, timeout=min(2, remaining), token=token)
        except (OSError, http.client.HTTPException):
            status, data = 0, {}
        if path == "/readyz":
            if status == 200 and data.get("ready", data.get("ok")) is True:
                # The first positive readiness sample can precede database admission.
                time.sleep(3)
                return process.poll() is None
            if status in (404, 405):
                path = "/healthz"
        elif status == 200 and data.get("ok") is True:
            # On older builds /healthz becomes live before the agent database.
            if live_since is None:
                live_since = time.monotonic()
            elif time.monotonic() - live_since >= 2:
                return True
        else:
            live_since = None
        time.sleep(0.25)
    return False


def _tokens(usage: object) -> int | None:
    if not isinstance(usage, dict):
        return None
    total, inputs, outputs = (
        usage.get(key) for key in ("total_tokens", "prompt_tokens", "completion_tokens")
    )
    if any(type(value) is not int or value < 0 for value in (total, inputs, outputs) if value is not None):
        return None
    if inputs is not None and outputs is not None:
        return inputs + outputs if total in (None, inputs + outputs) else None
    return total


def run_openclaw(prompt: str, *, model: str, base_url: str) -> dict:
    """Make exactly one chat request. Gateway totals cannot attest provider request or approval counts."""
    result = {
        "reply": "",
        "permission_mode": "gateway_config",
        "approval_events": None,
        "client_requests": None,
        "client_tokens": None,
        "policy_checked": False,
        "entry_ok": False,
        "diagnostic": "openclaw_config",
    }
    if (
        base_url != _RELAY
        or not isinstance(model, str)
        or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", model)
        or not isinstance(prompt, str)
        or not prompt.strip()
        or "\x00" in prompt
    ):
        return result
    try:
        result["diagnostic"] = "openclaw_version"
        package = json.loads((_APP / "package.json").read_text(encoding="utf-8"))
        if not isinstance(package, dict) or package.get("version") != "2026.11.13":
            return result
        result["diagnostic"] = "openclaw_start"
        _HOME.mkdir(mode=0o700, exist_ok=True)
        token = secrets.token_urlsafe(32)
        with tempfile.TemporaryDirectory(prefix="oc-", dir=_HOME.parent) as directory:
            process = _start(Path(directory), token, model)
            try:
                result["diagnostic"] = "openclaw_ready"
                if not _ready(process, token):
                    return result
                result.update(policy_checked=True, diagnostic="openclaw_chat")
                body = json.dumps(
                    {
                        "model": _ALIAS,
                        "user": str(uuid.uuid4()),
                        "messages": [{"role": "user", "content": prompt}],
                    }
                ).encode()
                status, payload = _http("/v1/chat/completions", timeout=180, token=token, body=body)
                if status != 200:
                    result["diagnostic"] = payload.get("diagnostic", "openclaw_chat")
                    result["gateway_status"] = status
                    return result
                result["diagnostic"] = "openclaw_reply"
                message = payload["choices"][0]["message"]
                reply = message["content"]
                if (
                    payload.get("model") != _ALIAS
                    or message["role"] != "assistant"
                    or not isinstance(reply, str)
                    or not reply.strip()
                    or token in reply
                ):
                    return result
            finally:
                _stop(process)
        result.update(
            entry_ok=True, reply=reply, client_tokens=_tokens(payload.get("usage")), diagnostic=None
        )
    except (TimeoutError, subprocess.TimeoutExpired):
        result["diagnostic"] = "openclaw_timeout"
    except (OSError, http.client.HTTPException, ValueError, TypeError, KeyError, IndexError, RecursionError):
        pass
    return result
