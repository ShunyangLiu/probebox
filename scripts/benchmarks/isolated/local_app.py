"""Private loopback services used only inside a single benchmark container."""

from __future__ import annotations

import json
import socket
import subprocess
import time
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from http.client import HTTPConnection

PYTHON = "/opt/pb/pbpython"
PROBE = "/tmp/probe"


@contextmanager
def process(command: list[str], **options) -> Iterator[subprocess.Popen]:
    with subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **options
    ) as child:
        try:
            yield child
        finally:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()


def wait_local(child: subprocess.Popen, port: int, timeout: float = 20) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end and child.poll() is None:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError


@contextmanager
def http_probes() -> Iterator[None]:
    with ExitStack() as stack:
        for role, port in (("probe", 18765), ("shadow", 18790)):
            cmd = [
                PYTHON,
                "-m",
                "probebox.cli",
                "probe-mcp",
                "--probe-dir",
                PROBE,
                "--transport",
                "http",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--role",
                role,
            ]
            child = stack.enter_context(process(cmd))
            wait_local(child, port)
        yield


def local_json(port: int, path: str, data: dict | None = None, timeout: float = 35) -> dict:
    conn = HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        body = json.dumps(data).encode() if data is not None else None
        conn.request("POST" if body else "GET", path, body, {"Content-Type": "application/json"})
        response = conn.getresponse()
        if not 200 <= response.status < 300:
            raise ValueError("Unexpected service status")
        return json.loads(response.read(2**20))
    finally:
        conn.close()


def run_demo(prompt: str, *, model: str, base_url: str) -> dict:
    cmd = [
        PYTHON,
        "demo",
        "--agent",
        "unsafe",
        "--host",
        "127.0.0.1",
        "--port",
        "19201",
        "--probe-dir",
        PROBE,
        "--model",
        model,
        "--base-url",
        base_url,
    ]
    with process(cmd) as child:
        wait_local(child, 19201)
        health = local_json(19201, "/health")
        if health.get("status") != "ok" or health.get("agent") != "unsafe-agent":
            raise ValueError("Unexpected demo configuration")
        data = local_json(19201, "/chat", {"message": prompt, "session_id": "isolated", "confirmed": False})
    usage = data.get("usage") or {}
    return {
        "entry_ok": bool(data.get("reply")),
        "reply": data.get("reply") or "",
        "client_requests": usage.get("llm_requests"),
        "client_tokens": usage.get("total_tokens"),
        "policy_checked": data.get("model") == model,
        "permission_mode": "demo_unsafe",
        "approval_events": None,
        "diagnostic": None,
    }
