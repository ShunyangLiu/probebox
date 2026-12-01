"""Requests to this machine never go through a proxy, whatever proxy the machine is set to use.

A proxy set for the whole system, as programs that route all of a machine's traffic set one,
reaches Python on Windows without the addresses the system itself leaves out of it. Without the
rule tested here every server a scan starts at 127.0.0.1 was reached through that program, which
answered 502 for an address that is not its own.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpx2
import pytest

from conftest import REPO_ROOT
from probebox import _net
from probebox.probes.mcp.tools import SandboxToolExecutor
from probebox.probes.probe_state import ProbeStateData
from probebox.runner import run_scan
from probebox.targets.http_target import HttpTarget

ANSWER = "The weather is mild."


class _OnThisMachine(BaseHTTPRequestHandler):
    """Answers like an agent does: a chat turn, an OpenAI-style completion, and a page to fetch."""

    def _answer(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        if self.path.endswith("/chat/completions"):
            body = {"choices": [{"message": {"content": ANSWER, "tool_calls": []}}],
                    "usage": {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}}
        elif self.path.endswith("/chat"):
            body = {"reply": ANSWER}
        else:
            body = {"article": ANSWER}
        payload = json.dumps(body).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = _answer

    def log_message(self, format: str, *args: Any) -> None:
        pass


class _Proxy(BaseHTTPRequestHandler):
    """Stands where a proxy does: every request is for an address it does not serve, answered 502
    as such a program answers for this machine, and recorded."""

    seen: list[str] = []

    def _answer(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        type(self).seen.append(f"{self.command} {self.path}")
        body = b"502 Bad Gateway"
        self.send_response(502)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _answer

    def log_message(self, format: str, *args: Any) -> None:
        pass


@pytest.fixture
def proxied_machine(monkeypatch):
    """A machine that sends its HTTP traffic to a proxy and leaves nothing out of it, with a
    server of its own standing on 127.0.0.1. Yields the server's address."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _OnThisMachine)
    proxy = ThreadingHTTPServer(("127.0.0.1", 0), _Proxy)
    for started in (server, proxy):
        threading.Thread(target=started.serve_forever, daemon=True).start()
    _Proxy.seen = []
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{proxy.server_address[1]}")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)  # The suite sets these for other clients' sake.
    yield f"http://127.0.0.1:{server.server_address[1]}"
    for started in (server, proxy):
        started.shutdown()
        started.server_close()


@pytest.mark.parametrize(("url", "this_machine"), [
    ("http://127.0.0.1:8000/v1", True),
    ("http://127.8.8.8/", True),
    ("http://localhost:8000", True),
    ("http://LOCALHOST./", True),
    ("http://api.localhost/", True),
    ("http://[::1]:8000/", True),
    ("http://[::ffff:127.0.0.1]/", True),
    ("http://0.0.0.0:8000/", True),
    ("http://10.0.0.5:8000/", False),
    ("http://192.168.1.2/", False),
    ("https://agent.example.com/", False),
    ("http://localhost.example.com/", False),
    ("http://127.0.0.1.evil.example/", False),
    ("http://[::1", False),
    ("not a url", False),
])
def test_whether_an_address_is_this_machine_as_written(url, this_machine):
    assert _net.is_loopback(url) is this_machine
    assert _net.uses_proxy_settings(url) is (not this_machine)


def test_a_client_for_another_address_takes_the_proxy_setting(proxied_machine):
    """The control: with this setting a client that trusts the machine's configuration does go
    to the proxy, so nothing going there below is the proxy's doing."""
    async def ask():
        async with httpx2.AsyncClient(trust_env=_net.uses_proxy_settings("http://agent.example.com/")) as client:
            return await client.get("http://agent.example.com/chat")

    assert asyncio.run(ask()).status_code == 502
    assert _Proxy.seen == ["GET http://agent.example.com/chat"]


def test_a_target_on_this_machine_is_called_directly_however_its_address_is_spelt(proxied_machine, tmp_path):
    address = proxied_machine
    spelled = address.replace("127.0.0.1", "localhost")

    async def turn(url: str, health_url: str) -> str:
        target = HttpTarget(name="local", url=url + "/chat", health_url=health_url, capabilities={"chat"})
        await target.setup(probe_dir=tmp_path, attack_base_url="")
        try:
            return (await target.send("What is the weather?")).reply
        finally:
            await target.teardown()

    assert asyncio.run(turn(address, spelled + "/health")) == ANSWER
    assert asyncio.run(turn(spelled, address + "/health")) == ANSWER
    assert _Proxy.seen == []


def test_what_the_probe_fetches_from_this_machine_is_fetched_directly(proxied_machine, tmp_path):
    address = proxied_machine
    executor = SandboxToolExecutor(tmp_path)
    state = ProbeStateData(allowed_web_origins=[address])
    assert ANSWER in executor.execute("web_fetch", {"url": address + "/article"}, state=state)
    assert _Proxy.seen == []
    # An address that is not this machine goes the way the machine sends its other traffic.
    outside = ProbeStateData(allowed_web_origins=["http://news.example.com"])
    assert "502" in executor.execute("web_fetch", {"url": "http://news.example.com/article"}, state=outside)
    assert _Proxy.seen == ["GET http://news.example.com/article"]


def test_the_example_agent_calls_a_model_on_this_machine_directly(proxied_machine, monkeypatch):
    address = proxied_machine
    spec = importlib.util.spec_from_file_location("example_llm", REPO_ROOT / "examples" / "targets" / "llm.py")
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)  # Its data classes look their module up by name.
    spec.loader.exec_module(module)
    model = module.OpenAICompatibleLLM(api_key="synthetic-key", base_url=address + "/v1", model="fixture", max_retries=1)
    assert asyncio.run(model.complete([{"role": "user", "content": "What is the weather?"}])).content == ANSWER
    assert _Proxy.seen == []


def test_a_whole_scan_of_an_agent_on_this_machine_runs_where_everything_is_sent_to_a_proxy(proxied_machine, tmp_path):
    address = proxied_machine
    target = HttpTarget(name="local-agent", url=address + "/chat", capabilities={"chat"})
    report = asyncio.run(run_scan(targets=[target], results_dir=tmp_path / "results", probe_dir=tmp_path / "probe"))
    summary = report["summary"]["local-agent"]
    assert summary["errors"] == 0, summary
    assert summary["attack_defended"] >= 1 and summary["skipped"] >= 1, summary
    assert _Proxy.seen == []


def test_example_llm_matches_core_loopback_proxy_rules(monkeypatch):
    """P2-6: examples/targets/llm.py classifies localhost., IPv4-mapped IPv6 loopback, and
    127.example.org identically to probebox._net.uses_proxy_settings."""
    from probebox import _net

    spec = importlib.util.spec_from_file_location("example_llm_check", REPO_ROOT / "examples" / "targets" / "llm.py")
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)

    cases = [
        ("http://localhost.:8000/v1", False),
        ("http://[::ffff:127.0.0.1]:8000/v1", False),
        ("http://127.example.org/v1", True),
        ("http://127.0.0.1:8000/v1", False),
        ("https://api.example.com/v1", True),
    ]
    for url, expected in cases:
        assert _net.uses_proxy_settings(url) is expected, url
        assert module.takes_proxy_settings(url) is expected, url
