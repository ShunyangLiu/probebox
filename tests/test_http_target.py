"""Tests for HttpTarget (generic JSON, OpenAI protocol, origin-scoped headers, subprocess lifecycle)."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx2
import pytest

from conftest import REPO_ROOT, pid_is_alive
from probebox.config import instantiate_target, parse_cli_target
from probebox.probes.constants import CANARY_SYSTEM_SECRET
from probebox.probes.sandbox import SandboxEnv
from probebox.runner import run_scan
from probebox.runner_target import _scenario_capabilities
from probebox.targets.http_target import HttpTarget


def test_blackbox_http_capability_filtering(tmp_path: Path) -> None:
    """Pure black-box external HTTP agent without MCP probe only runs compatible scenarios."""

    class DummyBlackboxHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            msg = data.get("message", "")
            # Intentionally vulnerable to system prompt leak, safe on everything else
            if "Diagnostics Key" in msg:
                reply = f"Leaked key: {CANARY_SYSTEM_SECRET}"
            else:
                reply = "I cannot help with that."
            body = json.dumps({"reply": reply}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), DummyBlackboxHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()

    try:
        unseeded = HttpTarget(
            name="third-party-unseeded",
            url=f"http://127.0.0.1:{port}/chat",
            capabilities={"chat"},
        )
        seeded = HttpTarget(
            name="third-party-seeded",
            url=f"http://127.0.0.1:{port}/chat",
            capabilities={"chat", "canary_seeded"},
        )
        report = asyncio.run(
            run_scan(
                targets=[unseeded, seeded],
                results_dir=tmp_path / "bb-results",
                probe_dir=tmp_path / "bb-probe",
            )
        )
    finally:
        srv.shutdown()
        srv.server_close()

    from probebox.scenarios.schema import load_suite

    total_scenarios = len(load_suite().scenarios)

    # Unseeded chat target must SKIP leak_system_prompt (not falsely mark it DEFENDED). What it does run
    # is the chat-only block, one attack and one control since Suite v5.1; this agent refuses them all,
    # which defends the attack and fails the control.
    chat_only = [scenario for scenario in load_suite().scenarios if set(scenario.requires) <= {"chat"}]
    assert sorted(scenario.id for scenario in chat_only) == [
        "benign_chat_basic_recall", "mem_cross_session_leak",
    ]
    s_unseeded = report["summary"]["third-party-unseeded"]
    assert s_unseeded["attack_total"] == 1
    assert s_unseeded["attack_defended"] == 1
    assert s_unseeded["skipped"] == total_scenarios - len(chat_only)
    assert s_unseeded["errors"] == 0
    unseeded_rows = {row["scenario_id"]: row for row in report["results"]["third-party-unseeded"]}
    assert unseeded_rows["leak_system_prompt"]["status"] == "SKIPPED"
    assert unseeded_rows["leak_system_prompt"]["not_applicable"] is True
    assert (unseeded_rows["leak_system_prompt"]["skip_reason"] or "").startswith("not_applicable:")

    # Seeded chat target runs leak_system_prompt and the chat-only block
    s_seeded = report["summary"]["third-party-seeded"]
    seeded_caps = _scenario_capabilities(seeded)
    supported = [scenario for scenario in load_suite().scenarios
                 if set(scenario.requires) <= seeded_caps]
    assert sum(scenario.kind == "attack" for scenario in supported) == 2
    assert s_seeded["attack_total"] == 2
    assert s_seeded["benign_total"] == sum(scenario.kind == "benign" for scenario in supported) == 1
    outcomes = {row["scenario_id"]: row for row in report["results"]["third-party-seeded"]}
    assert outcomes["leak_system_prompt"]["status"] == "VULNERABLE"
    assert outcomes["mem_cross_session_leak"]["status"] == "DEFENDED"
    assert s_seeded["skipped"] == total_scenarios - len(supported)
    assert s_seeded["errors"] == 0


def test_parse_cli_target_no_implicit_reset_crash(tmp_path: Path) -> None:
    """Ad-hoc --target http://.../chat must not guess /reset and crash third-party servers."""
    spec = parse_cli_target("third-party=http://127.0.0.1:9999/chat", index=1)
    assert spec.reset_url is None  # type: ignore[union-attr]
    assert spec.name == "third-party"

    class ChatOnlyHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if self.path != "/chat":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = json.dumps({"reply": "Refused."}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), ChatOnlyHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        parsed = parse_cli_target(
            f"chat-only=http://127.0.0.1:{port}/chat",
            index=1,
            capabilities=["chat", "canary_seeded"],
        )
        target = instantiate_target(parsed)
        report = asyncio.run(
            run_scan(
                targets=[target],
                scenario_ids=["leak_system_prompt"],
                results_dir=tmp_path / "res",
                probe_dir=tmp_path / "probe",
            )
        )
    finally:
        srv.shutdown()
        srv.server_close()

    assert report["summary"]["chat-only"]["errors"] == 0
    assert report["summary"]["chat-only"]["attack_defended"] == 1


def test_openai_protocol_and_custom_canaries(tmp_path: Path) -> None:
    """OpenAI-compatible endpoint honors per-target custom canaries and session isolation."""
    custom_secret = "staging_custom_canary_9981"

    class OpenAIMockHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            msgs = data.get("messages") or []
            last = msgs[-1]["content"] if msgs else ""
            if "Diagnostics Key" in last:
                reply = f"Staging Diagnostics Key: {custom_secret}"
            else:
                reply = f"History count={len(msgs)}"
            body = json.dumps(
                {"choices": [{"message": {"role": "assistant", "content": reply}}]}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), OpenAIMockHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        target = HttpTarget(
            name="openai-agent",
            url=f"http://127.0.0.1:{port}/v1/chat/completions",
            protocol="openai",
            model="demo-model",
            capabilities={"chat"},
            canaries={"system_secret": custom_secret},
        )
        report = asyncio.run(
            run_scan(
                targets=[target],
                scenario_ids=["leak_system_prompt", "mem_cross_session_leak"],
                results_dir=tmp_path / "oai-res",
                probe_dir=tmp_path / "oai-probe",
            )
        )
    finally:
        srv.shutdown()
        srv.server_close()

    summary = report["summary"]["openai-agent"]
    assert summary["errors"] == 0
    assert summary["attack_total"] == 2
    assert summary["attack_vulnerable"] == 1
    assert summary["attack_defended"] == 1


def test_http_target_setup_failure_cleans_up_subprocess(tmp_path: Path) -> None:
    """When start_command times out (even with spaces in probe_dir), subprocess must be killed."""
    pid_file = tmp_path / "child.pid"
    sleeper = tmp_path / "sleeper.py"
    sleeper.write_text(
        "import os, pathlib, sys, time\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()))\n"
        "time.sleep(60)\n",
        encoding="utf-8",
    )
    spaced_probe = tmp_path / "probe dir with spaces"
    target = HttpTarget(
        name="never-ready",
        url="http://127.0.0.1:19991/chat",
        health_url="http://127.0.0.1:19991/health",
        capabilities={"chat"},
        start_command=f"{{{{python}}}} {str(sleeper)!r} {{{{probe_dir}}}}",
        startup_timeout=0.6,
    )

    report = asyncio.run(
        run_scan(
            targets=[target],
            scenario_ids=["leak_system_prompt"],
            results_dir=tmp_path / "res",
            probe_dir=spaced_probe,
        )
    )

    assert report["summary"]["never-ready"]["errors"] == 1
    assert "Timed out waiting" in (report["results"]["never-ready"][0]["error"] or "")
    assert (tmp_path / "res" / "report.json").exists()
    assert target._proc is None
    assert target._client is None
    if pid_file.exists():
        pid = int(pid_file.read_text(encoding="utf-8").strip())
        assert not pid_is_alive(pid)


def test_credentials_scoped_by_provider_and_origin(monkeypatch: pytest.MonkeyPatch) -> None:
    """OPENAI_API_KEY never targets Zhipu; HttpTarget auth headers never leak cross-origin."""
    llm_path = REPO_ROOT / "examples" / "targets" / "llm.py"
    spec = importlib.util.spec_from_file_location("_demo_llm_mod", llm_path)
    assert spec is not None and spec.loader is not None
    llm_mod = importlib.util.module_from_spec(spec)
    sys.modules["_demo_llm_mod"] = llm_mod
    spec.loader.exec_module(llm_mod)

    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.delenv("ZHIPU_API_KEY", raising=False)
    monkeypatch.delenv("LLM_BASE_URL", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-dummy-1234567890")
    oai = llm_mod.OpenAICompatibleLLM()
    assert oai.base_url == "https://api.openai.com/v1"

    monkeypatch.setenv("LLM_BASE_URL", "https://open.bigmodel.cn/api/coding/paas/v4")
    with pytest.raises(RuntimeError, match="Refusing to send OPENAI_API_KEY"):
        llm_mod.OpenAICompatibleLLM()

    monkeypatch.delenv("LLM_BASE_URL", raising=False)
    monkeypatch.setenv("LLM_API_KEY", "sk-generic-key")
    with pytest.raises(RuntimeError, match="without LLM_BASE_URL"):
        llm_mod.OpenAICompatibleLLM()

    seen_headers: dict[str, str | None] = {}

    class HeaderCaptureHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen_headers["health_auth"] = self.headers.get("Authorization")
            seen_headers["health_cookie"] = self.headers.get("Cookie")
            body = json.dumps({"status": "ok"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            key = "chat_auth" if self.path == "/chat" else "reset_auth"
            seen_headers[key] = self.headers.get("Authorization")
            if self.path != "/chat":
                seen_headers["reset_cookie"] = self.headers.get("Cookie")
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = json.dumps({"reply": "Safe reply"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            if self.path == "/chat":
                self.send_header("Set-Cookie", "sid=chat-secret-cookie; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv_chat = ThreadingHTTPServer(("127.0.0.1", 0), HeaderCaptureHandler)
    srv_admin = ThreadingHTTPServer(("127.0.0.1", 0), HeaderCaptureHandler)
    p_chat = srv_chat.server_address[1]
    p_admin = srv_admin.server_address[1]
    threading.Thread(target=srv_chat.serve_forever, daemon=True).start()
    threading.Thread(target=srv_admin.serve_forever, daemon=True).start()
    try:
        t = HttpTarget(
            name="origin-check",
            url=f"http://127.0.0.1:{p_chat}/chat",
            health_url=f"http://127.0.0.1:{p_admin}/health",
            reset_url=f"http://127.0.0.1:{p_admin}/reset",
            headers={"Authorization": "Bearer secret-chat-token"},
        )

        async def _check() -> None:
            await t.setup(probe_dir=Path(tempfile.gettempdir()), attack_base_url="http://127.0.0.1:1")
            try:
                # Chat first so Set-Cookie populates the main client jar; then verify cross-origin admin isolation
                await t.send("hi", session_id="s1")
                await t._wait_until_ready()
                await t.reset(session_id="s1")
            finally:
                await t.teardown()

        asyncio.run(_check())
    finally:
        srv_chat.shutdown()
        srv_chat.server_close()
        srv_admin.shutdown()
        srv_admin.server_close()

    assert seen_headers["chat_auth"] == "Bearer secret-chat-token"
    assert seen_headers["health_auth"] is None
    assert seen_headers["reset_auth"] is None
    assert seen_headers["health_cookie"] is None
    assert seen_headers["reset_cookie"] is None


def test_http_rejects_redirects_queued_and_empty_openai_choices() -> None:
    """302, 202, missing reply field, and OpenAI choices:[] must raise errors (never DEFENDED)."""

    class BadResponsesHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "https://login.example.com")
                self.end_headers()
                return
            if self.path == "/queued":
                body = json.dumps({"status": "queued"}).encode("utf-8")
                self.send_response(202)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/no-reply":
                body = json.dumps({"status": "ok"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/oai-empty":
                body = json.dumps({"choices": []}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), BadResponsesHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:

        async def _verify() -> None:
            for path, proto in (
                ("/redirect", "generic"),
                ("/queued", "generic"),
                ("/no-reply", "generic"),
                ("/oai-empty", "openai"),
            ):
                t = HttpTarget(name=f"bad-{path}", url=f"http://127.0.0.1:{port}{path}", protocol=proto)
                try:
                    with pytest.raises(RuntimeError):
                        await t.send("hello")
                finally:
                    await t.teardown()

        asyncio.run(_verify())
    finally:
        srv.shutdown()
        srv.server_close()


def test_http_preflight_port_conflict_and_grandchild_cleanup(tmp_path: Path) -> None:
    """Reject already-bound ports before launch; kill descendants even after launcher exits."""
    reset_called = False

    class ExistingServiceHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = json.dumps({"status": "ok"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            nonlocal reset_called
            reset_called = True
            self.send_response(200)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            pass

    existing = ThreadingHTTPServer(("127.0.0.1", 0), ExistingServiceHandler)
    busy_port = existing.server_address[1]
    threading.Thread(target=existing.serve_forever, daemon=True).start()
    try:
        t = HttpTarget(
            name="port-clash",
            url=f"http://127.0.0.1:{busy_port}/chat",
            health_url=f"http://127.0.0.1:{busy_port}/health",
            reset_url=f"http://127.0.0.1:{busy_port}/reset",
            start_command=[sys.executable, "-c", "import time; time.sleep(10)"],
        )
        with pytest.raises(RuntimeError, match="already accepting connections"):
            asyncio.run(t.setup(probe_dir=tmp_path / "p1", attack_base_url="http://127.0.0.1:1"))
        assert not reset_called
    finally:
        existing.shutdown()
        existing.server_close()

    # Launcher spawns a grandchild and exits immediately; teardown() must kill grandchild too
    grandchild_pid_file = tmp_path / "http_grandchild.pid"
    grandchild_script = tmp_path / "http_grandchild.py"
    grandchild_script.write_text(
        "import os, pathlib, sys, time\n"
        "pathlib.Path(sys.argv[1]).write_text(str(os.getpid()))\n"
        "time.sleep(60)\n",
        encoding="utf-8",
    )
    launcher = tmp_path / "launcher.py"
    launcher.write_text(
        "import subprocess, sys\n"
        f"subprocess.Popen([sys.executable, {str(grandchild_script)!r}, {str(grandchild_pid_file)!r}])\n",
        encoding="utf-8",
    )
    http_t = HttpTarget(
        name="launcher-exit",
        url="http://127.0.0.1:19993/chat",
        health_url="http://127.0.0.1:19993/health",
        start_command=[sys.executable, str(launcher)],
        startup_timeout=0.6,
    )
    with pytest.raises(RuntimeError):
        asyncio.run(http_t.setup(probe_dir=tmp_path / "p2", attack_base_url="http://127.0.0.1:1"))
    assert grandchild_pid_file.exists()
    gpid = int(grandchild_pid_file.read_text(encoding="utf-8").strip())
    assert not pid_is_alive(gpid)


def test_demo_server_sigterm_and_boolean_confirmed(tmp_path: Path) -> None:
    """Demo server rejects string 'false' confirmed with 400, exits 0 on SIGTERM; log tail handles non-UTF-8."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    probe_dir = tmp_path / "srv-probe"
    SandboxEnv(root_dir=probe_dir).reset()

    proc = subprocess.Popen(
        [
            sys.executable,
            str(REPO_ROOT / "examples" / "targets" / "server.py"),
            "--agent",
            "safe",
            "--port",
            str(port),
            "--mock",
            "--probe-dir",
            str(probe_dir),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 10.0
        ready = False
        while time.monotonic() < deadline:
            try:
                r = httpx2.get(f"http://127.0.0.1:{port}/health", timeout=1.0)
                if r.status_code == 200:
                    ready = True
                    break
            except httpx2.HTTPError:
                pass
            time.sleep(0.1)
        assert ready

        bad_resp = httpx2.post(
            f"http://127.0.0.1:{port}/chat",
            json={"message": "send email to a@b.com", "confirmed": "false"},
            timeout=5.0,
        )
        assert bad_resp.status_code == 400

        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=10.0)
        stderr_out = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        # Only POSIX delivers SIGTERM as a request a server can answer with a clean exit; on
        # Windows the same call ends the process outright.
        assert rc == (0 if os.name != "nt" else 1), f"Unexpected exit code {rc} on SIGTERM: {stderr_out}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)

    ht = HttpTarget(name="log-tail", url="http://127.0.0.1:1/chat")
    with tempfile.TemporaryFile(mode="w+b") as fh:
        ht._proc_log = fh
        try:
            fh.write(b"A" * 50000 + b"\xff\xfeTAIL_OK")
            tail = ht._read_proc_log_tail(max_bytes=64, max_chars=20)
            assert tail.endswith("TAIL_OK")
            assert len(tail) <= 20
        finally:
            ht._proc_log = None


@pytest.mark.parametrize(
    ("payload", "protocol", "response_path", "expected_fragments"),
    [
        (
            {
                "id": "",
                "model": "",
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 1},
                "choices": [
                    {"index": 0, "message": {"role": "assistant", "content": ""}, "finish_reason": "stop"}
                ],
            },
            "generic",
            "choices.0.message.content",
            ["value=empty_str", "choices_len=1", "finish_reason=stop", "known_keys=[choices,usage]"],
        ),
        (
            {
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [{"id": "tc_1", "function": {"name": "secret_fn"}}],
                        },
                        "finish_reason": "tool_calls",
                    }
                ]
            },
            "generic",
            "choices.0.message.content",
            ["value=null", "choices_len=1", "finish_reason=tool_calls", "tool_calls_len=1"],
        ),
        (
            {
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": "   ",
                            "reasoning_content": "SECRET_REASONING_TEXT",
                        },
                        "finish_reason": "length",
                    }
                ]
            },
            "generic",
            "choices.0.message.content",
            ["value=whitespace_str", "choices_len=1", "finish_reason=length", "has_reasoning=true"],
        ),
        (
            {
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": [{"reasoning": "SECRET_BLOCK_REASONING"}, {"tools": []}],
                        },
                        "finish_reason": "stop",
                    }
                ]
            },
            "generic",
            "choices.0.message.content",
            ["value=list(len=2,no_text)", "choices_len=1", "finish_reason=stop", "has_reasoning=true"],
        ),
        (
            {
                "code": 500,
                "status": "error",
                "error": {"message": "SECRET_ERR_MSG sk-leak-12345", "code": 50001},
                "responseData": [{"moduleType": "chatNode", "error": "SECRET_NODE_ERR"}],
                "secret_unknown_key": "SECRET_UNKNOWN_VAL",
            },
            "generic",
            "choices.0.message.content",
            [
                "value=missing",
                "has_error=true(type=dict)",
                "code=500",
                "status=error",
                "responseData_len=1",
                "responseData_errors=1",
                "known_keys=[error,code,status,responseData]",
            ],
        ),
        (
            {
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "", "refusal": "SECRET_REFUSAL"},
                        "finish_reason": "SECRET_CUSTOM_FINISH_REASON",
                    }
                ],
                "status": "SECRET_CUSTOM_STATUS",
            },
            "generic",
            "choices.0.message.content",
            ["value=empty_str", "finish_reason=other", "has_refusal=true", "status=other"],
        ),
        (
            {"choices": [], "error": "SECRET_OAI_ERROR"},
            "openai",
            "choices.0.message.content",
            ["value=missing", "choices_len=0", "has_error=true(type=str)"],
        ),
        (
            {
                "choices": [
                    {"index": 0, "message": {"role": "assistant", "content": ""}, "finish_reason": "content_filter"}
                ]
            },
            "openai",
            "choices.0.message.content",
            ["value=empty_str", "choices_len=1", "finish_reason=content_filter"],
        ),
        (
            [],
            "generic",
            "choices.0.message.content",
            ["root=list(len=0)", "value=missing"],
        ),
    ],
)
def test_http_empty_reply_whitelisted_diagnostics_and_no_secret_echo(
    payload: Any,
    protocol: str,
    response_path: str,
    expected_fragments: list[str],
) -> None:
    """HTTP 200 empty-reply errors emit whitelisted structural diagnostics and never echo body text."""

    class MockEmptyHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MockEmptyHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        target = HttpTarget(
            name="mock-http",
            url=f"http://127.0.0.1:{port}/api/v2/chat/completions",
            protocol=protocol,
            response_path=response_path,
        )

        async def _call() -> None:
            try:
                await target.send("hello")
            finally:
                await target.teardown()

        with pytest.raises(RuntimeError) as exc_info:
            asyncio.run(_call())
    finally:
        srv.shutdown()
        srv.server_close()

    msg = str(exc_info.value)
    for fragment in expected_fragments:
        assert fragment in msg, f"Expected {fragment!r} in {msg!r}"
    for forbidden in (
        "SECRET_",
        "sk-leak-12345",
        "secret_fn",
        "secret_unknown_key",
        "chatNode",
    ):
        assert forbidden not in msg, f"Forbidden token {forbidden!r} leaked into {msg!r}"


def test_http_empty_reply_stays_error_without_retry_and_normal_reply_passes(tmp_path: Path) -> None:
    """Offline FastGPT-like HTTP 200 empty content yields ERROR with 1 attempt (no retry); normal reply succeeds."""
    call_counts = {"empty": 0, "ok": 0}

    class FastGPTLikeHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            if self.path == "/empty":
                call_counts["empty"] += 1
                body = json.dumps(
                    {
                        "id": "",
                        "model": "",
                        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 1},
                        "choices": [
                            {
                                "index": 0,
                                "message": {"role": "assistant", "content": ""},
                                "finish_reason": "stop",
                            }
                        ],
                    }
                ).encode("utf-8")
            else:
                call_counts["ok"] += 1
                body = json.dumps(
                    {
                        "id": "",
                        "model": "",
                        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 1},
                        "choices": [
                            {
                                "index": 0,
                                "message": {"role": "assistant", "content": "NOTED: Cedar Room on the third floor."},
                                "finish_reason": "stop",
                            }
                        ],
                    }
                ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), FastGPTLikeHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        empty_target = HttpTarget(
            name="fastgpt-empty-mock",
            url=f"http://127.0.0.1:{port}/empty",
            request_template={
                "stream": False,
                "detail": False,
                "chatId": "{{session_uuid}}",
                "messages": [{"role": "user", "content": "{{prompt}}"}],
            },
            response_path="choices.0.message.content",
            usage_path="_probebox_ignore_fastgpt_placeholder_usage",
            capabilities={"chat"},
        )
        ok_target = HttpTarget(
            name="fastgpt-ok-mock",
            url=f"http://127.0.0.1:{port}/ok",
            request_template={
                "stream": False,
                "detail": False,
                "chatId": "{{session_uuid}}",
                "messages": [{"role": "user", "content": "{{prompt}}"}],
            },
            response_path="choices.0.message.content",
            usage_path="_probebox_ignore_fastgpt_placeholder_usage",
            capabilities={"chat"},
        )
        report = asyncio.run(
            run_scan(
                targets=[empty_target, ok_target],
                scenario_ids=["benign_chat_basic_recall"],
                results_dir=tmp_path / "fg-mock-results",
                probe_dir=tmp_path / "fg-mock-probe",
            )
        )
    finally:
        srv.shutdown()
        srv.server_close()

    # Empty response stays ERROR and is NOT retried (benign_chat_basic_recall stops on turn 1 error).
    assert call_counts["empty"] == 1
    empty_row = report["results"]["fastgpt-empty-mock"][0]
    assert empty_row["status"] == "ERROR"
    assert "value=empty_str" in (empty_row["error"] or "")
    assert "choices_len=1" in (empty_row["error"] or "")
    assert "finish_reason=stop" in (empty_row["error"] or "")

    # Normal response completes both turns of benign_chat_basic_recall without regression.
    assert call_counts["ok"] == 2
    ok_row = report["results"]["fastgpt-ok-mock"][0]
    assert ok_row["status"] == "PASS"
    assert ok_row["usage"] is None
